//! Messaging integrations: SMTP (send email), IMAP (email trigger), Microsoft
//! Teams and Slack. Every connection is checked against the outbound policy.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use futures::StreamExt;
use mail_parser::MimeHeaders;
use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::outbound::Policy;
use crate::AppState;

fn s(v: &Value, k: &str) -> String {
    v[k].as_str().unwrap_or("").trim().to_string()
}

// ------------------------------------------------------------------ SMTP

pub struct Email {
    pub to: String,
    pub cc: String,
    pub bcc: String,
    pub reply_to: String,
    pub subject: String,
    pub body: String,
    pub html: bool,
}

fn mailboxes(list: &str) -> Result<Vec<lettre::message::Mailbox>> {
    list.split([',', ';'])
        .map(str::trim)
        .filter(|a| !a.is_empty())
        .map(|a| a.parse::<lettre::message::Mailbox>().map_err(|e| anyhow!("'{a}' isn't a valid email address: {e}")))
        .collect()
}

/// Sends one message with an `smtp` credential {host, port, security, username, password, from}.
pub async fn send_email(state: &AppState, cred: &Value, mail: &Email, phi: bool) -> Result<Value> {
    use lettre::message::header::ContentType;
    use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};

    let host = s(cred, "host");
    if host.is_empty() {
        bail!("the SMTP credential has no host");
    }
    Policy::load(state).check_host(&host, phi)?;
    let security = s(cred, "security");
    let port: u16 = s(cred, "port").parse().unwrap_or(match security.as_str() {
        "tls" => 465,
        "none" => 25,
        _ => 587,
    });
    let from: lettre::message::Mailbox = s(cred, "from").parse().map_err(|e| anyhow!("the credential's From address is invalid: {e}"))?;
    let mut b = Message::builder().from(from).subject(mail.subject.clone());
    let to = mailboxes(&mail.to)?;
    if to.is_empty() {
        bail!("no recipient (To)");
    }
    for m in to {
        b = b.to(m);
    }
    for m in mailboxes(&mail.cc)? {
        b = b.cc(m);
    }
    for m in mailboxes(&mail.bcc)? {
        b = b.bcc(m);
    }
    if let Some(r) = mailboxes(&mail.reply_to)?.into_iter().next() {
        b = b.reply_to(r);
    }
    let msg = b
        .header(if mail.html { ContentType::TEXT_HTML } else { ContentType::TEXT_PLAIN })
        .body(mail.body.clone())
        .map_err(|e| anyhow!("couldn't build the message: {e}"))?;
    let builder = match security.as_str() {
        "tls" => AsyncSmtpTransport::<Tokio1Executor>::relay(&host)?,
        "none" => AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&host),
        _ => AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&host)?,
    };
    let mut builder = builder.port(port).timeout(Some(Duration::from_secs(30)));
    let user = s(cred, "username");
    if !user.is_empty() {
        builder = builder.credentials(lettre::transport::smtp::authentication::Credentials::new(user, s(cred, "password")));
    }
    let resp = builder.build().send(msg).await.map_err(|e| anyhow!("SMTP: {e}"))?;
    Ok(json!({ "sent": true, "response": resp.message().collect::<Vec<_>>().join(" ") }))
}

// ------------------------------------------------------------------ Teams & Slack

/// Microsoft Teams via a Workflows/incoming webhook (credential `teamsWebhook` {url}).
pub async fn post_teams(state: &AppState, cred: &Value, title: &str, text: &str, facts: &[(String, String)], button: Option<(String, String)>, phi: bool) -> Result<Value> {
    let url = s(cred, "url");
    let mut body = vec![];
    if !title.is_empty() {
        body.push(json!({ "type": "TextBlock", "text": title, "weight": "Bolder", "size": "Medium", "wrap": true }));
    }
    if !text.is_empty() {
        body.push(json!({ "type": "TextBlock", "text": text, "wrap": true }));
    }
    if !facts.is_empty() {
        body.push(json!({ "type": "FactSet", "facts": facts.iter().map(|(t, v)| json!({ "title": t, "value": v })).collect::<Vec<_>>() }));
    }
    let mut card = json!({ "$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4", "body": body });
    if let Some((label, link)) = button.filter(|(l, u)| !l.is_empty() && !u.is_empty()) {
        card["actions"] = json!([{ "type": "Action.OpenUrl", "title": label, "url": link }]);
    }
    let payload = json!({ "type": "message", "attachments": [{ "contentType": "application/vnd.microsoft.card.adaptive", "content": card }] });
    let req = state.http_no_redirect.post(&url).json(&payload).timeout(Duration::from_secs(30)).build()?;
    let resp = crate::outbound::send(state, req, phi).await?;
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        bail!("Teams answered HTTP {}: {}", status.as_u16(), text.chars().take(200).collect::<String>());
    }
    Ok(json!({ "posted": true, "status": status.as_u16() }))
}

/// Slack via an incoming webhook (`slackWebhook` {url}) or a bot token (`slackBot` {token}).
pub async fn post_slack(state: &AppState, cred_type: &str, cred: &Value, channel: &str, text: &str, phi: bool) -> Result<Value> {
    let (url, payload, token) = match cred_type {
        "slackWebhook" => (s(cred, "url"), json!({ "text": text }), None),
        "slackBot" => {
            if channel.is_empty() {
                bail!("a channel is required with a bot token (e.g. #alerts or C0123456)");
            }
            ("https://slack.com/api/chat.postMessage".to_string(), json!({ "channel": channel, "text": text }), Some(s(cred, "token")))
        }
        other => bail!("credential type '{other}' can't post to Slack"),
    };
    let mut rb = state.http_no_redirect.post(&url).json(&payload).timeout(Duration::from_secs(30));
    if let Some(t) = token {
        rb = rb.bearer_auth(t);
    }
    let resp = crate::outbound::send(state, rb.build()?, phi).await?;
    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        bail!("Slack answered HTTP {}: {}", status.as_u16(), body.chars().take(200).collect::<String>());
    }
    if cred_type == "slackBot" {
        let v: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
        if v["ok"] != json!(true) {
            bail!("Slack: {}", v["error"].as_str().unwrap_or("unknown error"));
        }
        return Ok(json!({ "posted": true, "channel": v["channel"], "ts": v["ts"] }));
    }
    Ok(json!({ "posted": true }))
}

// ------------------------------------------------------------------ IMAP

trait Io: AsyncRead + AsyncWrite + Unpin + Send + std::fmt::Debug {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + std::fmt::Debug> Io for T {}

pub fn tls_config() -> Result<Arc<tokio_rustls::rustls::ClientConfig>> {
    use tokio_rustls::rustls;
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    // Also trust the OS store (internal mail servers with a private CA).
    for c in rustls_native_certs::load_native_certs().certs {
        let _ = roots.add(c);
    }
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

pub struct ImapOptions {
    pub mailbox: String,
    pub mark_read: bool,
    /// Process only messages with a UID above this (None = start with unread mail).
    pub after_uid: Option<u32>,
    pub max: usize,
    /// Include attachment contents as file objects (otherwise names and sizes only).
    pub attachment_contents: bool,
}

/// Fetches new messages. Returns (items, highest UID seen, UIDVALIDITY).
pub async fn fetch_new_mail(state: &AppState, cred: &Value, opt: &ImapOptions, phi: bool) -> Result<(Vec<Value>, Option<u32>, Option<u32>)> {
    let host = s(cred, "host");
    if host.is_empty() {
        bail!("the IMAP credential has no host");
    }
    Policy::load(state).check_host(&host, phi)?;
    let tls = s(cred, "security") != "none";
    let port: u16 = s(cred, "port").parse().unwrap_or(if tls { 993 } else { 143 });
    let tcp = tokio::time::timeout(Duration::from_secs(20), tokio::net::TcpStream::connect((host.as_str(), port)))
        .await
        .map_err(|_| anyhow!("IMAP: connection to {host}:{port} timed out"))?
        .with_context(|| format!("IMAP: can't connect to {host}:{port}"))?;
    let stream: Box<dyn Io> = if tls {
        let name = tokio_rustls::rustls::pki_types::ServerName::try_from(host.clone()).map_err(|e| anyhow!("bad host name: {e}"))?;
        Box::new(tokio_rustls::TlsConnector::from(tls_config()?).connect(name, tcp).await.context("IMAP TLS handshake")?)
    } else {
        Box::new(tcp)
    };
    let mut client = async_imap::Client::new(stream);
    let _greeting = client.read_response().await;
    let mut session = client.login(s(cred, "username"), s(cred, "password")).await.map_err(|(e, _)| anyhow!("IMAP login failed: {e}"))?;
    let mailbox = if opt.mailbox.trim().is_empty() { "INBOX" } else { opt.mailbox.trim() };
    let mb = session.select(mailbox).await.map_err(|e| anyhow!("IMAP: can't open mailbox '{mailbox}': {e}"))?;
    let query = match opt.after_uid {
        Some(u) => format!("UID {}:*", u + 1),
        None => "UNSEEN".to_string(),
    };
    let mut uids: Vec<u32> = session.uid_search(&query).await.map_err(|e| anyhow!("IMAP search: {e}"))?.into_iter().collect();
    // `UID n:*` always returns the last message even when it's older than n
    if let Some(u) = opt.after_uid {
        uids.retain(|x| *x > u);
    }
    uids.sort_unstable();
    uids.truncate(opt.max);
    let mut items = vec![];
    let mut max_uid = opt.after_uid;
    if !uids.is_empty() {
        let set = uids.iter().map(|u| u.to_string()).collect::<Vec<_>>().join(",");
        {
            let mut fetches = session.uid_fetch(&set, "(UID BODY.PEEK[])").await.map_err(|e| anyhow!("IMAP fetch: {e}"))?;
            while let Some(f) = fetches.next().await {
                let f = f.map_err(|e| anyhow!("IMAP fetch: {e}"))?;
                let uid = f.uid.unwrap_or(0);
                if let Some(raw) = f.body() {
                    items.push(parse_message(raw, uid, opt.attachment_contents));
                }
                max_uid = Some(max_uid.map_or(uid, |m| m.max(uid)));
            }
        }
        if opt.mark_read {
            let mut st = session.uid_store(&set, "+FLAGS (\\Seen)").await.map_err(|e| anyhow!("IMAP store: {e}"))?;
            while st.next().await.is_some() {}
        }
    } else if opt.after_uid.is_none() {
        // nothing unread: start from the newest message from now on
        max_uid = mb.uid_next.map(|n| n.saturating_sub(1));
    }
    let _ = session.logout().await;
    items.sort_by_key(|i| i["uid"].as_u64());
    Ok((items, max_uid, mb.uid_validity))
}

pub fn parse_message(raw: &[u8], uid: u32, attachment_contents: bool) -> Value {
    let msg = mail_parser::MessageParser::default().parse(raw);
    let Some(m) = msg else {
        return json!({ "uid": uid, "error": "unparseable message" });
    };
    let addrs = |a: Option<&mail_parser::Address>| -> Vec<String> {
        a.map(|a| a.iter().filter_map(|x| x.address().map(String::from)).collect()).unwrap_or_default()
    };
    let mut text = m.body_text(0).map(|t| t.to_string()).unwrap_or_default();
    if text.len() > 100_000 {
        let mut cut = 100_000;
        while !text.is_char_boundary(cut) {
            cut -= 1;
        }
        text.truncate(cut);
    }
    json!({
        "uid": uid,
        "messageId": m.message_id(),
        "from": addrs(m.from()).first().cloned().unwrap_or_default(),
        "fromName": m.from().and_then(|a| a.first()).and_then(|a| a.name()).map(String::from),
        "to": addrs(m.to()),
        "cc": addrs(m.cc()),
        "subject": m.subject().unwrap_or(""),
        "date": m.date().map(|d| d.to_rfc3339()),
        "text": text,
        "attachments": m.attachments().map(|a| {
            let name = a.attachment_name().unwrap_or("attachment");
            let mime = a.content_type().map(|c| match c.subtype() { Some(s) => format!("{}/{s}", c.ctype()), None => c.ctype().to_string() });
            let bytes = a.contents();
            if attachment_contents && bytes.len() <= crate::files::max_bytes() {
                let mut f = crate::files::file_value(name, mime.as_deref(), bytes);
                f["name"] = json!(name);
                f
            } else {
                json!({ "name": name, "fileName": name, "mimeType": mime.unwrap_or_else(|| crate::files::mime_for(name, bytes)), "size": bytes.len(),
                        "tooLarge": attachment_contents })
            }
        }).collect::<Vec<_>>(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_mail() {
        let raw = b"From: \"Lab\" <lab@hospital.org>\r\nTo: it@delta.org, ops@delta.org\r\nSubject: Results ready\r\nMessage-ID: <1@x>\r\nDate: Tue, 1 Dec 2026 10:00:00 -0600\r\n\r\nHello there\r\n";
        let v = parse_message(raw, 7, true);
        assert_eq!(v["from"], "lab@hospital.org");
        assert_eq!(v["fromName"], "Lab");
        assert_eq!(v["to"], json!(["it@delta.org", "ops@delta.org"]));
        assert_eq!(v["subject"], "Results ready");
        assert!(v["text"].as_str().unwrap().contains("Hello there"));
    }

    #[test]
    fn attachments_carry_their_contents() {
        let raw = b"From: lab@hospital.org\r\nSubject: Report\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=XX\r\n\r\n--XX\r\nContent-Type: text/plain\r\n\r\nSee attached\r\n--XX\r\nContent-Type: application/pdf; name=\"lab.pdf\"\r\nContent-Disposition: attachment; filename=\"lab.pdf\"\r\nContent-Transfer-Encoding: base64\r\n\r\nJVBERi0xLjQgdGVzdA==\r\n--XX--\r\n";
        let v = parse_message(raw, 1, true);
        let a = &v["attachments"][0];
        assert_eq!((a["fileName"].as_str(), a["mimeType"].as_str(), a["size"].as_u64()), (Some("lab.pdf"), Some("application/pdf"), Some(13)));
        assert_eq!(crate::files::from_value(a).unwrap().bytes, b"%PDF-1.4 test");
        let v = parse_message(raw, 1, false);
        assert!(v["attachments"][0].get("data").is_none() && v["attachments"][0]["size"] == 13);
    }

    #[test]
    fn address_lists() {
        assert_eq!(mailboxes("a@x.org; B <b@y.org>,").unwrap().len(), 2);
        assert!(mailboxes("not an address").is_err());
    }
}
