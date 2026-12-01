//! Outbound network policy for nodes that call other systems, and syslog
//! forwarding of the audit log.
//!
//! Policy (Settings → Outbound network, admins):
//! * `mode = "enforce"`: nodes may only reach hosts on the allow-list.
//! * Workflows tagged **contains PHI** may only reach hosts marked *approved for
//!   PHI* (e.g. covered by a BAA), whatever the mode.
//! * Cloud metadata endpoints are always blocked unless explicitly allowed.

use std::net::IpAddr;

use anyhow::{anyhow, bail, Result};
use serde::{Deserialize, Serialize};

use crate::AppState;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default, rename_all = "camelCase")]
pub struct HostRule {
    /// `api.example.org`, or `*.example.org` for any subdomain.
    pub pattern: String,
    /// Approved to receive PHI (e.g. a BAA is in place).
    pub phi: bool,
    pub note: String,
}

impl Default for HostRule {
    fn default() -> Self {
        HostRule { pattern: String::new(), phi: false, note: String::new() }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default, rename_all = "camelCase")]
pub struct Policy {
    /// "off" or "enforce".
    pub mode: String,
    pub hosts: Vec<HostRule>,
}

impl Default for Policy {
    fn default() -> Self {
        Policy { mode: "off".into(), hosts: vec![] }
    }
}

impl Policy {
    pub fn load(state: &AppState) -> Policy {
        let mut p: Policy = state.db.get_setting("outbound").ok().flatten().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
        // Extra hosts from the environment (not PHI-approved).
        if let Ok(v) = std::env::var("N8R_OUTBOUND_ALLOWLIST") {
            for h in v.split(',').map(str::trim).filter(|h| !h.is_empty()) {
                if !p.hosts.iter().any(|r| r.pattern.eq_ignore_ascii_case(h)) {
                    p.hosts.push(HostRule { pattern: h.to_lowercase(), phi: false, note: "N8R_OUTBOUND_ALLOWLIST".into() });
                }
            }
        }
        p
    }

    pub fn validate(&self) -> Result<()> {
        if !["off", "enforce"].contains(&self.mode.as_str()) {
            bail!("mode must be off or enforce");
        }
        for h in &self.hosts {
            let p = h.pattern.trim();
            let body = p.strip_prefix("*.").unwrap_or(p);
            if body.is_empty() || !body.chars().all(|c| c.is_ascii_alphanumeric() || ".-:[]".contains(c)) {
                bail!("'{p}' isn't a host name pattern (use api.example.org or *.example.org)");
            }
        }
        Ok(())
    }

    fn rule_for(&self, host: &str) -> Option<&HostRule> {
        let host = host.trim_end_matches('.').to_lowercase();
        self.hosts.iter().find(|r| {
            let p = r.pattern.trim().to_lowercase();
            match p.strip_prefix("*.") {
                Some(suffix) => host.ends_with(&format!(".{suffix}")),
                None => host == p,
            }
        })
    }

    /// Checks a host reached by a non-HTTP protocol (SMTP, IMAP, SFTP, databases…).
    pub fn check_host(&self, host: &str, phi: bool) -> Result<()> {
        let h = host.trim();
        let h = if h.contains(':') && !h.starts_with('[') && h.parse::<std::net::Ipv6Addr>().is_ok() { format!("[{h}]") } else { h.to_string() };
        self.check(&format!("https://{h}/"), phi)
    }

    /// Checks one URL. `phi` = the workflow is tagged as containing PHI.
    pub fn check(&self, url: &str, phi: bool) -> Result<()> {
        let u = reqwest::Url::parse(url).map_err(|e| anyhow!("bad URL: {e}"))?;
        if !matches!(u.scheme(), "http" | "https") {
            bail!("only http and https URLs are allowed");
        }
        let host = u.host_str().ok_or_else(|| anyhow!("URL has no host"))?.trim_matches(|c| c == '[' || c == ']').to_lowercase();
        let rule = self.rule_for(&host);
        if rule.is_none() && is_metadata(&host) {
            bail!("{host} is a cloud metadata endpoint and is blocked (add it to the allow-list if you really need it)");
        }
        if phi && !rule.map(|r| r.phi).unwrap_or(false) {
            bail!("this workflow is tagged as containing PHI, and {host} isn't approved for PHI (Settings → Outbound network)");
        }
        if self.mode == "enforce" && rule.is_none() {
            bail!("{host} isn't on the outbound allow-list (Settings → Outbound network)");
        }
        Ok(())
    }
}

fn is_metadata(host: &str) -> bool {
    if ["metadata.google.internal", "metadata", "instance-data"].contains(&host) {
        return true;
    }
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => v4.octets()[0] == 169 && v4.octets()[1] == 254 || v4.octets() == [100, 100, 100, 200],
        Ok(IpAddr::V6(v6)) => v6.segments()[0] == 0xfd00 && v6.segments()[7] == 0x254 || (v6.segments()[0] & 0xffc0) == 0xfe80,
        Err(_) => false,
    }
}

/// Sends a request following up to 5 redirects by hand, checking every hop
/// against the policy (so a redirect can't escape the allow-list).
pub async fn send(state: &AppState, mut req: reqwest::Request, phi: bool) -> Result<reqwest::Response> {
    let policy = Policy::load(state);
    for _ in 0..=5 {
        policy.check(req.url().as_str(), phi)?;
        let retry = req.try_clone();
        let resp = state.http_no_redirect.execute(req).await.map_err(|e| anyhow!("request failed: {e}"))?;
        if !resp.status().is_redirection() {
            return Ok(resp);
        }
        let loc = resp.headers().get(reqwest::header::LOCATION).and_then(|v| v.to_str().ok()).map(String::from);
        let (Some(loc), Some(mut next)) = (loc, retry) else { return Ok(resp) };
        let url = resp.url().join(&loc).map_err(|e| anyhow!("bad redirect: {e}"))?;
        // 303 (and 301/302 for POST, like browsers) switch to GET without a body.
        let s = resp.status().as_u16();
        if s == 303 || ((s == 301 || s == 302) && next.method() == reqwest::Method::POST) {
            *next.method_mut() = reqwest::Method::GET;
            *next.body_mut() = None;
        }
        if url.host_str() != next.url().host_str() {
            next.headers_mut().remove(reqwest::header::AUTHORIZATION);
        }
        *next.url_mut() = url;
        req = next;
    }
    bail!("too many redirects")
}

// ------------------------------------------------------------------ syslog

/// Forwards audit events to a syslog collector (RFC 5424) without blocking callers.
pub struct Syslog {
    tx: tokio::sync::mpsc::UnboundedSender<String>,
}

impl Syslog {
    /// `N8R_SYSLOG_ADDR`: `udp://host:514` (default scheme) or `tcp://host:601`.
    pub fn from_env() -> Option<Syslog> {
        let raw = std::env::var("N8R_SYSLOG_ADDR").ok().filter(|s| !s.trim().is_empty())?;
        let (tcp, addr) = match raw.trim().split_once("://") {
            Some(("tcp", a)) => (true, a.to_string()),
            Some((_, a)) => (false, a.to_string()),
            None => (false, raw.trim().to_string()),
        };
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            let mut tcp_conn: Option<tokio::net::TcpStream> = None;
            let udp = if tcp { None } else { tokio::net::UdpSocket::bind("0.0.0.0:0").await.ok() };
            while let Some(msg) = rx.recv().await {
                if let Some(sock) = &udp {
                    let _ = sock.send_to(msg.as_bytes(), &addr).await;
                    continue;
                }
                for _ in 0..2 {
                    if tcp_conn.is_none() {
                        tcp_conn = tokio::net::TcpStream::connect(&addr).await.ok();
                    }
                    let Some(c) = tcp_conn.as_mut() else { break };
                    // RFC 6587 octet counting
                    if c.write_all(format!("{} {msg}", msg.len()).as_bytes()).await.is_ok() {
                        break;
                    }
                    tcp_conn = None;
                }
            }
        });
        tracing::info!("forwarding the audit log to syslog at {raw}");
        Some(Syslog { tx })
    }

    pub fn send(&self, ts: &str, actor: &str, action: &str, target: &str, detail: &str, ip: Option<&str>, hash: &str) {
        let _ = self.tx.send(format_rfc5424(ts, actor, action, target, detail, ip, hash));
    }
}

fn sd(v: &str) -> String {
    v.replace('\\', "\\\\").replace('"', "\\\"").replace(']', "\\]")
}

/// Facility 13 (log audit), severity 5 (notice).
pub fn format_rfc5424(ts: &str, actor: &str, action: &str, target: &str, detail: &str, ip: Option<&str>, hash: &str) -> String {
    let host = std::env::var("COMPUTERNAME").or_else(|_| std::env::var("HOSTNAME")).unwrap_or_else(|_| "-".into());
    format!(
        "<109>1 {ts} {host} n8r - {action} [n8r@32473 actor=\"{}\" target=\"{}\" ip=\"{}\" hash=\"{}\"] {}",
        sd(actor),
        sd(target),
        sd(ip.unwrap_or("")),
        sd(hash),
        detail.replace('\n', " ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(mode: &str) -> Policy {
        Policy {
            mode: mode.into(),
            hosts: vec![
                HostRule { pattern: "api.partner.org".into(), phi: true, note: String::new() },
                HostRule { pattern: "*.example.com".into(), phi: false, note: String::new() },
            ],
        }
    }

    #[test]
    fn allow_list_and_phi_rules() {
        let off = policy("off");
        assert!(off.check("https://anything.net/x", false).is_ok());
        assert!(off.check("http://169.254.169.254/latest/meta-data", false).is_err());
        assert!(off.check("https://anything.net/x", true).unwrap_err().to_string().contains("approved for PHI"));
        assert!(off.check("https://api.partner.org/fhir", true).is_ok());
        assert!(off.check("https://www.example.com", true).is_err(), "allowed but not PHI-approved");

        let on = policy("enforce");
        assert!(on.check("https://www.example.com/a", false).is_ok());
        assert!(on.check("https://example.com/a", false).is_err(), "*.x doesn't match the apex");
        assert!(on.check("https://evil.net", false).unwrap_err().to_string().contains("allow-list"));
        assert!(on.check("ftp://api.partner.org", false).is_err());
        assert!(on.validate().is_ok());
        assert!(Policy { mode: "on".into(), hosts: vec![] }.validate().is_err());
    }

    #[test]
    fn syslog_format() {
        let m = format_rfc5424("2026-01-01T00:00:00Z", "a@b", "auth.login", "u1", "with MFA", Some("10.0.0.1"), "abc");
        assert!(m.starts_with("<109>1 2026-01-01T00:00:00Z "));
        assert!(m.contains("n8r - auth.login [n8r@32473 actor=\"a@b\" target=\"u1\" ip=\"10.0.0.1\" hash=\"abc\"] with MFA"));
    }
}
