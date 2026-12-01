//! Healthcare interoperability: FHIR R4 REST client (with SMART Backend Services
//! and OAuth2 client-credentials auth), HL7 v2 parsing/building/ACKs, and MLLP
//! (send, and a listener used by the HL7 trigger).

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Map, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::AppState;

fn s(v: &Value, k: &str) -> String {
    v[k].as_str().unwrap_or("").trim().to_string()
}

// ------------------------------------------------------------------ OAuth tokens (cached)

static TOKENS: Mutex<Option<HashMap<String, (String, Instant)>>> = Mutex::new(None);

fn cached_token(key: &str) -> Option<String> {
    let g = TOKENS.lock().unwrap_or_else(|p| p.into_inner());
    g.as_ref()?.get(key).filter(|(_, exp)| Instant::now() < *exp).map(|(t, _)| t.clone())
}

fn store_token(key: &str, token: &str, expires_in: u64) {
    let mut g = TOKENS.lock().unwrap_or_else(|p| p.into_inner());
    g.get_or_insert_with(HashMap::new)
        .insert(key.to_string(), (token.to_string(), Instant::now() + Duration::from_secs(expires_in.saturating_sub(60).max(30))));
}

/// OAuth2 client-credentials token: with a client secret, or (SMART Backend Services)
/// a JWT client assertion signed with the client's private key (RS384).
pub async fn client_credentials_token(state: &AppState, cache_key: &str, token_url: &str, client_id: &str, secret: &str, private_key_pem: &str, scope: &str, phi: bool) -> Result<String> {
    if let Some(t) = cached_token(cache_key) {
        return Ok(t);
    }
    let mut form: Vec<(&str, String)> = vec![("grant_type", "client_credentials".into())];
    if !scope.is_empty() {
        form.push(("scope", scope.to_string()));
    }
    if !private_key_pem.trim().is_empty() {
        let now = chrono::Utc::now().timestamp();
        let claims = json!({ "iss": client_id, "sub": client_id, "aud": token_url, "jti": uuid::Uuid::new_v4().to_string(), "iat": now, "exp": now + 290 });
        let key = jsonwebtoken::EncodingKey::from_rsa_pem(private_key_pem.trim().as_bytes()).map_err(|e| anyhow!("private key: {e}"))?;
        let jwt = jsonwebtoken::encode(&jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS384), &claims, &key)?;
        form.push(("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer".into()));
        form.push(("client_assertion", jwt));
    } else {
        form.push(("client_id", client_id.to_string()));
        form.push(("client_secret", secret.to_string()));
    }
    let req = state.http_no_redirect.post(token_url).form(&form).timeout(Duration::from_secs(20)).build()?;
    let resp = crate::outbound::send(state, req, phi).await?;
    let status = resp.status();
    let v: Value = resp.json().await.unwrap_or(Value::Null);
    if !status.is_success() {
        bail!("token endpoint answered HTTP {}: {}", status.as_u16(), v["error_description"].as_str().or(v["error"].as_str()).unwrap_or(""));
    }
    let t = v["access_token"].as_str().ok_or_else(|| anyhow!("no access_token in the token response"))?;
    store_token(cache_key, t, v["expires_in"].as_u64().unwrap_or(300));
    Ok(t.to_string())
}

// ------------------------------------------------------------------ FHIR

pub struct FhirCall {
    pub method: reqwest::Method,
    /// Relative to the base URL ("Patient/123", "Observation?patient=123") or absolute (paging links).
    pub path: String,
    pub body: Option<Value>,
    pub content_type: &'static str,
}

/// Calls the FHIR server described by a `fhir` credential:
/// {baseUrl, auth: none|bearer|basic|clientCredentials|smartBackend, token, username, password,
///  tokenUrl, clientId, clientSecret, privateKey, scope}.
pub async fn fhir_request(state: &AppState, cred_id: &str, cred: &Value, call: FhirCall, phi: bool) -> Result<(u16, Value)> {
    let base = s(cred, "baseUrl").trim_end_matches('/').to_string();
    if base.is_empty() {
        bail!("the FHIR credential has no base URL");
    }
    let url = if call.path.starts_with("http://") || call.path.starts_with("https://") {
        if !call.path.starts_with(&base) {
            bail!("refusing to follow a link outside the FHIR server ({})", call.path);
        }
        call.path.clone()
    } else {
        format!("{base}/{}", call.path.trim_start_matches('/'))
    };
    let mut rb = state.http_no_redirect.request(call.method.clone(), &url).header("Accept", "application/fhir+json").timeout(Duration::from_secs(60));
    match s(cred, "auth").as_str() {
        "bearer" => rb = rb.bearer_auth(s(cred, "token")),
        "basic" => rb = rb.basic_auth(s(cred, "username"), Some(s(cred, "password"))),
        "clientCredentials" | "smartBackend" => {
            let pk = if s(cred, "auth") == "smartBackend" { cred["privateKey"].as_str().unwrap_or("").to_string() } else { String::new() };
            if s(cred, "auth") == "smartBackend" && pk.trim().is_empty() {
                bail!("SMART Backend Services needs the client's private key");
            }
            let token = client_credentials_token(state, &format!("fhir:{cred_id}"), &s(cred, "tokenUrl"), &s(cred, "clientId"), &s(cred, "clientSecret"), &pk, &s(cred, "scope"), phi).await?;
            rb = rb.bearer_auth(token);
        }
        _ => {}
    }
    if let Some(b) = &call.body {
        rb = rb.header("Content-Type", call.content_type).body(serde_json::to_vec(b)?);
    }
    let resp = crate::outbound::send(state, rb.build()?, phi).await?;
    let status = resp.status().as_u16();
    let text = resp.text().await.unwrap_or_default();
    let body: Value = if text.trim().is_empty() { Value::Null } else { serde_json::from_str(&text).unwrap_or(Value::String(text)) };
    if status >= 400 {
        bail!("FHIR HTTP {status}: {}", outcome_message(&body));
    }
    Ok((status, body))
}

/// Human-readable text from an OperationOutcome.
pub fn outcome_message(v: &Value) -> String {
    if v["resourceType"] == "OperationOutcome" {
        let msgs: Vec<String> = v["issue"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|i| {
                        let d = i["diagnostics"].as_str().or(i["details"]["text"].as_str()).unwrap_or("");
                        format!("{} {}: {d}", i["severity"].as_str().unwrap_or(""), i["code"].as_str().unwrap_or(""))
                    })
                    .collect()
            })
            .unwrap_or_default();
        return msgs.join("; ");
    }
    match v {
        Value::String(s) => s.chars().take(300).collect(),
        other => other.to_string().chars().take(300).collect(),
    }
}

/// Resources inside a search Bundle, and its `next` link.
pub fn bundle_entries(bundle: &Value) -> (Vec<Value>, Option<String>) {
    let entries = bundle["entry"].as_array().map(|a| a.iter().filter_map(|e| e.get("resource").cloned()).collect()).unwrap_or_default();
    let next = bundle["link"].as_array().and_then(|l| l.iter().find(|x| x["relation"] == "next")).and_then(|x| x["url"].as_str()).map(String::from);
    (entries, next)
}

// ------------------------------------------------------------------ HL7 v2

pub struct Delims {
    pub field: char,
    pub component: char,
    pub repetition: char,
    pub escape: char,
    pub sub: char,
}

impl Default for Delims {
    fn default() -> Self {
        Delims { field: '|', component: '^', repetition: '~', escape: '\\', sub: '&' }
    }
}

pub fn unescape(v: &str, d: &Delims) -> String {
    if !v.contains(d.escape) {
        return v.to_string();
    }
    let e = d.escape;
    v.replace(&format!("{e}F{e}"), &d.field.to_string())
        .replace(&format!("{e}S{e}"), &d.component.to_string())
        .replace(&format!("{e}R{e}"), &d.repetition.to_string())
        .replace(&format!("{e}T{e}"), &d.sub.to_string())
        .replace(&format!("{e}.br{e}"), "\n")
        .replace(&format!("{e}E{e}"), &e.to_string())
}

pub fn escape(v: &str, d: &Delims) -> String {
    let e = d.escape;
    let mut out = String::new();
    for c in v.chars() {
        if c == e {
            out.push_str(&format!("{e}E{e}"));
        } else if c == d.field {
            out.push_str(&format!("{e}F{e}"));
        } else if c == d.component {
            out.push_str(&format!("{e}S{e}"));
        } else if c == d.repetition {
            out.push_str(&format!("{e}R{e}"));
        } else if c == d.sub {
            out.push_str(&format!("{e}T{e}"));
        } else if c == '\r' || c == '\n' {
            out.push_str(&format!("{e}.br{e}"));
        } else {
            out.push(c);
        }
    }
    out
}

/// Parses an HL7 v2 message into an item:
/// `{messageType, triggerEvent, controlId, version, sendingApp, sendingFacility, receivingApp, receivingFacility,
///   patient: {id, name: {family, given}, dob, sex}, values: {"PID.5.1": "DOE", …}, segments: [{name, fields}], raw}`.
/// `values` holds the first occurrence of each segment, as `SEG.field`, `SEG.field.component`.
pub fn parse_hl7(raw: &str) -> Result<Value> {
    let text = raw.trim_matches(|c| c == '\u{0b}' || c == '\u{1c}' || c == '\r' || c == '\n' || c == ' ');
    if !text.starts_with("MSH") || text.len() < 8 {
        bail!("not an HL7 v2 message (it must start with MSH)");
    }
    let chars: Vec<char> = text.chars().collect();
    let enc: Vec<char> = text[4..].chars().take_while(|c| *c != chars[3]).collect();
    let d = Delims {
        field: chars[3],
        component: *enc.first().unwrap_or(&'^'),
        repetition: *enc.get(1).unwrap_or(&'~'),
        escape: *enc.get(2).unwrap_or(&'\\'),
        sub: *enc.get(3).unwrap_or(&'&'),
    };
    let mut segments = vec![];
    let mut values = Map::new();
    let mut seen = std::collections::HashSet::new();
    for line in text.split(['\r', '\n']).map(str::trim_end).filter(|l| l.len() >= 3) {
        let name = &line[..3];
        let mut fields: Vec<String> = line.split(d.field).map(String::from).collect();
        if name == "MSH" {
            // MSH-1 is the field separator itself; MSH-2 the encoding characters.
            fields.insert(1, d.field.to_string());
        }
        let first = seen.insert(name.to_string());
        for (i, f) in fields.iter().enumerate().skip(1) {
            if f.is_empty() || !first {
                continue;
            }
            let is_enc = name == "MSH" && i <= 2;
            values.insert(format!("{name}.{i}"), json!(if is_enc { f.clone() } else { unescape(f, &d) }));
            if is_enc {
                continue;
            }
            let first_rep = f.split(d.repetition).next().unwrap_or("");
            let comps: Vec<&str> = first_rep.split(d.component).collect();
            if comps.len() > 1 {
                for (j, c) in comps.iter().enumerate() {
                    if !c.is_empty() {
                        values.insert(format!("{name}.{i}.{}", j + 1), json!(unescape(c, &d)));
                    }
                }
            }
        }
        segments.push(json!({ "name": name, "fields": fields.iter().skip(1).map(|f| unescape(f, &d)).collect::<Vec<_>>() }));
    }
    let v = |k: &str| values.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
    let msg_type = values.get("MSH.9").and_then(|x| x.as_str()).unwrap_or("").to_string();
    Ok(json!({
        "messageType": msg_type,
        "messageCode": v("MSH.9.1"),
        "triggerEvent": v("MSH.9.2"),
        "controlId": v("MSH.10"),
        "version": v("MSH.12"),
        "sendingApp": v("MSH.3"),
        "sendingFacility": v("MSH.4"),
        "receivingApp": v("MSH.5"),
        "receivingFacility": v("MSH.6"),
        "patient": {
            "id": if v("PID.3.1").is_empty() { v("PID.3") } else { v("PID.3.1") },
            "name": { "family": v("PID.5.1"), "given": v("PID.5.2") },
            "dob": v("PID.7"),
            "sex": v("PID.8"),
        },
        "values": values,
        "segments": segments,
        "raw": text.replace('\n', "\r"),
    }))
}

/// Builds a message from `[{name, fields: [..]}]` (fields as strings, or arrays of components).
pub fn build_hl7(segments: &[Value]) -> Result<String> {
    let d = Delims::default();
    let mut out = vec![];
    for seg in segments {
        let name = seg["name"].as_str().ok_or_else(|| anyhow!("every segment needs a name"))?;
        if name.len() != 3 {
            bail!("segment names have 3 characters ('{name}')");
        }
        let fields: Vec<String> = seg["fields"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|f| match f {
                        Value::Array(c) => c.iter().map(|x| escape(&crate::expr::value_to_string(x), &d)).collect::<Vec<_>>().join("^"),
                        other => escape(&crate::expr::value_to_string(other), &d),
                    })
                    .collect()
            })
            .unwrap_or_default();
        if name == "MSH" {
            // fields[0] = MSH-2 ... callers give fields starting at MSH-3
            out.push(format!("MSH|^~\\&|{}", fields.join("|")));
        } else {
            out.push(format!("{name}|{}", fields.join("|")));
        }
    }
    Ok(out.join("\r"))
}

/// An ACK (AA = accepted, AE = error, AR = rejected) for a parsed message.
pub fn ack_for(msg: &Value, code: &str, text: &str) -> String {
    let d = Delims::default();
    let v = |k: &str| msg["values"][k].as_str().unwrap_or("").to_string();
    let now = chrono::Local::now().format("%Y%m%d%H%M%S");
    let trigger = v("MSH.9.2");
    format!(
        "MSH|^~\\&|{}|{}|{}|{}|{now}||ACK^{trigger}^ACK|ACK{}|P|{}\rMSA|{code}|{}|{}",
        v("MSH.5"),
        v("MSH.6"),
        v("MSH.3"),
        v("MSH.4"),
        v("MSH.10"),
        if v("MSH.12").is_empty() { "2.5".into() } else { v("MSH.12") },
        v("MSH.10"),
        escape(text, &d)
    )
}

pub fn mllp_frame(msg: &str) -> Vec<u8> {
    let mut b = vec![0x0b];
    b.extend(msg.as_bytes());
    b.extend([0x1c, 0x0d]);
    b
}

/// Reads one MLLP frame (max 10 MB).
pub async fn mllp_read<R: tokio::io::AsyncRead + Unpin>(r: &mut R) -> Result<Option<String>> {
    let mut buf = vec![];
    let mut started = false;
    let mut byte = [0u8; 1];
    loop {
        if r.read(&mut byte).await? == 0 {
            return if started { bail!("connection closed mid-message") } else { Ok(None) };
        }
        match byte[0] {
            0x0b if !started => started = true,
            0x1c if started => {
                let _ = r.read(&mut byte).await; // trailing CR
                return Ok(Some(String::from_utf8_lossy(&buf).to_string()));
            }
            b if started => {
                buf.push(b);
                if buf.len() > 10 * 1024 * 1024 {
                    bail!("HL7 message larger than 10 MB");
                }
            }
            _ => {}
        }
    }
}

/// Sends a message over MLLP and waits for the ACK.
pub async fn mllp_send(state: &AppState, host: &str, port: u16, msg: &str, phi: bool) -> Result<Value> {
    crate::outbound::Policy::load(state).check_host(host, phi)?;
    let mut stream = tokio::time::timeout(Duration::from_secs(20), tokio::net::TcpStream::connect((host, port)))
        .await
        .map_err(|_| anyhow!("MLLP: connection to {host}:{port} timed out"))?
        .with_context(|| format!("MLLP: can't connect to {host}:{port}"))?;
    stream.write_all(&mllp_frame(msg)).await?;
    let ack = tokio::time::timeout(Duration::from_secs(60), mllp_read(&mut stream))
        .await
        .map_err(|_| anyhow!("MLLP: no ACK within 60 s"))??
        .ok_or_else(|| anyhow!("MLLP: connection closed without an ACK"))?;
    let parsed = parse_hl7(&ack)?;
    let code = parsed["values"]["MSA.1"].as_str().unwrap_or("").to_string();
    Ok(json!({ "ackCode": code, "accepted": code == "AA" || code == "CA", "ackText": parsed["values"]["MSA.3"], "ack": parsed["raw"] }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ADT: &str = "MSH|^~\\&|EPIC|DELTA|N8R|IT|20261201103000||ADT^A01|MSG0001|P|2.5\rEVN|A01|20261201103000\rPID|1||12345^^^DELTA^MR||DOE^JOHN^Q||19800115|M|||1 MAIN ST^^CLEVELAND^MS^38732\rPV1|1|I|3B^301^A";

    #[test]
    fn parses_adt() {
        let v = parse_hl7(ADT).unwrap();
        assert_eq!(v["messageType"], "ADT^A01");
        assert_eq!(v["triggerEvent"], "A01");
        assert_eq!(v["controlId"], "MSG0001");
        assert_eq!(v["patient"]["id"], "12345");
        assert_eq!(v["patient"]["name"]["family"], "DOE");
        assert_eq!(v["values"]["PV1.3.1"], "3B");
        assert_eq!(v["values"]["MSH.2"], "^~\\&");
        assert_eq!(v["segments"].as_array().unwrap().len(), 4);
    }

    #[test]
    fn escapes_roundtrip() {
        let d = Delims::default();
        let raw = "a|b^c&d~e\\f";
        assert_eq!(unescape(&escape(raw, &d), &d), raw);
        let built = build_hl7(&[json!({"name": "MSH", "fields": ["N8R", "IT", "LAB", "DELTA", "20261201", "", ["ORU", "R01"], "1", "P", "2.5"]}), json!({"name": "OBX", "fields": ["1", "TX", "", "", "Na^K|high"]})]).unwrap();
        let p = parse_hl7(&built).unwrap();
        assert_eq!(p["messageType"], "ORU^R01");
        assert_eq!(p["values"]["OBX.5"], "Na^K|high");
    }

    #[test]
    fn ack_and_framing() {
        let msg = parse_hl7(ADT).unwrap();
        let ack = parse_hl7(&ack_for(&msg, "AA", "ok")).unwrap();
        assert_eq!(ack["values"]["MSA.1"], "AA");
        assert_eq!(ack["values"]["MSA.2"], "MSG0001");
        assert_eq!(ack["receivingApp"], "EPIC");
        let f = mllp_frame("MSH|x");
        assert_eq!((f[0], f[f.len() - 2], f[f.len() - 1]), (0x0b, 0x1c, 0x0d));
    }

    #[tokio::test]
    async fn mllp_read_frames() {
        let data = [mllp_frame("MSH|one"), mllp_frame("MSH|two")].concat();
        let mut r = &data[..];
        assert_eq!(mllp_read(&mut r).await.unwrap().unwrap(), "MSH|one");
        assert_eq!(mllp_read(&mut r).await.unwrap().unwrap(), "MSH|two");
        assert!(mllp_read(&mut r).await.unwrap().is_none());
    }

    #[test]
    fn bundles_and_outcomes() {
        let b = json!({"resourceType": "Bundle", "entry": [{"resource": {"id": "1"}}], "link": [{"relation": "next", "url": "https://f/x?page=2"}]});
        let (e, n) = bundle_entries(&b);
        assert_eq!(e.len(), 1);
        assert_eq!(n.as_deref(), Some("https://f/x?page=2"));
        let oo = json!({"resourceType": "OperationOutcome", "issue": [{"severity": "error", "code": "not-found", "diagnostics": "Patient/9 is gone"}]});
        assert_eq!(outcome_message(&oo), "error not-found: Patient/9 is gone");
    }
}
