//! Multi-factor authentication (TOTP, RFC 6238) and single sign-on (OpenID Connect
//! authorization-code flow with PKCE).

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use base64::Engine as _;
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde_json::Value;
use sha2::{Digest, Sha256};

// ------------------------------------------------------------------ TOTP

pub const TOTP_STEP: u64 = 30;
const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::new();
    let (mut buf, mut bits) = (0u32, 0u32);
    for &b in data {
        buf = (buf << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            out.push(B32[((buf >> (bits - 5)) & 31) as usize] as char);
            bits -= 5;
        }
    }
    if bits > 0 {
        out.push(B32[((buf << (5 - bits)) & 31) as usize] as char);
    }
    out
}

pub fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = vec![];
    let (mut buf, mut bits) = (0u32, 0u32);
    for c in s.chars().filter(|c| !c.is_whitespace() && *c != '=') {
        let v = B32.iter().position(|&x| x as char == c.to_ascii_uppercase())? as u32;
        buf = (buf << 5) | v;
        bits += 5;
        if bits >= 8 {
            out.push((buf >> (bits - 8)) as u8);
            bits -= 8;
        }
    }
    Some(out)
}

pub fn new_secret() -> Vec<u8> {
    let mut s = vec![0u8; 20];
    rand::rngs::OsRng.fill_bytes(&mut s);
    s
}

pub fn code_at(secret: &[u8], step: u64) -> u32 {
    let mut mac = Hmac::<sha1::Sha1>::new_from_slice(secret).expect("any key length");
    mac.update(&step.to_be_bytes());
    let h = mac.finalize().into_bytes();
    let o = (h[19] & 0x0f) as usize;
    let bin = ((h[o] as u32 & 0x7f) << 24) | ((h[o + 1] as u32) << 16) | ((h[o + 2] as u32) << 8) | h[o + 3] as u32;
    bin % 1_000_000
}

/// Accepts the current code or one step either side, never a step already used.
/// Returns the matched step so the caller can store it (replay protection).
pub fn verify(secret: &[u8], code: &str, unix: u64, last_step: i64) -> Option<i64> {
    let code: String = code.chars().filter(|c| c.is_ascii_digit()).collect();
    if code.len() != 6 {
        return None;
    }
    let want: u32 = code.parse().ok()?;
    let now = unix / TOTP_STEP;
    for step in [now.saturating_sub(1), now, now + 1] {
        if step as i64 > last_step && code_at(secret, step) == want {
            return Some(step as i64);
        }
    }
    None
}

pub fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub fn otpauth_uri(secret_b32: &str, account: &str) -> String {
    let enc = |s: &str| s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-._~@".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect::<String>();
    format!("otpauth://totp/n8r:{}?secret={secret_b32}&issuer=n8r&algorithm=SHA1&digits=6&period=30", enc(account))
}

pub fn qr_svg(text: &str) -> Result<String> {
    let code = qrcode::QrCode::new(text.as_bytes())?;
    Ok(code.render::<qrcode::render::svg::Color>().min_dimensions(200, 200).quiet_zone(true).build())
}

/// Ten one-time recovery codes like `k7qm-3xz9`.
pub fn recovery_codes() -> Vec<String> {
    (0..10)
        .map(|_| {
            let mut b = [0u8; 5];
            rand::rngs::OsRng.fill_bytes(&mut b);
            let s = base32_encode(&b).to_lowercase();
            format!("{}-{}", &s[..4], &s[4..8])
        })
        .collect()
}

pub fn hash_recovery(code: &str) -> String {
    hex::encode(Sha256::digest(code.trim().to_lowercase().replace(' ', "").as_bytes()))
}

// ------------------------------------------------------------------ pending logins

/// Short-lived server-side state (password-verified logins waiting for a code,
/// OIDC authorization requests). Entries expire after `ttl`.
pub struct Pending<T> {
    ttl: Duration,
    map: Mutex<HashMap<String, (T, Instant, u32)>>,
}

impl<T: Clone> Pending<T> {
    pub fn new(ttl: Duration) -> Self {
        Pending { ttl, map: Mutex::new(HashMap::new()) }
    }

    pub fn insert(&self, value: T) -> String {
        let key = crate::crypto::new_token();
        let mut m = self.map.lock().unwrap_or_else(|p| p.into_inner());
        m.retain(|_, (_, t, _)| t.elapsed() < self.ttl);
        m.insert(key.clone(), (value, Instant::now(), 0));
        key
    }

    pub fn get(&self, key: &str) -> Option<T> {
        let m = self.map.lock().unwrap_or_else(|p| p.into_inner());
        m.get(key).filter(|(_, t, _)| t.elapsed() < self.ttl).map(|(v, _, _)| v.clone())
    }

    pub fn take(&self, key: &str) -> Option<T> {
        let mut m = self.map.lock().unwrap_or_else(|p| p.into_inner());
        m.remove(key).filter(|(_, t, _)| t.elapsed() < self.ttl).map(|(v, _, _)| v)
    }

    /// Counts a failed attempt; drops the entry after `max` failures. Returns false when dropped.
    pub fn fail(&self, key: &str, max: u32) -> bool {
        let mut m = self.map.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(e) = m.get_mut(key) {
            e.2 += 1;
            if e.2 >= max {
                m.remove(key);
                return false;
            }
            return true;
        }
        false
    }
}

// ------------------------------------------------------------------ OIDC

#[derive(Clone, Debug)]
pub struct OidcConfig {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    pub redirect_url: String,
    pub scopes: String,
    pub label: String,
    pub admin_groups: Vec<String>,
    pub allowed_groups: Vec<String>,
    pub auto_create: bool,
}

impl OidcConfig {
    pub fn from_env() -> Option<OidcConfig> {
        let get = |k: &str| std::env::var(k).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
        let list = |k: &str| get(k).map(|v| v.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect()).unwrap_or_default();
        Some(OidcConfig {
            issuer: get("N8R_OIDC_ISSUER")?.trim_end_matches('/').to_string(),
            client_id: get("N8R_OIDC_CLIENT_ID")?,
            client_secret: get("N8R_OIDC_CLIENT_SECRET").unwrap_or_default(),
            redirect_url: get("N8R_OIDC_REDIRECT_URL")?,
            scopes: get("N8R_OIDC_SCOPES").unwrap_or_else(|| "openid email profile".into()),
            label: get("N8R_OIDC_LABEL").unwrap_or_else(|| "Sign in with SSO".into()),
            admin_groups: list("N8R_OIDC_ADMIN_GROUPS"),
            allowed_groups: list("N8R_OIDC_ALLOWED_GROUPS"),
            auto_create: get("N8R_OIDC_AUTO_CREATE").map(|v| v != "false").unwrap_or(true),
        })
    }
}

#[derive(Clone, Debug)]
pub struct OidcRequest {
    pub nonce: String,
    pub verifier: String,
}

#[derive(Debug)]
pub struct OidcIdentity {
    pub email: String,
    pub subject: String,
    pub groups: Vec<String>,
}

#[derive(Default)]
pub struct OidcCache {
    discovery: Mutex<Option<(Value, Instant)>>,
    jwks: Mutex<Option<(Value, Instant)>>,
}

fn b64url(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

async fn cached(http: &reqwest::Client, slot: &Mutex<Option<(Value, Instant)>>, url: &str, force: bool) -> Result<Value> {
    if !force {
        if let Some((v, t)) = slot.lock().unwrap_or_else(|p| p.into_inner()).as_ref() {
            if t.elapsed() < Duration::from_secs(3600) {
                return Ok(v.clone());
            }
        }
    }
    let v: Value = http
        .get(url)
        .timeout(Duration::from_secs(10))
        .send()
        .await
        .with_context(|| format!("fetching {url}"))?
        .error_for_status()?
        .json()
        .await?;
    *slot.lock().unwrap_or_else(|p| p.into_inner()) = Some((v.clone(), Instant::now()));
    Ok(v)
}

impl OidcCache {
    pub async fn discovery(&self, http: &reqwest::Client, cfg: &OidcConfig) -> Result<Value> {
        cached(http, &self.discovery, &format!("{}/.well-known/openid-configuration", cfg.issuer), false).await
    }

    async fn jwks(&self, http: &reqwest::Client, url: &str, force: bool) -> Result<Value> {
        cached(http, &self.jwks, url, force).await
    }
}

/// Builds the authorization URL. Returns (url, request) — store the request under `state`.
pub async fn authorize_url(http: &reqwest::Client, cache: &OidcCache, cfg: &OidcConfig, state: &str) -> Result<(String, OidcRequest)> {
    let d = cache.discovery(http, cfg).await?;
    let endpoint = d["authorization_endpoint"].as_str().ok_or_else(|| anyhow!("discovery document has no authorization_endpoint"))?;
    let verifier = crate::crypto::new_token();
    let challenge = b64url(&Sha256::digest(verifier.as_bytes()));
    let nonce = crate::crypto::new_token();
    let mut url = reqwest::Url::parse(endpoint)?;
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", &cfg.client_id)
        .append_pair("redirect_uri", &cfg.redirect_url)
        .append_pair("scope", &cfg.scopes)
        .append_pair("state", state)
        .append_pair("nonce", &nonce)
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256");
    Ok((url.to_string(), OidcRequest { nonce, verifier }))
}

/// Exchanges the code and validates the ID token (signature via JWKS, issuer,
/// audience, expiry, nonce).
pub async fn complete(http: &reqwest::Client, cache: &OidcCache, cfg: &OidcConfig, code: &str, req: &OidcRequest) -> Result<OidcIdentity> {
    let d = cache.discovery(http, cfg).await?;
    let token_endpoint = d["token_endpoint"].as_str().ok_or_else(|| anyhow!("no token_endpoint"))?;
    let issuer = d["issuer"].as_str().unwrap_or(&cfg.issuer).to_string();
    let mut form = vec![
        ("grant_type", "authorization_code".to_string()),
        ("code", code.to_string()),
        ("redirect_uri", cfg.redirect_url.clone()),
        ("client_id", cfg.client_id.clone()),
        ("code_verifier", req.verifier.clone()),
    ];
    if !cfg.client_secret.is_empty() {
        form.push(("client_secret", cfg.client_secret.clone()));
    }
    let r = http.post(token_endpoint).form(&form).timeout(Duration::from_secs(15)).send().await?;
    let status = r.status();
    let body: Value = r.json().await.unwrap_or(Value::Null);
    if !status.is_success() {
        bail!("token endpoint answered HTTP {}: {}", status.as_u16(), body["error_description"].as_str().or(body["error"].as_str()).unwrap_or(""));
    }
    let id_token = body["id_token"].as_str().ok_or_else(|| anyhow!("no id_token in the token response"))?;
    let claims = validate_id_token(http, cache, &d, &issuer, &cfg.client_id, id_token).await?;
    if claims["nonce"].as_str() != Some(req.nonce.as_str()) {
        bail!("ID token nonce mismatch");
    }
    let email = ["email", "preferred_username", "upn"]
        .iter()
        .find_map(|k| claims[*k].as_str().filter(|v| v.contains('@')))
        .ok_or_else(|| anyhow!("the identity provider didn't send an email address (add the email scope/claim)"))?
        .trim()
        .to_lowercase();
    let mut groups: Vec<String> = vec![];
    for k in ["groups", "roles"] {
        if let Some(a) = claims[k].as_array() {
            groups.extend(a.iter().filter_map(|g| g.as_str().map(String::from)));
        }
    }
    Ok(OidcIdentity { email, subject: claims["sub"].as_str().unwrap_or("").to_string(), groups })
}

async fn validate_id_token(http: &reqwest::Client, cache: &OidcCache, d: &Value, issuer: &str, client_id: &str, token: &str) -> Result<Value> {
    use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
    let header = decode_header(token)?;
    if !matches!(header.alg, Algorithm::RS256 | Algorithm::RS384 | Algorithm::RS512 | Algorithm::PS256 | Algorithm::PS384 | Algorithm::PS512) {
        bail!("unsupported ID token algorithm {:?}", header.alg);
    }
    let jwks_uri = d["jwks_uri"].as_str().ok_or_else(|| anyhow!("no jwks_uri"))?;
    let find = |jwks: &Value| -> Option<(String, String)> {
        jwks["keys"].as_array()?.iter().find(|k| k["kty"] == "RSA" && (header.kid.is_none() || k["kid"].as_str() == header.kid.as_deref())).map(|k| {
            (k["n"].as_str().unwrap_or("").to_string(), k["e"].as_str().unwrap_or("").to_string())
        })
    };
    let jwks = cache.jwks(http, jwks_uri, false).await?;
    let (n, e) = match find(&jwks) {
        Some(k) => k,
        // keys rotate: refetch once
        None => find(&cache.jwks(http, jwks_uri, true).await?).ok_or_else(|| anyhow!("no signing key matches the ID token"))?,
    };
    let key = DecodingKey::from_rsa_components(&n, &e)?;
    let mut v = Validation::new(header.alg);
    v.set_audience(&[client_id]);
    v.set_issuer(&[issuer]);
    v.leeway = 60;
    v.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
    Ok(decode::<Value>(token, &key, &v).map_err(|e| anyhow!("invalid ID token: {e}"))?.claims)
}

/// Role from IdP groups: admin when any group is in `admin_groups`.
/// `None` means "don't sync" (no admin groups configured).
pub fn role_for(cfg: &OidcConfig, groups: &[String]) -> Option<&'static str> {
    if cfg.admin_groups.is_empty() {
        return None;
    }
    Some(if groups.iter().any(|g| cfg.admin_groups.iter().any(|a| a.eq_ignore_ascii_case(g))) { "admin" } else { "member" })
}

pub fn group_allowed(cfg: &OidcConfig, groups: &[String]) -> bool {
    cfg.allowed_groups.is_empty() || groups.iter().any(|g| cfg.allowed_groups.iter().any(|a| a.eq_ignore_ascii_case(g)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn totp_rfc6238_vectors() {
        // RFC 6238 appendix B (SHA1, 8 digits) — last 6 digits of each.
        let secret = b"12345678901234567890";
        assert_eq!(code_at(secret, 59 / 30), 287082);
        assert_eq!(code_at(secret, 1111111109 / 30), 81804);
        assert_eq!(code_at(secret, 1234567890 / 30), 5924);
        let now = 1234567890;
        let code = format!("{:06}", code_at(secret, now / 30));
        assert_eq!(verify(secret, &code, now, 0), Some((now / 30) as i64));
        assert_eq!(verify(secret, &code, now, (now / 30) as i64), None, "no replay");
        assert_eq!(verify(secret, &code, now + 30, 0), Some((now / 30) as i64), "one step of drift");
        assert_eq!(verify(secret, &code, now + 90, 0), None);
    }

    #[test]
    fn base32_roundtrip_and_codes() {
        let s = new_secret();
        assert_eq!(base32_decode(&base32_encode(&s)).unwrap(), s);
        assert_eq!(base32_encode(b"foobar"), "MZXW6YTBOI");
        let codes = recovery_codes();
        assert_eq!(codes.len(), 10);
        assert_eq!(hash_recovery(&codes[0].to_uppercase()), hash_recovery(&codes[0]));
        assert!(otpauth_uri("ABC", "a b@x.org").contains("n8r:a%20b@x.org"));
        assert!(qr_svg("otpauth://totp/x").unwrap().starts_with("<?xml"));
    }

    #[test]
    fn group_mapping() {
        let mut cfg = OidcConfig {
            issuer: "i".into(), client_id: "c".into(), client_secret: String::new(), redirect_url: "r".into(), scopes: String::new(),
            label: String::new(), admin_groups: vec![], allowed_groups: vec![], auto_create: true,
        };
        assert_eq!(role_for(&cfg, &["x".into()]), None);
        cfg.admin_groups = vec!["IT-Admins".into()];
        assert_eq!(role_for(&cfg, &["it-admins".into()]), Some("admin"));
        assert_eq!(role_for(&cfg, &["staff".into()]), Some("member"));
        assert!(group_allowed(&cfg, &[]));
        cfg.allowed_groups = vec!["n8r-users".into()];
        assert!(!group_allowed(&cfg, &["staff".into()]));
    }
}
