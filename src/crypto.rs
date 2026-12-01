//! Credential encryption (AES-256-GCM), password hashing (Argon2id) and session tokens.

use std::path::Path;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{anyhow, bail, Result};
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use base64::Engine as _;
use rand::RngCore;
use sha2::{Digest, Sha256};

pub struct Vault {
    cipher: Aes256Gcm,
}

impl Vault {
    /// Load the key from `N8R_ENCRYPTION_KEY` (base64, 32 bytes) or from
    /// `<data_dir>/encryption.key`, generating the file on first start.
    pub fn load(env_key: Option<&str>, data_dir: &Path) -> Result<Self> {
        let b64 = base64::engine::general_purpose::STANDARD;
        let key: Vec<u8> = if let Some(k) = env_key.filter(|k| !k.trim().is_empty()) {
            b64.decode(k.trim()).map_err(|_| anyhow!("N8R_ENCRYPTION_KEY must be base64"))?
        } else {
            let path = data_dir.join("encryption.key");
            if path.exists() {
                b64.decode(std::fs::read_to_string(&path)?.trim()).map_err(|_| anyhow!("{} is corrupt", path.display()))?
            } else {
                let mut k = vec![0u8; 32];
                rand::rngs::OsRng.fill_bytes(&mut k);
                std::fs::write(&path, b64.encode(&k))?;
                restrict_permissions(&path);
                tracing::warn!(
                    "generated a new credential encryption key at {} — back it up and keep it secret; \
                     losing it makes stored credentials unreadable. Prefer setting N8R_ENCRYPTION_KEY.",
                    path.display()
                );
                k
            }
        };
        if key.len() != 32 {
            bail!("encryption key must be exactly 32 bytes (got {})", key.len());
        }
        Ok(Vault { cipher: Aes256Gcm::new_from_slice(&key).map_err(|e| anyhow!("{e}"))? })
    }

    /// Encrypt with the credential id bound as associated data, so ciphertexts
    /// can't be swapped between rows.
    pub fn encrypt(&self, id: &str, plaintext: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
        let mut nonce = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let ct = self
            .cipher
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: plaintext, aad: id.as_bytes() })
            .map_err(|_| anyhow!("encryption failed"))?;
        Ok((nonce.to_vec(), ct))
    }

    /// Encrypt a text blob into a self-describing string: `enc:v1:<nonce>:<ciphertext>` (base64).
    pub fn seal(&self, aad: &str, plaintext: &str) -> Result<String> {
        let b64 = base64::engine::general_purpose::STANDARD;
        let (n, ct) = self.encrypt(aad, plaintext.as_bytes())?;
        Ok(format!("enc:v1:{}:{}", b64.encode(n), b64.encode(ct)))
    }

    pub fn open(&self, aad: &str, sealed: &str) -> Result<String> {
        let b64 = base64::engine::general_purpose::STANDARD;
        let rest = sealed.strip_prefix("enc:v1:").ok_or_else(|| anyhow!("not a sealed value"))?;
        let (n, ct) = rest.split_once(':').ok_or_else(|| anyhow!("malformed sealed value"))?;
        let plain = self.decrypt(aad, &b64.decode(n)?, &b64.decode(ct)?)?;
        Ok(String::from_utf8(plain)?)
    }

    pub fn decrypt(&self, id: &str, nonce: &[u8], ct: &[u8]) -> Result<Vec<u8>> {
        if nonce.len() != 12 {
            bail!("bad nonce");
        }
        self.cipher
            .decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad: id.as_bytes() })
            .map_err(|_| anyhow!("credential could not be decrypted (wrong encryption key?)"))
    }
}

#[cfg(unix)]
fn restrict_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
}
#[cfg(not(unix))]
fn restrict_permissions(_path: &Path) {}

pub fn hash_password(pw: &str) -> Result<String> {
    let salt = SaltString::generate(&mut rand::rngs::OsRng);
    Argon2::default()
        .hash_password(pw.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| anyhow!("hash error: {e}"))
}

pub fn verify_password(pw: &str, hash: &str) -> bool {
    PasswordHash::new(hash).map(|h| Argon2::default().verify_password(pw.as_bytes(), &h).is_ok()).unwrap_or(false)
}

/// A dummy hash used to keep login timing constant for unknown users.
pub fn dummy_hash() -> &'static str {
    static H: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    H.get_or_init(|| hash_password("timing-equaliser-not-a-real-password").unwrap())
}

pub fn new_token() -> String {
    let mut b = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut b);
    hex::encode(b)
}

pub fn sha256_hex(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

pub fn validate_password_strength(pw: &str) -> Result<()> {
    if pw.chars().count() < 12 {
        bail!("password must be at least 12 characters");
    }
    let classes = [
        pw.chars().any(|c| c.is_ascii_lowercase()),
        pw.chars().any(|c| c.is_ascii_uppercase()),
        pw.chars().any(|c| c.is_ascii_digit()),
        pw.chars().any(|c| !c.is_ascii_alphanumeric()),
    ]
    .iter()
    .filter(|x| **x)
    .count();
    if classes < 3 {
        bail!("password must contain at least 3 of: lowercase, uppercase, digit, symbol");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_roundtrip_and_aad() {
        let dir = std::env::temp_dir().join(format!("n8r-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let v = Vault::load(None, &dir).unwrap();
        let (n, ct) = v.encrypt("cred1", b"secret").unwrap();
        assert_eq!(v.decrypt("cred1", &n, &ct).unwrap(), b"secret");
        assert!(v.decrypt("cred2", &n, &ct).is_err());
        // reload from the key file
        let v2 = Vault::load(None, &dir).unwrap();
        assert_eq!(v2.decrypt("cred1", &n, &ct).unwrap(), b"secret");
        let sealed = v2.seal("exec1", "{\"a\":1}").unwrap();
        assert!(sealed.starts_with("enc:v1:"));
        assert_eq!(v2.open("exec1", &sealed).unwrap(), "{\"a\":1}");
        assert!(v2.open("exec2", &sealed).is_err());
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn passwords() {
        let h = hash_password("Correct-Horse-9").unwrap();
        assert!(verify_password("Correct-Horse-9", &h));
        assert!(!verify_password("wrong", &h));
        assert!(validate_password_strength("short").is_err());
        assert!(validate_password_strength("alllowercaseletters").is_err());
        assert!(validate_password_strength("Correct-Horse-9").is_ok());
    }
}
