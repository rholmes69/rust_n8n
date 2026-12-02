//! Files inside items. A file travels as a JSON object
//! `{ "fileName", "mimeType", "size", "data": <base64> }` — like any other item data
//! it is encrypted at rest with the execution. Nodes that read files accept such an
//! object, or a plain base64 string.

use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use base64::Engine as _;
use serde_json::{json, Value};

/// Largest file a node handles (N8R_MAX_FILE_MB, default 25).
pub fn max_bytes() -> usize {
    std::env::var("N8R_MAX_FILE_MB").ok().and_then(|v| v.trim().parse::<usize>().ok()).unwrap_or(25).clamp(1, 500) * 1024 * 1024
}

pub fn b64() -> base64::engine::GeneralPurpose {
    base64::engine::general_purpose::STANDARD
}

/// Guesses a MIME type from the file name, then from the first bytes.
pub fn mime_for(name: &str, bytes: &[u8]) -> String {
    let ext = Path::new(name).extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase();
    let by_ext = match ext.as_str() {
        "pdf" => "application/pdf",
        "docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "pptx" => "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        "xls" => "application/vnd.ms-excel",
        "ods" => "application/vnd.oasis.opendocument.spreadsheet",
        "csv" => "text/csv",
        "tsv" => "text/tab-separated-values",
        "txt" | "log" => "text/plain",
        "json" => "application/json",
        "xml" => "application/xml",
        "html" | "htm" => "text/html",
        "hl7" => "x-application/hl7-v2+er7",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "tif" | "tiff" => "image/tiff",
        "zip" => "application/zip",
        _ => "",
    };
    if !by_ext.is_empty() {
        return by_ext.into();
    }
    match bytes {
        [b'%', b'P', b'D', b'F', ..] => "application/pdf",
        [0x89, b'P', b'N', b'G', ..] => "image/png",
        [0xFF, 0xD8, 0xFF, ..] => "image/jpeg",
        [b'P', b'K', 3, 4, ..] => "application/zip",
        _ if std::str::from_utf8(&bytes[..bytes.len().min(512)]).is_ok() => "text/plain",
        _ => "application/octet-stream",
    }
    .into()
}

pub fn file_value(name: &str, mime: Option<&str>, bytes: &[u8]) -> Value {
    let mime = mime.filter(|m| !m.trim().is_empty() && *m != "application/octet-stream").map(|m| m.split(';').next().unwrap_or(m).trim().to_string()).unwrap_or_else(|| mime_for(name, bytes));
    json!({ "fileName": name, "mimeType": mime, "size": bytes.len(), "data": b64().encode(bytes) })
}

#[derive(Debug)]
pub struct FileData {
    #[allow(dead_code)] // used by the document nodes
    pub name: String,
    pub mime: String,
    pub bytes: Vec<u8>,
}

/// Reads a file from an item field (dot path, e.g. `file` or `attachments.0`).
pub fn from_item(item: &Value, field: &str) -> Result<FileData> {
    let mut v = item;
    for part in field.trim().split('.').filter(|p| !p.is_empty()) {
        v = match v {
            Value::Array(a) => part.parse::<usize>().ok().and_then(|i| a.get(i)).unwrap_or(&Value::Null),
            other => other.get(part).unwrap_or(&Value::Null),
        };
    }
    from_value(v).with_context(|| format!("field '{field}'"))
}

pub fn from_value(v: &Value) -> Result<FileData> {
    let (name, mime, data) = match v {
        Value::Object(o) => (
            o.get("fileName").or(o.get("name")).and_then(|x| x.as_str()).unwrap_or("file").to_string(),
            o.get("mimeType").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            o.get("data").and_then(|x| x.as_str()).ok_or_else(|| anyhow!("no file here (expected {{fileName, data}} — is the field name right?)"))?,
        ),
        Value::String(s) => ("file".to_string(), String::new(), s.as_str()),
        Value::Null => bail!("no file here — check the field name"),
        _ => bail!("not a file"),
    };
    let bytes = b64().decode(data.trim().as_bytes()).map_err(|_| anyhow!("the file data isn't valid base64"))?;
    if bytes.len() > max_bytes() {
        bail!("the file is larger than {} MB (N8R_MAX_FILE_MB)", max_bytes() / 1024 / 1024);
    }
    let mime = if mime.is_empty() { mime_for(&name, &bytes) } else { mime };
    Ok(FileData { name, mime, bytes })
}

// ------------------------------------------------------------------ local folders

/// Folders the Local Files node may use (N8R_FILE_DIRS, separated by `;` or `,`).
pub fn allowed_roots() -> Vec<PathBuf> {
    std::env::var("N8R_FILE_DIRS")
        .unwrap_or_default()
        .split([';', ','])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .filter_map(|s| std::fs::canonicalize(s).ok())
        .collect()
}

/// Resolves `path` and checks it stays inside an allowed folder (no `..` escapes,
/// no symlinks pointing out). For files that don't exist yet, the parent must.
pub fn resolve(path: &str, roots: &[PathBuf]) -> Result<PathBuf> {
    if roots.is_empty() {
        bail!("no folders are allowed — an admin must set N8R_FILE_DIRS (e.g. D:\\n8r-files;\\\\fileserver\\scans)");
    }
    let p = PathBuf::from(path.trim());
    if path.trim().is_empty() {
        bail!("the path is empty");
    }
    let p = if p.is_relative() { roots[0].join(p) } else { p };
    let full = match std::fs::canonicalize(&p) {
        Ok(c) => c,
        Err(_) => {
            let parent = p.parent().ok_or_else(|| anyhow!("bad path"))?;
            let name = p.file_name().ok_or_else(|| anyhow!("bad path"))?;
            std::fs::canonicalize(parent).with_context(|| format!("folder {} doesn't exist", parent.display()))?.join(name)
        }
    };
    if !roots.iter().any(|r| full.starts_with(r)) {
        bail!("{} is outside the folders n8r may use (N8R_FILE_DIRS)", display(&full));
    }
    Ok(full)
}

/// A path without Windows' `\\?\` prefix.
pub fn display(p: &Path) -> String {
    let s = p.display().to_string();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else {
        s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
    }
}

/// `*.pdf`-style match on a file name (case-insensitive; `*` and `?`).
pub fn glob_match(pattern: &str, name: &str) -> bool {
    fn rec(p: &[char], n: &[char]) -> bool {
        match (p.first(), n.first()) {
            (None, None) => true,
            (Some('*'), _) => rec(&p[1..], n) || (!n.is_empty() && rec(p, &n[1..])),
            (Some('?'), Some(_)) => rec(&p[1..], &n[1..]),
            (Some(a), Some(b)) => a.eq_ignore_ascii_case(b) && rec(&p[1..], &n[1..]),
            _ => false,
        }
    }
    let p: Vec<char> = pattern.trim().chars().collect();
    p.is_empty() || rec(&p, &name.chars().collect::<Vec<_>>())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_objects_round_trip() {
        let v = file_value("Report.PDF", None, b"%PDF-1.7 hello");
        assert_eq!(v["mimeType"], "application/pdf");
        assert_eq!(v["size"], 14);
        let f = from_item(&json!({ "attachments": [v] }), "attachments.0").unwrap();
        assert_eq!(f.bytes, b"%PDF-1.7 hello");
        assert_eq!(f.name, "Report.PDF");
        assert_eq!(from_value(&json!(b64().encode(b"\x89PNG\r\n"))).unwrap().mime, "image/png");
        assert!(from_item(&json!({}), "file").unwrap_err().to_string().contains("field 'file'"));
        assert_eq!(file_value("x", Some("application/pdf; charset=binary"), b"")["mimeType"], "application/pdf");
    }

    #[test]
    fn paths_stay_inside_allowed_folders() {
        let base = std::env::temp_dir().join(format!("n8r-files-{}", uuid::Uuid::new_v4()));
        let root = base.join("inbox");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(base.join("secret.txt"), "x").unwrap();
        let roots = vec![std::fs::canonicalize(&root).unwrap()];
        assert!(resolve("sub/new.pdf", &roots).is_ok(), "relative paths are under the first folder");
        assert!(resolve(root.join("sub").to_str().unwrap(), &roots).is_ok());
        assert!(resolve("../secret.txt", &roots).is_err(), "no escaping with ..");
        assert!(resolve(base.join("secret.txt").to_str().unwrap(), &roots).is_err());
        assert!(resolve("x", &[]).is_err(), "nothing allowed by default");
        assert!(glob_match("*.PDF", "scan_001.pdf") && glob_match("scan_???.pdf", "scan_001.pdf") && !glob_match("*.csv", "a.pdf"));
        std::fs::remove_dir_all(base).ok();
    }
}
