//! Office and PDF documents: extract text/tables/rows (PDF, Word, PowerPoint, Excel,
//! CSV, images via OCR), write spreadsheets, fill Word templates, merge/split PDFs.
//! Everything runs in-process (pure Rust); scanned pages and photos are read by a
//! vision model chosen by the same PHI routing as the AI node.

use std::collections::BTreeMap;
use std::io::{Cursor, Read, Write};

use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Map, Value};

use crate::files::FileData;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Kind {
    Pdf,
    Docx,
    Pptx,
    Sheet,
    Csv,
    Image,
    Text,
}

pub fn kind_of(f: &FileData) -> Result<Kind> {
    let ext = f.name.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    let m = f.mime.to_ascii_lowercase();
    Ok(match () {
        _ if ext == "pdf" || m == "application/pdf" || f.bytes.starts_with(b"%PDF") => Kind::Pdf,
        _ if ext == "docx" || m.contains("wordprocessingml") => Kind::Docx,
        _ if ext == "pptx" || m.contains("presentationml") => Kind::Pptx,
        _ if matches!(ext.as_str(), "xlsx" | "xlsm" | "xls" | "xlsb" | "ods") || m.contains("spreadsheetml") || m.contains("ms-excel") || m.contains("opendocument.spreadsheet") => Kind::Sheet,
        _ if matches!(ext.as_str(), "csv" | "tsv") || m == "text/csv" || m.contains("tab-separated") => Kind::Csv,
        _ if m.starts_with("image/") || matches!(ext.as_str(), "png" | "jpg" | "jpeg" | "webp" | "gif") => Kind::Image,
        _ if matches!(ext.as_str(), "doc" | "ppt") => bail!("old binary .{ext} files aren't supported — save as .{ext}x"),
        _ if m.starts_with("text/") || m.contains("json") || m.contains("xml") || std::str::from_utf8(&f.bytes).is_ok() => Kind::Text,
        _ => bail!("can't tell what kind of document '{}' ({}) is", f.name, f.mime),
    })
}

// ------------------------------------------------------------------ minimal OOXML reading

/// Decodes XML entities in text.
pub fn xml_unescape(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        let Some(end) = rest.find(';').filter(|e| *e <= 10) else {
            out.push('&');
            rest = &rest[1..];
            continue;
        };
        let ent = &rest[1..end];
        let ch = match ent {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ if ent.starts_with("#x") || ent.starts_with("#X") => u32::from_str_radix(&ent[2..], 16).ok().and_then(char::from_u32),
            _ if ent.starts_with('#') => ent[1..].parse::<u32>().ok().and_then(char::from_u32),
            _ => None,
        };
        match ch {
            Some(c) => {
                out.push(c);
                rest = &rest[end + 1..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

pub fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// XML as a stream of (tag or None, text): tags are the raw `<...>` contents.
fn tokens(xml: &str) -> Vec<(Option<&str>, &str)> {
    let mut out = vec![];
    let mut rest = xml;
    while !rest.is_empty() {
        match rest.find('<') {
            Some(0) => {
                let end = rest.find('>').unwrap_or(rest.len() - 1);
                out.push((Some(&rest[1..end]), ""));
                rest = &rest[end + 1..];
            }
            Some(i) => {
                out.push((None, &rest[..i]));
                rest = &rest[i..];
            }
            None => {
                out.push((None, rest));
                rest = "";
            }
        }
    }
    out
}

/// Tag name of a raw tag ("w:t xml:space=…" → "w:t", "/w:p" → "/w:p", "w:br/" → "w:br").
fn tag_name(t: &str) -> &str {
    t.split(|c: char| c.is_whitespace() || c == '/' && !t.starts_with('/')).next().unwrap_or("").trim_end_matches('/')
}

fn zip_text(bytes: &[u8], path: &str) -> Result<Option<String>> {
    let mut z = zip::ZipArchive::new(Cursor::new(bytes)).context("not a valid Office file (zip)")?;
    let mut f = match z.by_name(path) {
        Ok(f) => f,
        Err(_) => return Ok(None),
    };
    if f.size() > 200 * 1024 * 1024 {
        bail!("{path} inside the document is too large");
    }
    let mut s = String::new();
    f.read_to_string(&mut s)?;
    Ok(Some(s))
}

/// Word: paragraphs (outside tables) and tables (rows of cell texts), in reading order.
pub fn docx_extract(bytes: &[u8]) -> Result<Value> {
    let xml = zip_text(bytes, "word/document.xml")?.ok_or_else(|| anyhow!("not a Word document (no word/document.xml)"))?;
    let mut paragraphs: Vec<String> = vec![];
    let mut tables: Vec<Vec<Vec<String>>> = vec![];
    let mut text_lines: Vec<String> = vec![];
    let (mut para, mut in_t, mut depth) = (String::new(), false, 0usize);
    let (mut row, mut cell): (Vec<String>, String) = (vec![], String::new());
    let mut table: Vec<Vec<String>> = vec![];
    for (tag, text) in tokens(&xml) {
        match tag.map(tag_name) {
            Some("w:t") => in_t = true,
            Some("/w:t") => in_t = false,
            Some("w:tab") => para.push('\t'),
            Some("w:br") | Some("w:cr") => para.push('\n'),
            Some("w:tbl") => {
                depth += 1;
                if depth == 1 {
                    table = vec![];
                }
            }
            Some("/w:tbl") => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    for r in &table {
                        text_lines.push(r.join("\t"));
                    }
                    tables.push(std::mem::take(&mut table));
                }
            }
            Some("w:tr") if depth == 1 => row = vec![],
            Some("/w:tr") if depth == 1 => table.push(std::mem::take(&mut row)),
            Some("w:tc") if depth == 1 => cell = String::new(),
            Some("/w:tc") if depth == 1 => row.push(cell.trim_end().to_string()),
            Some("/w:p") => {
                let p = std::mem::take(&mut para);
                if depth > 0 {
                    if !cell.is_empty() {
                        cell.push('\n');
                    }
                    cell.push_str(&p);
                } else {
                    text_lines.push(p.clone());
                    paragraphs.push(p);
                }
            }
            None if in_t => para.push_str(&xml_unescape(text)),
            _ => {}
        }
    }
    let paragraphs: Vec<String> = paragraphs.into_iter().filter(|p| !p.trim().is_empty()).collect();
    Ok(json!({ "text": text_lines.join("\n").trim(), "paragraphs": paragraphs, "tables": tables }))
}

/// PowerPoint: text and speaker notes per slide.
pub fn pptx_extract(bytes: &[u8]) -> Result<Value> {
    let z = zip::ZipArchive::new(Cursor::new(bytes)).context("not a valid PowerPoint file")?;
    let mut slides: Vec<(u32, String)> = z
        .file_names()
        .filter_map(|n| n.ok().map(|n| n.to_string()))
        .filter_map(|n| n.strip_prefix("ppt/slides/slide").and_then(|r| r.strip_suffix(".xml")).and_then(|num| num.parse().ok()).map(|num| (num, n.to_string())))
        .collect();
    drop(z);
    if slides.is_empty() {
        bail!("not a PowerPoint document (no slides)");
    }
    slides.sort();
    let shape_text = |xml: &str| -> String {
        let mut paras: Vec<String> = vec![];
        let (mut cur, mut in_t) = (String::new(), false);
        for (tag, text) in tokens(xml) {
            match tag.map(tag_name) {
                Some("a:t") => in_t = true,
                Some("/a:t") => in_t = false,
                Some("a:br") => cur.push('\n'),
                Some("/a:p") => paras.push(std::mem::take(&mut cur)),
                None if in_t => cur.push_str(&xml_unescape(text)),
                _ => {}
            }
        }
        paras.into_iter().filter(|p| !p.trim().is_empty()).collect::<Vec<_>>().join("\n")
    };
    let mut out = vec![];
    for (i, (num, path)) in slides.iter().enumerate() {
        let xml = zip_text(bytes, path)?.unwrap_or_default();
        // notes are linked from the slide's relationships
        let rels = zip_text(bytes, &format!("ppt/slides/_rels/slide{num}.xml.rels"))?.unwrap_or_default();
        let notes_path = rels.split("Target=\"").skip(1).filter_map(|s| s.split('"').next()).find(|t| t.contains("notesSlides/")).map(|t| format!("ppt/{}", t.trim_start_matches("../")));
        let notes = match notes_path {
            Some(p) => {
                let n = shape_text(&zip_text(bytes, &p)?.unwrap_or_default());
                // drop the slide-number placeholder text notes pages carry
                n.lines().filter(|l| l.trim() != num.to_string()).collect::<Vec<_>>().join("\n")
            }
            None => String::new(),
        };
        out.push(json!({ "slide": i + 1, "text": shape_text(&xml), "notes": notes }));
    }
    let text = out.iter().map(|s| format!("--- Slide {} ---\n{}", s["slide"], s["text"].as_str().unwrap_or(""))).collect::<Vec<_>>().join("\n");
    Ok(json!({ "text": text, "slides": out, "slideCount": out.len() }))
}

// ------------------------------------------------------------------ Word templates

/// Replaces `{{ key }}` placeholders in a .docx. Placeholders split across formatting
/// runs are handled by moving the paragraph's text into its first run. Returns the new
/// file and the placeholders that had no value.
pub fn docx_fill(bytes: &[u8], values: &dyn Fn(&str) -> Option<String>) -> Result<(Vec<u8>, Vec<String>)> {
    let mut src = zip::ZipArchive::new(Cursor::new(bytes)).context("the template isn't a valid .docx")?;
    let mut out = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let mut missing: Vec<String> = vec![];
    for i in 0..src.len() {
        let mut f = src.by_index(i)?;
        let name = f.name().map_err(|e| anyhow!("bad entry in the template: {e}"))?.to_string();
        let opts = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
        let mut data = vec![];
        f.read_to_end(&mut data)?;
        let is_part = name.starts_with("word/") && name.ends_with(".xml") && (name.contains("document") || name.contains("header") || name.contains("footer"));
        if is_part {
            let xml = String::from_utf8(data).context("bad XML in the template")?;
            data = fill_xml(&xml, values, &mut missing).into_bytes();
        }
        out.start_file(name, opts)?;
        out.write_all(&data)?;
    }
    missing.sort();
    missing.dedup();
    Ok((out.finish()?.into_inner(), missing))
}

fn fill_xml(xml: &str, values: &dyn Fn(&str) -> Option<String>, missing: &mut Vec<String>) -> String {
    // work paragraph by paragraph
    let mut out = String::with_capacity(xml.len());
    let mut rest = xml;
    while let Some(start) = find_tag(rest, "w:p") {
        out.push_str(&rest[..start]);
        let end = rest[start..].find("</w:p>").map(|e| start + e + "</w:p>".len()).unwrap_or(rest.len());
        out.push_str(&fill_paragraph(&rest[start..end], values, missing));
        rest = &rest[end..];
    }
    out.push_str(rest);
    out
}

/// Position of `<name>` or `<name ...>` (not `<name...` with a longer name).
fn find_tag(s: &str, name: &str) -> Option<usize> {
    let pat = format!("<{name}");
    let mut from = 0;
    while let Some(i) = s[from..].find(&pat) {
        let at = from + i;
        let next = s[at + pat.len()..].chars().next();
        if matches!(next, Some('>') | Some(' ') | Some('/')) {
            return Some(at);
        }
        from = at + pat.len();
    }
    None
}

fn fill_paragraph(p: &str, values: &dyn Fn(&str) -> Option<String>, missing: &mut Vec<String>) -> String {
    // collect the <w:t> runs: (start of text, end of text, decoded text)
    let mut runs: Vec<(usize, usize, String)> = vec![];
    let mut from = 0;
    while let Some(i) = find_tag(&p[from..], "w:t") {
        let open = from + i;
        let Some(gt) = p[open..].find('>') else { break };
        let text_start = open + gt + 1;
        if p[open..text_start].ends_with("/>") {
            from = text_start;
            continue;
        }
        let Some(close) = p[text_start..].find("</w:t>") else { break };
        runs.push((text_start, text_start + close, xml_unescape(&p[text_start..text_start + close])));
        from = text_start + close;
    }
    let joined: String = runs.iter().map(|r| r.2.as_str()).collect();
    if !joined.contains("{{") {
        return p.to_string();
    }
    let replaced = replace_placeholders(&joined, values, missing);
    if replaced == joined {
        return p.to_string();
    }
    // first run gets the whole text (keeps its formatting), the others are emptied
    let mut out = String::with_capacity(p.len() + replaced.len());
    let mut last = 0;
    for (i, (s, e, _)) in runs.iter().enumerate() {
        out.push_str(&p[last..*s]);
        if i == 0 {
            out.push_str(&xml_escape(&replaced));
        }
        last = *e;
    }
    out.push_str(&p[last..]);
    // make sure spaces survive in the first run
    if let Some((s, _, _)) = runs.first() {
        let open = p[..*s].rfind("<w:t").unwrap_or(0);
        let tag = &p[open..*s];
        if !tag.contains("xml:space") {
            let fixed = tag.replacen("<w:t", "<w:t xml:space=\"preserve\"", 1);
            let pos = out.find(tag).unwrap_or(0);
            out.replace_range(pos..pos + tag.len(), &fixed);
        }
    }
    out
}

/// `{{ key }}` → value; unknown keys are kept and reported.
pub fn replace_placeholders(text: &str, values: &dyn Fn(&str) -> Option<String>, missing: &mut Vec<String>) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(i) = rest.find("{{") {
        let Some(j) = rest[i..].find("}}") else { break };
        out.push_str(&rest[..i]);
        let key = rest[i + 2..i + j].trim();
        match values(key) {
            Some(v) => out.push_str(&v),
            None => {
                missing.push(key.to_string());
                out.push_str(&rest[i..i + j + 2]);
            }
        }
        rest = &rest[i + j + 2..];
    }
    out.push_str(rest);
    out
}

// ------------------------------------------------------------------ spreadsheets & CSV

fn cell_value(d: &calamine::Data) -> Value {
    use calamine::Data;
    match d {
        Data::Empty => Value::Null,
        Data::Int(i) => json!(i),
        Data::Float(f) => {
            if f.fract() == 0.0 && f.abs() < 9e15 {
                json!(*f as i64)
            } else {
                json!(f)
            }
        }
        Data::String(s) => json!(s),
        Data::Bool(b) => json!(b),
        Data::DateTime(dt) => match dt.as_datetime() {
            Some(t) if t.time() == chrono::NaiveTime::MIN => json!(t.date().to_string()),
            Some(t) => json!(t.format("%Y-%m-%dT%H:%M:%S").to_string()),
            None => json!(dt.as_f64()),
        },
        Data::DateTimeIso(s) | Data::DurationIso(s) => json!(s),
        Data::Error(e) => json!(format!("#{e:?}")),
    }
}

/// Rows of a table → objects using the header row (blank/duplicate headers get column letters).
pub fn rows_to_items(rows: Vec<Vec<Value>>, header: bool) -> Vec<Value> {
    let mut rows = rows.into_iter();
    let headers: Vec<String> = if header {
        let h = rows.next().unwrap_or_default();
        let mut seen = std::collections::HashSet::new();
        h.iter()
            .enumerate()
            .map(|(i, v)| {
                let mut name = match v {
                    Value::String(s) if !s.trim().is_empty() => s.trim().to_string(),
                    Value::Null => column_letter(i),
                    other => other.to_string(),
                };
                if !seen.insert(name.clone()) {
                    name = format!("{name}_{}", column_letter(i));
                    seen.insert(name.clone());
                }
                name
            })
            .collect()
    } else {
        vec![]
    };
    rows.filter(|r| r.iter().any(|v| !v.is_null() && v != ""))
        .map(|r| {
            let mut m = Map::new();
            for (i, v) in r.into_iter().enumerate() {
                let key = headers.get(i).cloned().unwrap_or_else(|| column_letter(i));
                m.insert(key, v);
            }
            Value::Object(m)
        })
        .collect()
}

pub fn column_letter(mut i: usize) -> String {
    let mut s = vec![];
    loop {
        s.push((b'A' + (i % 26) as u8) as char);
        if i < 26 {
            break;
        }
        i = i / 26 - 1;
    }
    s.iter().rev().collect()
}

/// Sheets → (sheet name, rows). `sheet` = name, 1-based number, or empty for all.
pub fn read_sheets(bytes: &[u8], sheet: &str) -> Result<Vec<(String, Vec<Vec<Value>>)>> {
    use calamine::Reader;
    let mut wb = calamine::open_workbook_auto_from_rs(Cursor::new(bytes.to_vec())).map_err(|e| anyhow!("can't read the spreadsheet: {e}"))?;
    let names = wb.sheet_names();
    let wanted: Vec<String> = if sheet.trim().is_empty() {
        names.clone()
    } else if let Ok(n) = sheet.trim().parse::<usize>() {
        vec![names.get(n.saturating_sub(1)).cloned().ok_or_else(|| anyhow!("there's no sheet {n} (sheets: {})", names.join(", ")))?]
    } else {
        vec![names.iter().find(|n| n.eq_ignore_ascii_case(sheet.trim())).cloned().ok_or_else(|| anyhow!("no sheet '{sheet}' (sheets: {})", names.join(", ")))?]
    };
    let mut out = vec![];
    for name in wanted {
        let range = wb.worksheet_range(&name).map_err(|e| anyhow!("sheet '{name}': {e}"))?;
        let rows: Vec<Vec<Value>> = range.rows().map(|r| r.iter().map(cell_value).collect()).collect();
        out.push((name, rows));
    }
    Ok(out)
}

pub fn read_csv(bytes: &[u8], delimiter: Option<u8>) -> Result<Vec<Vec<Value>>> {
    let text = String::from_utf8_lossy(bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes)).to_string();
    let delim = delimiter.unwrap_or_else(|| {
        let first = text.lines().next().unwrap_or("");
        [b',', b';', b'\t', b'|'].into_iter().max_by_key(|d| first.matches(*d as char).count()).unwrap_or(b',')
    });
    let mut r = csv::ReaderBuilder::new().has_headers(false).flexible(true).delimiter(delim).from_reader(text.as_bytes());
    let mut rows = vec![];
    for rec in r.records() {
        let rec = rec.context("bad CSV")?;
        rows.push(rec.iter().map(|s| json!(s)).collect());
    }
    Ok(rows)
}

fn value_text(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// Column order: `fields` if given, else keys in order of first appearance.
pub fn columns(items: &[Value], fields: &[String]) -> Vec<String> {
    if !fields.is_empty() {
        return fields.to_vec();
    }
    let mut cols: Vec<String> = vec![];
    for it in items {
        if let Value::Object(o) = it {
            for k in o.keys() {
                if !cols.contains(k) {
                    cols.push(k.clone());
                }
            }
        }
    }
    cols
}

pub fn write_csv(items: &[Value], cols: &[String], delimiter: u8) -> Result<Vec<u8>> {
    let mut w = csv::WriterBuilder::new().delimiter(delimiter).from_writer(vec![]);
    w.write_record(cols)?;
    for it in items {
        w.write_record(cols.iter().map(|c| value_text(&it[c.as_str()])))?;
    }
    let mut out = b"\xEF\xBB\xBF".to_vec(); // BOM so Excel reads UTF-8
    out.extend(w.into_inner().map_err(|e| anyhow!("{e}"))?);
    Ok(out)
}

pub fn write_xlsx(items: &[Value], cols: &[String], sheet: &str) -> Result<Vec<u8>> {
    use rust_xlsxwriter::{Format, Workbook};
    let mut wb = Workbook::new();
    let ws = wb.add_worksheet();
    let name: String = sheet.chars().filter(|c| !"[]:*?/\\".contains(*c)).take(31).collect();
    ws.set_name(if name.trim().is_empty() { "Sheet1" } else { name.trim() })?;
    let bold = Format::new().set_bold();
    for (c, h) in cols.iter().enumerate() {
        ws.write_string_with_format(0, c as u16, h, &bold)?;
    }
    for (r, it) in items.iter().enumerate() {
        let row = (r + 1) as u32;
        for (c, h) in cols.iter().enumerate() {
            let col = c as u16;
            match &it[h.as_str()] {
                Value::Null => {}
                Value::Bool(b) => {
                    ws.write_boolean(row, col, *b)?;
                }
                Value::Number(n) => {
                    ws.write_number(row, col, n.as_f64().unwrap_or(0.0))?;
                }
                Value::String(s) => {
                    ws.write_string(row, col, s)?;
                }
                other => {
                    ws.write_string(row, col, other.to_string())?;
                }
            }
        }
    }
    ws.set_freeze_panes(1, 0)?;
    ws.autofit();
    Ok(wb.save_to_buffer()?)
}

// ------------------------------------------------------------------ PDF

pub struct PdfText {
    pub pages: Vec<String>,
    pub metadata: Map<String, Value>,
}

pub fn pdf_text(bytes: &[u8]) -> Result<PdfText> {
    let doc = lopdf::Document::load_mem(bytes).map_err(|e| anyhow!("can't read the PDF: {e}"))?;
    if doc.is_encrypted() {
        bail!("the PDF is password-protected");
    }
    let mut metadata = Map::new();
    if let Ok(info) = doc.trailer.get(b"Info").and_then(|o| doc.dereference(o).map(|(_, o)| o.clone())).and_then(|o| o.as_dict().cloned()) {
        for (k, label) in [(&b"Title"[..], "title"), (b"Author", "author"), (b"Subject", "subject"), (b"Creator", "creator"), (b"Producer", "producer"), (b"CreationDate", "created"), (b"ModDate", "modified")] {
            if let Ok(lopdf::Object::String(s, _)) = info.get(k) {
                let text = lopdf::decode_text_string(&lopdf::Object::String(s.clone(), lopdf::StringFormat::Literal)).unwrap_or_else(|_| String::from_utf8_lossy(s).to_string());
                if !text.trim().is_empty() {
                    metadata.insert(label.into(), json!(pdf_date(&text).unwrap_or(text)));
                }
            }
        }
    }
    let page_count = doc.get_pages().len();
    // pdf-extract can panic on unusual fonts; one bad PDF mustn't take the worker down
    let owned = bytes.to_vec();
    let pages = std::panic::catch_unwind(move || pdf_extract::extract_text_from_mem_by_pages(&owned))
        .map_err(|_| anyhow!("the PDF's text couldn't be read (unsupported fonts or structure)"))?
        .map_err(|e| anyhow!("the PDF's text couldn't be read: {e}"))?;
    let mut pages: Vec<String> = pages.into_iter().map(|p| tidy(&p)).collect();
    pages.resize(page_count.max(pages.len()), String::new());
    Ok(PdfText { pages, metadata })
}

/// "D:20261201093000-06'00'" → RFC 3339.
fn pdf_date(s: &str) -> Option<String> {
    let d = s.strip_prefix("D:")?;
    let digits: String = d.chars().take(14).collect();
    if digits.len() < 8 || !digits.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let get = |a: usize, b: usize, def: &str| digits.get(a..b).unwrap_or(def).to_string();
    Some(format!("{}-{}-{}T{}:{}:{}", get(0, 4, "0000"), get(4, 6, "01"), get(6, 8, "01"), get(8, 10, "00"), get(10, 12, "00"), get(12, 14, "00")))
}

fn tidy(s: &str) -> String {
    let lines: Vec<&str> = s.lines().map(str::trim_end).collect();
    let mut out = String::new();
    let mut blank = 0;
    for l in lines {
        if l.trim().is_empty() {
            blank += 1;
            if blank > 1 {
                continue;
            }
        } else {
            blank = 0;
        }
        out.push_str(l);
        out.push('\n');
    }
    out.trim().to_string()
}

/// Images on a PDF page that a vision model can read: JPEG as-is, 8-bit gray/RGB
/// (and 1-bit) bitmaps converted to PNG. Returns (bytes, mime) and notes on skipped ones.
pub fn pdf_page_images(bytes: &[u8], page: u32) -> Result<(Vec<(Vec<u8>, String)>, Vec<String>)> {
    let doc = lopdf::Document::load_mem(bytes).map_err(|e| anyhow!("can't read the PDF: {e}"))?;
    let pages = doc.get_pages();
    let id = *pages.get(&page).ok_or_else(|| anyhow!("no page {page}"))?;
    let mut out = vec![];
    let mut skipped = vec![];
    for img in doc.get_page_images(id).unwrap_or_default() {
        if img.width < 200 || img.height < 200 {
            continue; // logos and decorations
        }
        let filters = img.filters.clone().unwrap_or_default();
        if let Some(pos) = filters.iter().position(|f| f == "DCTDecode") {
            // JPEG, possibly wrapped in ASCII85 / hex / Flate encodings first
            match undo_filters(img.content, &filters[..pos]) {
                Ok(jpeg) => out.push((jpeg, "image/jpeg".to_string())),
                Err(e) => skipped.push(format!("page {page}: {e}")),
            }
            continue;
        }
        if filters.iter().any(|f| matches!(f.as_str(), "JPXDecode" | "JBIG2Decode" | "CCITTFaxDecode")) {
            skipped.push(format!("page {page}: {} image not supported for OCR", filters.join("+")));
            continue;
        }
        let raw = match doc.get_object(img.id).and_then(|o| o.as_stream().cloned()) {
            Ok(s) => s.decompressed_content().unwrap_or_else(|_| s.content.clone()),
            Err(_) => continue,
        };
        let (w, h) = (img.width as u32, img.height as u32);
        let bpc = img.bits_per_component.unwrap_or(8);
        let cs = img.color_space.clone().unwrap_or_default();
        let pixels = (w * h) as usize;
        let (data, color) = if bpc == 8 && raw.len() >= pixels * 3 && (cs.contains("RGB") || raw.len() == pixels * 3) {
            (raw[..pixels * 3].to_vec(), png::ColorType::Rgb)
        } else if bpc == 8 && raw.len() >= pixels {
            (raw[..pixels].to_vec(), png::ColorType::Grayscale)
        } else if bpc == 1 {
            let stride = w.div_ceil(8) as usize;
            let mut g = Vec::with_capacity(pixels);
            for y in 0..h as usize {
                for x in 0..w as usize {
                    let byte = raw.get(y * stride + x / 8).copied().unwrap_or(0);
                    g.push(if byte & (0x80 >> (x % 8)) != 0 { 255 } else { 0 });
                }
            }
            (g, png::ColorType::Grayscale)
        } else {
            skipped.push(format!("page {page}: {bpc}-bit {cs} image not supported for OCR"));
            continue;
        };
        let mut buf = vec![];
        {
            let mut enc = png::Encoder::new(&mut buf, w, h);
            enc.set_color(color);
            enc.set_depth(png::BitDepth::Eight);
            enc.write_header()?.write_image_data(&data)?;
        }
        out.push((buf, "image/png".to_string()));
    }
    Ok((out, skipped))
}

/// Undoes the simple encodings that may wrap an image stream.
fn undo_filters(data: &[u8], filters: &[String]) -> Result<Vec<u8>> {
    let mut cur = data.to_vec();
    for f in filters {
        cur = match f.as_str() {
            "FlateDecode" => {
                let mut out = vec![];
                flate2::read::ZlibDecoder::new(&cur[..]).read_to_end(&mut out).context("bad Flate data")?;
                out
            }
            "ASCII85Decode" => ascii85_decode(&cur)?,
            "ASCIIHexDecode" => {
                let hex: Vec<u8> = cur.iter().copied().take_while(|c| *c != b'>').filter(|c| c.is_ascii_hexdigit()).collect();
                hex.chunks(2).map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap_or("0"), 16).unwrap_or(0) << if p.len() == 1 { 4 } else { 0 }).collect()
            }
            other => bail!("{other}-encoded image not supported for OCR"),
        };
    }
    Ok(cur)
}

fn ascii85_decode(input: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 4 / 5);
    let mut group: Vec<u32> = Vec::with_capacity(5);
    let body = input.strip_prefix(b"<~").unwrap_or(input);
    for &c in body {
        match c {
            b'~' => break,
            b'z' if group.is_empty() => out.extend_from_slice(&[0, 0, 0, 0]),
            b'!'..=b'u' => {
                group.push((c - b'!') as u32);
                if group.len() == 5 {
                    let v = group.iter().fold(0u64, |a, d| a * 85 + *d as u64);
                    out.extend_from_slice(&(v as u32).to_be_bytes());
                    group.clear();
                }
            }
            c if c.is_ascii_whitespace() => {}
            _ => bail!("bad ASCII85 data"),
        }
    }
    if !group.is_empty() {
        let n = group.len();
        while group.len() < 5 {
            group.push(84);
        }
        let v = group.iter().fold(0u64, |a, d| a * 85 + *d as u64);
        out.extend_from_slice(&(v as u32).to_be_bytes()[..n - 1]);
    }
    Ok(out)
}

/// Copies inherited page attributes onto each page so pages survive being moved to another tree.
fn inherit_page_attrs(doc: &mut lopdf::Document) {
    let pages: Vec<lopdf::ObjectId> = doc.get_pages().into_values().collect();
    for id in pages {
        for key in [&b"Resources"[..], b"MediaBox", b"CropBox", b"Rotate"] {
            let has = doc.get_dictionary(id).map(|d| d.has(key)).unwrap_or(true);
            if has {
                continue;
            }
            let mut parent = doc.get_dictionary(id).ok().and_then(|d| d.get(b"Parent").ok()).and_then(|p| p.as_reference().ok());
            let mut found = None;
            let mut guard = 0;
            while let (Some(pid), true) = (parent, guard < 32) {
                guard += 1;
                let Ok(pd) = doc.get_dictionary(pid) else { break };
                if let Ok(v) = pd.get(key) {
                    found = Some(v.clone());
                    break;
                }
                parent = pd.get(b"Parent").ok().and_then(|p| p.as_reference().ok());
            }
            if let (Some(v), Ok(d)) = (found, doc.get_dictionary_mut(id)) {
                d.set(key.to_vec(), v);
            }
        }
    }
}

/// Merges PDFs in order.
pub fn pdf_merge(docs: &[Vec<u8>]) -> Result<Vec<u8>> {
    use lopdf::{Document, Object, ObjectId};
    if docs.is_empty() {
        bail!("no PDFs to merge");
    }
    let mut max_id = 1;
    let mut page_order: Vec<(ObjectId, Object)> = vec![];
    let mut objects: BTreeMap<ObjectId, Object> = BTreeMap::new();
    for (i, bytes) in docs.iter().enumerate() {
        let mut doc = Document::load_mem(bytes).map_err(|e| anyhow!("PDF {}: {e}", i + 1))?;
        if doc.is_encrypted() {
            bail!("PDF {} is password-protected", i + 1);
        }
        inherit_page_attrs(&mut doc);
        doc.renumber_objects_with(max_id);
        max_id = doc.max_id + 1;
        for (_, id) in doc.get_pages() {
            page_order.push((id, doc.get_object(id)?.to_owned()));
        }
        objects.extend(doc.objects);
    }
    let mut out = Document::with_version("1.7");
    let mut catalog: Option<(ObjectId, Object)> = None;
    let mut pages_root: Option<ObjectId> = None;
    for (id, obj) in objects {
        match obj.type_name().unwrap_or(b"") {
            b"Catalog" => {
                if catalog.is_none() {
                    catalog = Some((id, obj));
                }
            }
            b"Pages" => {
                if pages_root.is_none() {
                    pages_root = Some(id);
                }
            }
            b"Page" | b"Outlines" | b"Outline" => {}
            _ => {
                out.objects.insert(id, obj);
            }
        }
    }
    let (catalog_id, catalog_obj) = catalog.ok_or_else(|| anyhow!("no catalog in the PDFs"))?;
    let pages_id = pages_root.ok_or_else(|| anyhow!("no page tree in the PDFs"))?;
    let kids: Vec<Object> = page_order.iter().map(|(id, _)| Object::Reference(*id)).collect();
    for (id, obj) in page_order.iter() {
        if let Ok(d) = obj.as_dict() {
            let mut d = d.clone();
            d.set("Parent", pages_id);
            out.objects.insert(*id, Object::Dictionary(d));
        }
    }
    out.objects.insert(pages_id, Object::Dictionary(lopdf::dictionary! { "Type" => "Pages", "Kids" => kids.clone(), "Count" => kids.len() as i64 }));
    let mut cat = catalog_obj.as_dict()?.clone();
    cat.set("Pages", pages_id);
    cat.remove(b"Outlines");
    cat.remove(b"AcroForm");
    out.objects.insert(catalog_id, Object::Dictionary(cat));
    out.trailer.set("Root", catalog_id);
    out.max_id = out.objects.keys().map(|k| k.0).max().unwrap_or(1);
    out.renumber_objects();
    out.compress();
    let mut buf = vec![];
    out.save_to(&mut buf)?;
    Ok(buf)
}

/// "1-3, 5, 8-" → page numbers (1-based) within `count`.
pub fn parse_ranges(spec: &str, count: u32) -> Result<Vec<Vec<u32>>> {
    let mut out = vec![];
    for part in spec.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let (a, b) = match part.split_once('-') {
            Some((a, b)) => (a.trim(), b.trim()),
            None => (part, part),
        };
        let a: u32 = if a.is_empty() { 1 } else { a.parse().map_err(|_| anyhow!("bad page range '{part}'"))? };
        let b: u32 = if b.is_empty() { count } else { b.parse().map_err(|_| anyhow!("bad page range '{part}'"))? };
        if a < 1 || b > count || a > b {
            bail!("page range '{part}' is outside 1–{count}");
        }
        out.push((a..=b).collect());
    }
    if out.is_empty() {
        bail!("give page ranges, e.g. 1-3, 5");
    }
    Ok(out)
}

/// A new PDF with only the given pages (1-based).
pub fn pdf_keep_pages(bytes: &[u8], keep: &[u32]) -> Result<Vec<u8>> {
    let mut doc = lopdf::Document::load_mem(bytes).map_err(|e| anyhow!("can't read the PDF: {e}"))?;
    let all: Vec<u32> = doc.get_pages().keys().copied().collect();
    let drop: Vec<u32> = all.into_iter().filter(|p| !keep.contains(p)).collect();
    doc.delete_pages(&drop);
    doc.prune_objects();
    doc.renumber_objects();
    doc.compress();
    let mut buf = vec![];
    doc.save_to(&mut buf)?;
    Ok(buf)
}

pub fn pdf_page_count(bytes: &[u8]) -> Result<u32> {
    let doc = lopdf::Document::load_mem(bytes).map_err(|e| anyhow!("can't read the PDF: {e}"))?;
    Ok(doc.get_pages().len() as u32)
}

// ------------------------------------------------------------------ OCR with a vision model

pub const OCR_PROMPT: &str = "Transcribe all text in this image exactly as written, in reading order. Keep tables as rows with \" | \" between cells. Don't add comments, headings or explanations; output only the text. If there is no text, output nothing.";

/// Reads images with the vision model PHI routing allows. Returns (text per image, model label, cost).
pub async fn ocr_images(
    state: &crate::AppState,
    wf: &crate::models::WorkflowSettings,
    images: &[(Vec<u8>, String)],
    local_model: &str,
    cloud_model: &str,
) -> Result<(Vec<String>, String, f64)> {
    use crate::copilot::{self, Backend, Settings};
    use base64::Engine as _;
    let s = Settings::load(state);
    let (b, _) = copilot::backend_for(state, &s, s.treat_as_phi(wf))?;
    let b = match b {
        Backend::Ollama { url, .. } => Backend::Ollama { url, model: if local_model.trim().is_empty() { s.vision_model.clone() } else { local_model.trim().to_string() } },
        other => crate::agent::with_overrides(other, "", cloud_model),
    };
    let mut texts = vec![];
    let mut cost = 0.0;
    for (bytes, mime) in images {
        let data = base64::engine::general_purpose::STANDARD.encode(bytes);
        let msg = match &b {
            Backend::Ollama { .. } => json!({ "role": "user", "content": OCR_PROMPT, "images": [data] }),
            Backend::OpenAi { .. } => json!({ "role": "user", "content": [
                { "type": "text", "text": OCR_PROMPT },
                { "type": "image_url", "image_url": { "url": format!("data:{mime};base64,{data}") } }
            ] }),
        };
        let (text, c) = copilot::complete(&state.http, &b, vec![msg], false).await.map_err(|e| {
            let m = format!("{e:#}");
            if m.contains("not found") || m.contains("isn't installed") {
                anyhow!("{m} — install a vision model, e.g. `ollama pull {}`", s.vision_model)
            } else {
                anyhow!("reading the image with {} failed: {m}", b.label())
            }
        })?;
        cost += c;
        texts.push(text.trim().to_string());
    }
    Ok((texts, b.label(), cost))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xml_helpers() {
        assert_eq!(xml_unescape("a &amp; b &lt;c&gt; &#233; &#x41; &bogus;"), "a & b <c> é A &bogus;");
        assert_eq!(tag_name("w:t xml:space=\"preserve\""), "w:t");
        assert_eq!(tag_name("/w:p"), "/w:p");
        assert_eq!(tag_name("w:br/"), "w:br");
        assert_eq!(column_letter(0), "A");
        assert_eq!(column_letter(27), "AB");
    }

    #[test]
    fn placeholders_split_across_runs() {
        let p = r#"<w:p><w:r><w:rPr><w:b/></w:rPr><w:t>Dear {{ na</w:t></w:r><w:r><w:t>me }}, see {{x}} &amp; {{unknown}}</w:t></w:r></w:p>"#;
        let vals = |k: &str| match k {
            "name" => Some("Ann <Lee>".to_string()),
            "x" => Some("1".to_string()),
            _ => None,
        };
        let mut missing = vec![];
        let out = fill_xml(p, &vals, &mut missing);
        assert!(out.contains("<w:t xml:space=\"preserve\">Dear Ann &lt;Lee&gt;, see 1 &amp; {{unknown}}</w:t>"), "{out}");
        assert!(out.contains("<w:b/>"), "formatting of the first run is kept");
        assert_eq!(missing, vec!["unknown"]);
        let untouched = "<w:p><w:r><w:t>plain</w:t></w:r></w:p><w:pPr/>";
        assert_eq!(fill_xml(untouched, &vals, &mut vec![]), untouched);
    }

    #[test]
    fn rows_and_csv() {
        let rows = read_csv(b"\xEF\xBB\xBFname;email\nAnn;a@x.org\n\"Lee; Bo\";b@x.org\n", None).unwrap();
        let items = rows_to_items(rows, true);
        assert_eq!(items[1]["name"], "Lee; Bo");
        let items = rows_to_items(vec![vec![json!("A"), Value::Null, json!("A")], vec![json!(1), json!(2), json!(3)], vec![Value::Null, json!("")]], true);
        assert_eq!(items, vec![json!({ "A": 1, "B": 2, "A_C": 3 })]);
        let cols = columns(&[json!({ "a": 1, "b": "x,y" }), json!({ "c": true })], &[]);
        assert_eq!(cols, ["a", "b", "c"]);
        let csv = write_csv(&[json!({ "a": 1, "b": "x,y" })], &cols, b',').unwrap();
        assert_eq!(String::from_utf8_lossy(&csv[3..]), "a,b,c\n1,\"x,y\",\n");
        assert_eq!(parse_ranges("1-2, 4, 6-", 7).unwrap(), vec![vec![1, 2], vec![4], vec![6, 7]]);
        assert!(parse_ranges("0-2", 5).is_err() && parse_ranges("4-9", 5).is_err());
        assert_eq!(pdf_date("D:20261201093000-06'00'").unwrap(), "2026-12-01T09:30:00");
        assert_eq!(ascii85_decode(b"<~87cURD]i,\"Ebo80~>").unwrap(), b"Hello World!");
        assert_eq!(undo_filters(b"48656C6C6F>", &["ASCIIHexDecode".into()]).unwrap(), b"Hello");
    }
}
