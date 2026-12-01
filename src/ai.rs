//! AI features beyond the Copilot: the AI node (summarise / classify / extract /
//! custom prompt over item data), speech-to-text through a local Whisper server,
//! and the library of vetted workflow templates.

use anyhow::{anyhow, bail, Result};
use serde_json::{json, Value};

use crate::copilot::{self, Backend, Settings};
use crate::AppState;

// ------------------------------------------------------------------ AI node

/// The model backend for AI work on a workflow, applying the PHI rules:
/// PHI-tagged workflows may only use a cloud model when an admin confirmed a BAA.
pub fn backend_for(state: &AppState, phi: bool) -> Result<(Backend, Settings)> {
    let s = Settings::load(state);
    let b = Backend::from_settings(state, &s)?;
    if let Backend::OpenAi { url, .. } = &b {
        if phi && !s.cloud_baa {
            bail!("this workflow is tagged as containing PHI and the configured AI model is a cloud service without a confirmed BAA (Settings → AI Copilot)");
        }
        crate::outbound::Policy::load(state).check(&format!("{url}/chat/completions"), phi)?;
    }
    Ok((b, s))
}

/// Pulls the first JSON object/array out of a model reply (handles ```json fences and chatter).
pub fn parse_json_reply(text: &str) -> Result<Value> {
    let t = text.trim();
    if let Ok(v) = serde_json::from_str(t) {
        return Ok(v);
    }
    let unfenced = t.trim_start_matches("```json").trim_start_matches("```").trim_end_matches("```").trim();
    if let Ok(v) = serde_json::from_str(unfenced) {
        return Ok(v);
    }
    for (open, close) in [('{', '}'), ('[', ']')] {
        if let (Some(a), Some(b)) = (t.find(open), t.rfind(close)) {
            if b > a {
                if let Ok(v) = serde_json::from_str(&t[a..=b]) {
                    return Ok(v);
                }
            }
        }
    }
    bail!("the model didn't return valid JSON: {}", t.chars().take(200).collect::<String>())
}

pub struct AiTask {
    pub operation: String,
    pub text: String,
    pub instructions: String,
    pub categories: Vec<String>,
    /// (name, description) for extract
    pub fields: Vec<(String, String)>,
}

/// Runs one AI task. Returns the value to put on the item and the cost (USD).
pub async fn run_task(state: &AppState, phi: bool, task: &AiTask) -> Result<(Value, f64)> {
    if task.text.trim().is_empty() {
        bail!("there's no text to work on (check the Text parameter)");
    }
    let (backend, _) = backend_for(state, phi)?;
    let system = "You are a careful assistant inside a hospital IT automation tool. Use only the text you are given; \
never invent facts. If the text doesn't contain something, say so (or use null).";
    let (prompt, json_mode) = match task.operation.as_str() {
        "summarize" => (format!("Summarise the following text in at most 3 sentences.{}\n\nTEXT:\n{}", extra(&task.instructions), task.text), false),
        "classify" => {
            if task.categories.is_empty() {
                bail!("give at least two categories");
            }
            (
                format!(
                    "Classify the text into exactly one of these categories: {}.{}\nAnswer as JSON: {{\"category\": \"<one of the categories>\", \"confidence\": <0..1>, \"reason\": \"<short>\"}}\n\nTEXT:\n{}",
                    task.categories.iter().map(|c| format!("\"{c}\"")).collect::<Vec<_>>().join(", "),
                    extra(&task.instructions),
                    task.text
                ),
                true,
            )
        }
        "extract" => {
            if task.fields.is_empty() {
                bail!("list the fields to extract");
            }
            let spec = task.fields.iter().map(|(n, d)| format!("- \"{n}\": {d}")).collect::<Vec<_>>().join("\n");
            (format!("Extract these fields from the text. Use null when a field isn't present.{}\n{spec}\nAnswer as a JSON object with exactly those keys.\n\nTEXT:\n{}", extra(&task.instructions), task.text), true)
        }
        "prompt" => {
            if task.instructions.trim().is_empty() {
                bail!("write the prompt (instructions)");
            }
            (format!("{}\n\nTEXT:\n{}", task.instructions, task.text), false)
        }
        other => bail!("unknown AI operation '{other}'"),
    };
    let messages = vec![json!({ "role": "system", "content": system }), json!({ "role": "user", "content": prompt })];
    let (reply, cost) = copilot::complete(&state.http, &backend, messages, json_mode).await?;
    let value = match task.operation.as_str() {
        "classify" => {
            let mut v = parse_json_reply(&reply)?;
            let got = v["category"].as_str().unwrap_or("").trim().to_string();
            // snap to a declared category (models sometimes change the case)
            let snapped = task.categories.iter().find(|c| c.eq_ignore_ascii_case(&got)).cloned();
            v["category"] = match snapped {
                Some(c) => json!(c),
                None => json!(task.categories.iter().find(|c| c.eq_ignore_ascii_case("other")).cloned().unwrap_or(got)),
            };
            v
        }
        "extract" => {
            let v = parse_json_reply(&reply)?;
            let mut out = serde_json::Map::new();
            for (n, _) in &task.fields {
                out.insert(n.clone(), v.get(n).cloned().unwrap_or(Value::Null));
            }
            Value::Object(out)
        }
        _ => Value::String(reply),
    };
    Ok((value, cost))
}

fn extra(i: &str) -> String {
    if i.trim().is_empty() { String::new() } else { format!("\nAdditional instructions: {}", i.trim()) }
}

// ------------------------------------------------------------------ speech to text

/// Sends a WAV recording to the configured Whisper server and returns the text.
/// whisper.cpp (`…/inference`) and OpenAI-compatible (`…/v1/audio/transcriptions`) servers are supported.
pub async fn transcribe(state: &AppState, wav: Vec<u8>) -> Result<String> {
    let s = Settings::load(state);
    let url = s.whisper_url.trim().to_string();
    if url.is_empty() {
        bail!("no speech-to-text server is configured (Settings → AI Copilot)");
    }
    // audio may contain PHI: only to an approved host
    crate::outbound::Policy::load(state).check(&url, false)?;
    let part = reqwest::multipart::Part::bytes(wav).file_name("speech.wav").mime_str("audio/wav")?;
    let mut form = reqwest::multipart::Form::new().part("file", part).text("response_format", "json").text("temperature", "0");
    if !url.trim_end_matches('/').ends_with("/inference") {
        form = form.text("model", if s.whisper_model.trim().is_empty() { "whisper-1".to_string() } else { s.whisper_model.clone() });
    }
    let r = state.http.post(&url).multipart(form).timeout(std::time::Duration::from_secs(120)).send().await.map_err(|e| anyhow!("speech server isn't reachable ({e})"))?;
    let status = r.status();
    let text = r.text().await.unwrap_or_default();
    if !status.is_success() {
        bail!("speech server answered HTTP {}: {}", status.as_u16(), text.chars().take(200).collect::<String>());
    }
    let v: Value = serde_json::from_str(&text).unwrap_or(Value::String(text));
    Ok(v["text"].as_str().or(v.as_str()).unwrap_or("").trim().to_string())
}

// ------------------------------------------------------------------ templates

pub struct Template {
    pub id: &'static str,
    pub json: &'static str,
}

pub const TEMPLATES: &[Template] = &[
    Template { id: "new-hire-onboarding", json: include_str!("../templates/new-hire-onboarding.json") },
    Template { id: "offboarding", json: include_str!("../templates/offboarding.json") },
    Template { id: "lab-result-routing", json: include_str!("../templates/lab-result-routing.json") },
    Template { id: "adt-bed-board", json: include_str!("../templates/adt-bed-board.json") },
    Template { id: "helpdesk-email-triage", json: include_str!("../templates/helpdesk-email-triage.json") },
    Template { id: "nightly-sftp-claims", json: include_str!("../templates/nightly-sftp-claims.json") },
    Template { id: "uptime-monitor", json: include_str!("../templates/uptime-monitor.json") },
    Template { id: "failure-alerts", json: include_str!("../templates/failure-alerts.json") },
];

pub fn template(id: &str) -> Option<Value> {
    TEMPLATES.iter().find(|t| t.id == id).and_then(|t| serde_json::from_str(t.json).ok())
}

/// Summaries for the gallery / Copilot (no node bodies).
pub fn template_list() -> Vec<Value> {
    TEMPLATES
        .iter()
        .filter_map(|t| {
            let v: Value = serde_json::from_str(t.json).ok()?;
            let creds: std::collections::BTreeSet<String> = v["nodes"]
                .as_array()?
                .iter()
                .filter_map(|n| n["requiresCredential"].as_str().map(String::from))
                .collect();
            Some(json!({ "id": t.id, "name": v["name"], "description": v["description"], "tags": v["tags"],
                         "nodes": v["nodes"].as_array().map(|a| a.len()), "credentials": creds, "containsPhi": v["settings"]["containsPhi"] }))
        })
        .collect()
}

/// Turns a template into a workflow (fresh node ids so it can be used many times).
pub fn instantiate(id: &str) -> Result<crate::models::Workflow> {
    let mut v = template(id).ok_or_else(|| anyhow!("no template '{id}'"))?;
    let mut map = std::collections::HashMap::new();
    if let Some(nodes) = v["nodes"].as_array_mut() {
        for n in nodes.iter_mut() {
            let new = uuid::Uuid::new_v4().to_string();
            map.insert(n["id"].as_str().unwrap_or("").to_string(), new.clone());
            n["id"] = json!(new);
            if let Some(o) = n.as_object_mut() {
                o.remove("requiresCredential");
            }
        }
    }
    if let Some(conns) = v["connections"].as_array_mut() {
        for c in conns.iter_mut() {
            for k in ["source", "target"] {
                let old = c[k].as_str().unwrap_or("").to_string();
                c[k] = json!(map.get(&old).cloned().unwrap_or(old));
            }
        }
    }
    let wf: crate::models::Workflow = serde_json::from_value(json!({
        "name": v["name"], "nodes": v["nodes"], "connections": v["connections"], "settings": v["settings"],
    }))?;
    Ok(wf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn templates_are_valid_workflows() {
        assert_eq!(template_list().len(), TEMPLATES.len(), "every template parses");
        for t in TEMPLATES {
            let wf = instantiate(t.id).unwrap_or_else(|e| panic!("{}: {e}", t.id));
            wf.validate().unwrap_or_else(|e| panic!("{}: {e}", t.id));
            assert!(wf.nodes.iter().any(|n| crate::nodes::is_trigger(&n.node_type)), "{} has a trigger", t.id);
            for n in &wf.nodes {
                let defs = crate::nodes::describe(&n.node_type).unwrap()["parameters"].as_array().unwrap().clone();
                for k in n.parameters.keys() {
                    assert!(defs.iter().any(|d| d["name"] == k.as_str()), "{}: '{}' has unknown parameter '{k}'", t.id, n.name);
                }
                // every non-trigger node is reachable
                if !crate::nodes::is_trigger(&n.node_type) {
                    assert!(wf.connections.iter().any(|c| c.target == n.id), "{}: '{}' is not connected", t.id, n.name);
                }
            }
        }
        let a = instantiate("offboarding").unwrap();
        let b = instantiate("offboarding").unwrap();
        assert_ne!(a.nodes[0].id, b.nodes[0].id, "fresh ids each time");
    }

    #[test]
    fn json_replies() {
        assert_eq!(parse_json_reply("```json\n{\"a\":1}\n```").unwrap(), json!({"a": 1}));
        assert_eq!(parse_json_reply("Sure! {\"category\":\"Hardware\"} hope that helps").unwrap()["category"], "Hardware");
        assert!(parse_json_reply("no json here").is_err());
    }
}
