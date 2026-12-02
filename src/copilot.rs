//! Copilot: build and fix workflows by chatting. A language model (a local Ollama
//! model, or any OpenAI-compatible API such as OpenRouter) plans the change and calls
//! tools that edit the editor's draft workflow; every change is streamed back to the
//! browser so the canvas updates live. Modelled on RustCut's Copilot.
//!
//! PHI: by default the model only sees workflow definitions plus item *counts* and
//! *field names* from runs, never the item values. Admins can opt in to sharing data
//! (`shareData`), e.g. for a local model. Secrets are never sent: credentials are
//! referenced by id/name only.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use tokio::sync::mpsc::Sender;

use crate::engine::{self, RunRequest};
use crate::models::{Connection, Node, NodeSettings, Workflow, WorkflowSettings};
use crate::nodes;
use crate::AppState;

/// Most model ↔ tool round trips per request.
pub const MAX_STEPS: usize = 16;
pub const DEFAULT_OLLAMA_URL: &str = "http://127.0.0.1:11434";
pub const DEFAULT_OLLAMA_MODEL: &str = "qwen3:8b";
pub const DEFAULT_API_URL: &str = "https://openrouter.ai/api/v1";
pub const DEFAULT_API_MODEL: &str = "google/gemini-3.8-flash";
const KEY_SETTING: &str = "copilot_api_key";

// ------------------------------------------------------------------ settings

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default, rename_all = "camelCase")]
pub struct Settings {
    /// "off", "ollama" (local) or "openai" (OpenAI-compatible API, e.g. OpenRouter).
    pub backend: String,
    pub ollama_url: String,
    pub ollama_model: String,
    pub api_url: String,
    pub api_model: String,
    /// Let the model see item values from runs (otherwise only counts and field names).
    pub share_data: bool,
    /// Show the 🎤 button (browser speech recognition may send audio to the browser vendor).
    pub voice_input: bool,
    /// The cloud provider is covered by a BAA, so the Copilot may be used on PHI-tagged workflows.
    pub cloud_baa: bool,
    /// Where AI work on PHI workflows goes when the configured model is a cloud one:
    /// "local" (the Ollama model), "cloud" (only with `cloud_baa`) or "block".
    /// Settings saved before this option existed get "local".
    pub phi_route: String,
    /// With a cloud model, every workflow counts as PHI unless an admin verified it has none.
    pub phi_by_default: bool,
    /// Local speech-to-text server (whisper.cpp `/inference` or an OpenAI-compatible
    /// `/v1/audio/transcriptions`). Empty = off.
    pub whisper_url: String,
    pub whisper_model: String,
    /// Ollama vision model for reading scanned pages and photos (Extract from Document).
    pub vision_model: String,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            backend: "ollama".into(),
            ollama_url: std::env::var("N8R_OLLAMA_URL").ok().filter(|s| !s.is_empty()).unwrap_or_else(|| DEFAULT_OLLAMA_URL.into()),
            ollama_model: DEFAULT_OLLAMA_MODEL.into(),
            api_url: DEFAULT_API_URL.into(),
            api_model: DEFAULT_API_MODEL.into(),
            share_data: false,
            voice_input: false,
            cloud_baa: false,
            phi_route: "local".into(),
            phi_by_default: true,
            whisper_url: String::new(),
            whisper_model: "whisper-1".into(),
            vision_model: "qwen2.5vl:7b".into(),
        }
    }
}

impl Settings {
    pub fn load(state: &AppState) -> Settings {
        state.db.get_setting("copilot").ok().flatten().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
    }

    pub fn phi_route(&self) -> &str {
        match self.phi_route.as_str() {
            "local" | "block" => &self.phi_route,
            "cloud" if self.cloud_baa => "cloud",
            "cloud" => "block", // a cloud route without a confirmed BAA is never used
            _ if self.cloud_baa => "cloud",
            _ => "block",
        }
    }

    /// Whether AI work on a workflow must be treated as touching PHI.
    pub fn treat_as_phi(&self, wf: &crate::models::WorkflowSettings) -> bool {
        wf.contains_phi || (self.phi_by_default && !wf.verified_no_phi)
    }

    pub fn save(&self, state: &AppState) -> Result<()> {
        state.db.set_setting("copilot", &serde_json::to_string(self)?)
    }

    pub fn validate(&self) -> Result<()> {
        if !["off", "ollama", "openai"].contains(&self.backend.as_str()) {
            bail!("backend must be off, ollama or openai");
        }
        for u in [&self.ollama_url, &self.api_url] {
            if !(u.starts_with("http://") || u.starts_with("https://")) {
                bail!("URLs must start with http:// or https://");
            }
        }
        if self.ollama_model.trim().is_empty() || self.api_model.trim().is_empty() {
            bail!("model names can't be empty");
        }
        if !["local", "cloud", "block"].contains(&self.phi_route.as_str()) {
            bail!("PHI routing must be local, cloud or block");
        }
        if self.phi_route == "cloud" && !self.cloud_baa {
            bail!("sending PHI workflows to the cloud model needs the BAA confirmation");
        }
        let w = self.whisper_url.trim();
        if !w.is_empty() && !(w.starts_with("http://") || w.starts_with("https://")) {
            bail!("the speech-to-text URL must start with http:// or https://");
        }
        Ok(())
    }
}

/// The model to use for AI work on a workflow, applying the PHI rules. Returns the
/// backend and, when the PHI rules changed the choice, a note saying why.
pub fn backend_for(state: &AppState, s: &Settings, phi: bool) -> Result<(Backend, Option<String>)> {
    let b = Backend::from_settings(state, s)?;
    if b.local() || !phi {
        if let Backend::OpenAi { url, .. } = &b {
            crate::outbound::Policy::load(state).check(&format!("{url}/chat/completions"), false)?;
        }
        return Ok((b, None));
    }
    match s.phi_route() {
        "cloud" => {
            if let Backend::OpenAi { url, .. } = &b {
                // with PHI the host must also be on the PHI-approved list
                let host = reqwest::Url::parse(url).ok().and_then(|u| u.host_str().map(String::from)).unwrap_or_default();
                crate::outbound::Policy::load(state).check(&format!("{url}/chat/completions"), true).map_err(|e| {
                    anyhow!("This workflow may contain PHI: the cloud model is only used for it when {host} is on the PHI-approved hosts list (Settings → Outbound network). ({e})")
                })?;
            }
            Ok((b, None))
        }
        "local" => {
            let local = Backend::Ollama { url: s.ollama_url.trim_end_matches('/').into(), model: s.ollama_model.clone() };
            Ok((local.clone(), Some(format!("This workflow may contain PHI, so it uses the local model ({}) instead of the cloud model.", local.label()))))
        }
        _ => bail!(
            "This workflow may contain PHI and cloud AI isn't approved for PHI. An admin can send PHI workflows to the local model (Settings → AI Copilot), confirm a BAA, or mark this workflow as verified free of PHI."
        ),
    }
}

/// True for OpenRouter, where n8r can require zero-data-retention providers.
pub fn is_openrouter(url: &str) -> bool {
    reqwest::Url::parse(url).ok().and_then(|u| u.host_str().map(|h| h == "openrouter.ai" || h.ends_with(".openrouter.ai"))).unwrap_or(false)
}

/// OpenRouter provider routing: only providers that neither store prompts nor train on
/// them (zero data retention). Requests fail rather than fall back to other providers.
pub fn privacy_routing(url: &str, body: &mut Value) {
    if is_openrouter(url) {
        body["provider"] = json!({ "data_collection": "deny", "zdr": true });
    }
}

fn api_error(url: &str, status: u16, v: &Value) -> anyhow::Error {
    let msg = v["error"]["message"].as_str().unwrap_or("");
    let low = msg.to_lowercase();
    if is_openrouter(url) && (status == 404 || low.contains("data policy") || low.contains("no endpoints")) {
        return anyhow!("model API HTTP {status}: {msg} — n8r only allows OpenRouter providers with zero data retention; choose a model that has one (OpenRouter's model pages list ZDR providers).");
    }
    anyhow!("model API HTTP {status}: {msg}")
}

/// Stands in for data the model may not see; writing it back is ignored.
pub const HIDDEN: &str = "<hidden: data is only shared with a local model when data sharing is on>";

/// The API key and where it came from: environment first, then the encrypted setting.
pub fn api_key(state: &AppState) -> Option<(String, &'static str)> {
    for var in ["N8R_COPILOT_API_KEY", "OPENROUTER_API_KEY"] {
        if let Ok(k) = std::env::var(var) {
            if !k.trim().is_empty() {
                return Some((k.trim().to_string(), if var == "OPENROUTER_API_KEY" { "OPENROUTER_API_KEY environment variable" } else { "N8R_COPILOT_API_KEY environment variable" }));
            }
        }
    }
    let sealed = state.db.get_setting(KEY_SETTING).ok().flatten()?;
    state.vault.open(KEY_SETTING, &sealed).ok().map(|k| (k, "n8r settings (encrypted)"))
}

pub fn set_api_key(state: &AppState, key: Option<&str>) -> Result<()> {
    match key.map(str::trim).filter(|k| !k.is_empty()) {
        Some(k) => state.db.set_setting(KEY_SETTING, &state.vault.seal(KEY_SETTING, k)?),
        None => state.db.delete_setting(KEY_SETTING),
    }
}

#[derive(Clone, Debug)]
pub enum Backend {
    Ollama { url: String, model: String },
    OpenAi { url: String, key: String, model: String },
}

impl Backend {
    pub fn from_settings(state: &AppState, s: &Settings) -> Result<Backend> {
        match s.backend.as_str() {
            "ollama" => Ok(Backend::Ollama { url: s.ollama_url.trim_end_matches('/').into(), model: s.ollama_model.clone() }),
            "openai" => {
                let (key, _) = api_key(state).ok_or_else(|| anyhow!("No API key for the cloud model. An admin can add one in Settings → AI Copilot, or set OPENROUTER_API_KEY."))?;
                Ok(Backend::OpenAi { url: s.api_url.trim_end_matches('/').into(), key, model: s.api_model.clone() })
            }
            _ => bail!("The Copilot is turned off. An admin can turn it on in Settings → AI Copilot."),
        }
    }

    pub fn label(&self) -> String {
        match self {
            Backend::Ollama { model, .. } => format!("local · {model}"),
            Backend::OpenAi { model, .. } => format!("cloud · {model}"),
        }
    }

    pub fn local(&self) -> bool {
        matches!(self, Backend::Ollama { .. })
    }
}

/// Checks the backend answers and lists a few of its models.
pub async fn test_connection(state: &AppState, s: &Settings) -> Result<String> {
    let b = Backend::from_settings(state, s)?;
    let client = &state.http;
    match &b {
        Backend::Ollama { url, model } => {
            let v: Value = client
                .get(format!("{url}/api/tags"))
                .timeout(Duration::from_secs(5))
                .send()
                .await
                .map_err(|e| anyhow!("Ollama isn't reachable at {url} ({e}). Is it running?"))?
                .json()
                .await?;
            let names: Vec<String> = v["models"].as_array().map(|a| a.iter().filter_map(|m| m["name"].as_str().map(String::from)).collect()).unwrap_or_default();
            let base = model.split(':').next().unwrap_or(model);
            if names.iter().any(|n| n == model || n.split(':').next() == Some(base) && !model.contains(':')) {
                Ok(format!("Connected. Model {model} is installed."))
            } else {
                bail!("Connected, but {model} isn't installed. Run `ollama pull {model}`. Installed: {}", if names.is_empty() { "none".into() } else { names.join(", ") })
            }
        }
        Backend::OpenAi { url, key, model } => {
            let r = client.get(format!("{url}/models")).bearer_auth(key).timeout(Duration::from_secs(10)).send().await?;
            if !r.status().is_success() {
                bail!("The API answered HTTP {} — check the URL and key.", r.status().as_u16());
            }
            let v: Value = r.json().await.unwrap_or(Value::Null);
            let known = v["data"].as_array().map(|a| a.iter().any(|m| m["id"] == model.as_str())).unwrap_or(true);
            Ok(if known { format!("Connected. Model {model} is available.") } else { format!("Connected, but {model} wasn't in the model list — check the name.") })
        }
    }
}

// ------------------------------------------------------------------ request

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Draft {
    pub name: String,
    #[serde(default)]
    pub nodes: Vec<Node>,
    #[serde(default)]
    pub connections: Vec<Connection>,
    #[serde(default)]
    pub settings: WorkflowSettings,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChatRequest {
    pub workflow_id: String,
    pub workflow: Draft,
    #[serde(default)]
    pub history: Vec<Value>,
    pub message: String,
    #[serde(default)]
    pub allow_run: bool,
    #[serde(default)]
    pub selected_node: Option<String>,
}

/// Who asked, for the audit log.
pub struct Actor {
    pub email: String,
    pub ip: Option<String>,
    pub user_id: String,
    pub admin: bool,
}

// ------------------------------------------------------------------ session (tools)

pub struct Session {
    pub state: Arc<AppState>,
    pub wf: Workflow,
    pub changed: bool,
    pub allow_run: bool,
    pub share: bool,
    pub actor: String,
    /// The requesting user (None = no restriction, e.g. in tests).
    pub user: Option<(String, bool)>,
}

fn obj(props: Value, req: &[&str]) -> Value {
    json!({ "type": "object", "properties": props, "required": req })
}
fn tool(name: &str, desc: &str, params: Value) -> Value {
    json!({ "type": "function", "function": { "name": name, "description": desc, "parameters": params } })
}

fn settings_schema() -> Value {
    json!({ "type": "object", "description": "node settings",
        "properties": {
            "retryOnFail": { "type": "boolean" },
            "maxTries": { "type": "integer", "description": "1-10, default 3" },
            "waitBetweenTries": { "type": "integer", "description": "milliseconds, default 1000" },
            "onError": { "type": "string", "enum": ["stop", "continue"] },
            "notes": { "type": "string" }
        } })
}

/// The tools the model may call. `test_run` is only offered when the user allowed runs.
pub fn tools(allow_run: bool) -> Vec<Value> {
    let out_desc = "output of the source node: its label (\"true\"/\"false\" for If) or index; default the first";
    let mut v = vec![
        tool("get_workflow", "The current draft workflow: nodes (name, type, parameters) and connections.", obj(json!({}), &[])),
        tool(
            "list_node_types",
            "Full parameter reference (kinds, options, defaults, help) for node types.",
            obj(json!({ "type": { "type": "string", "description": "one node type; default all" } }), &[]),
        ),
        tool(
            "add_node",
            "Add a node. Give `after` to place it to the right of that node and connect it (from `after_output`).",
            obj(
                json!({
                    "type": { "type": "string", "description": "node type, e.g. httpRequest" },
                    "name": { "type": "string", "description": "unique display name; default from the type" },
                    "parameters": { "type": "object", "description": "parameter values by name (see the node reference)" },
                    "after": { "type": "string", "description": "name of the node to connect from" },
                    "after_output": { "description": out_desc }
                }),
                &["type"],
            ),
        ),
        tool(
            "update_node",
            "Change a node: merge `parameters` into its parameters, rename it, or enable/disable it.",
            obj(
                json!({
                    "name": { "type": "string" },
                    "parameters": { "type": "object" },
                    "new_name": { "type": "string" },
                    "disabled": { "type": "boolean" },
                    "settings": settings_schema()
                }),
                &["name"],
            ),
        ),
        tool("delete_node", "Delete a node and its connections.", obj(json!({ "name": { "type": "string" } }), &["name"])),
        tool(
            "connect",
            "Connect two nodes.",
            obj(
                json!({
                    "from": { "type": "string" }, "to": { "type": "string" },
                    "from_output": { "description": out_desc },
                    "to_input": { "type": "integer", "description": "input index of the target (Merge has 0 and 1); default 0" }
                }),
                &["from", "to"],
            ),
        ),
        tool(
            "disconnect",
            "Remove the connection(s) between two nodes.",
            obj(json!({ "from": { "type": "string" }, "to": { "type": "string" } }), &["from", "to"]),
        ),
        tool("rename_workflow", "Rename the workflow.", obj(json!({ "name": { "type": "string" } }), &["name"])),
        tool(
            "set_error_workflow",
            "Choose the workflow (it must start with an Error Trigger) that runs when this workflow fails in production; empty to clear.",
            obj(json!({ "workflow": { "type": "string", "description": "name or id" } }), &["workflow"]),
        ),
        tool("list_templates", "Ready-made, reviewed workflows (onboarding, offboarding, HL7 lab routing, ADT bed board, email triage, SFTP→SQL import, uptime monitor, failure alerts).", obj(json!({}), &[])),
        tool(
            "apply_template",
            "Replace the (empty or nearly empty) draft with a template's nodes and connections. Only when the user asks to start from a template or the canvas is empty.",
            obj(json!({ "id": { "type": "string" } }), &["id"]),
        ),
        tool("list_variables", "Instance variables usable as {{ $vars.KEY }} (keys and descriptions).", obj(json!({}), &[])),
        tool("list_workflows", "Other saved workflows (id, name, active, whether they can be called as a sub-workflow).", obj(json!({}), &[])),
        tool("list_credentials", "Stored credentials (id, name, type) that nodes can reference. Secrets are never shown.", obj(json!({}), &[])),
        tool(
            "get_executions",
            "Recent executions of this workflow (status, mode, time, error).",
            obj(json!({ "limit": { "type": "integer", "description": "default 10" } }), &[]),
        ),
        tool(
            "get_execution",
            "Per-node result of one execution: item counts, errors and the fields each node produced.",
            obj(json!({ "id": { "type": "string" } }), &["id"]),
        ),
    ];
    if allow_run {
        v.push(tool(
            "test_run",
            "Execute the current draft once (like the Execute button) and get each node's result. Has real side effects (HTTP calls). Use it when asked to test, or to check a fix.",
            obj(json!({ "start_node": { "type": "string", "description": "trigger to start from; default the manual trigger" } }), &[]),
        ));
    }
    v
}

fn param_defs(node_type: &str) -> Vec<Value> {
    nodes::describe(node_type).and_then(|d| d["parameters"].as_array().cloned()).unwrap_or_default()
}

/// One line per node type for the system prompt.
pub fn node_reference() -> String {
    let mut s = String::new();
    for d in nodes::descriptions() {
        let params: Vec<String> = d["parameters"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| {
                let name = p["name"].as_str().unwrap_or("");
                match p["kind"].as_str().unwrap_or("") {
                    "options" => format!("{name}[{}]", p["options"].as_array().map(|o| o.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join("|")).unwrap_or_default()),
                    "fields" => format!("{name}(list of {{name,value}})"),
                    "boolean" => format!("{name}(bool)"),
                    "credential" => format!("{name}(credential id{})", p["credentialType"].as_str().map(|t| format!(" of type {t}")).unwrap_or_default()),
                    "workflow" => format!("{name}(workflow name or id)"),
                    "code" => format!("{name}(Rhai script)"),
                    "json" => format!("{name}(JSON text)"),
                    "number" => format!("{name}(number)"),
                    _ => name.to_string(),
                }
            })
            .collect();
        let outs: Vec<&str> = d["outputs"].as_array().unwrap().iter().filter_map(|o| o.as_str()).collect();
        s.push_str(&format!(
            "- {} \"{}\" ({}; inputs {}; outputs {}): {}. Params: {}\n",
            d["type"].as_str().unwrap(),
            d["displayName"].as_str().unwrap(),
            d["group"].as_str().unwrap(),
            d["inputs"],
            outs.join("/"),
            d["description"].as_str().unwrap_or("").trim_end_matches('.'),
            if params.is_empty() { "none".into() } else { params.join(", ") }
        ));
    }
    s
}

impl Session {
    pub fn compact(&self) -> Value {
        let name_of = |id: &str| self.wf.node(id).map(|n| n.name.clone()).unwrap_or_default();
        json!({
            "name": self.wf.name,
            "active": self.wf.active,
            "errorWorkflow": self.state.db.get_workflow(&self.wf.settings.error_workflow).ok().flatten().map(|w| w.name),
            "nodes": self.wf.nodes.iter().map(|n| {
                let mut params = n.parameters.clone();
                if !self.share {
                    // sample data typed into the editor is data, not workflow structure
                    if params.get("testData").is_some_and(|v| !v.is_null() && v != "" && v != "[{}]" && v != &json!([]) && v != &json!([{}])) {
                        params.insert("testData".into(), json!(HIDDEN));
                    }
                }
                let mut v = json!({ "name": n.name, "type": n.node_type, "parameters": params });
                if n.disabled { v["disabled"] = json!(true); }
                if !n.settings.is_default() { v["settings"] = json!(n.settings); }
                v
            }).collect::<Vec<_>>(),
            "connections": self.wf.connections.iter().map(|c| {
                let label = self.wf.node(&c.source)
                    .and_then(|n| nodes::node_outputs(n).get(c.source_output).cloned())
                    .unwrap_or_else(|| c.source_output.to_string());
                json!({ "from": name_of(&c.source), "output": label, "to": name_of(&c.target), "input": c.target_input })
            }).collect::<Vec<_>>(),
        })
    }

    fn find(&self, name: &str) -> Result<usize> {
        let n = name.trim();
        if let Some(i) = self.wf.nodes.iter().position(|x| x.name == n) {
            return Ok(i);
        }
        let low = n.to_lowercase();
        let hits: Vec<usize> = self.wf.nodes.iter().enumerate().filter(|(_, x)| x.name.to_lowercase() == low).map(|(i, _)| i).collect();
        match hits.as_slice() {
            [i] => Ok(*i),
            _ => bail!("no node named '{n}'. Nodes: {}", self.wf.nodes.iter().map(|x| format!("'{}'", x.name)).collect::<Vec<_>>().join(", ")),
        }
    }

    fn unique_name(&self, base: &str) -> String {
        let names: HashSet<&str> = self.wf.nodes.iter().map(|n| n.name.as_str()).collect();
        if !names.contains(base) {
            return base.to_string();
        }
        (1..).map(|i| format!("{base} {i}")).find(|c| !names.contains(c.as_str())).unwrap()
    }

    fn output_index(node: &Node, out: Option<&Value>) -> Result<usize> {
        let node_type = &node.node_type;
        let outs = nodes::node_outputs(node);
        let idx = match out {
            None | Some(Value::Null) => 0,
            Some(Value::Number(n)) => n.as_u64().unwrap_or(0) as usize,
            Some(Value::String(s)) if s.trim().is_empty() || s == "main" => 0,
            Some(Value::String(s)) => match s.trim().parse::<usize>() {
                Ok(i) => i,
                Err(_) => outs
                    .iter()
                    .position(|o| o.eq_ignore_ascii_case(s.trim()))
                    .ok_or_else(|| anyhow!("{node_type} has no output '{s}'; outputs: {}", outs.join(", ")))?,
            },
            Some(other) => bail!("bad output {other}"),
        };
        if idx >= outs.len() {
            bail!("{node_type} has outputs {} (0..{})", outs.join(", "), outs.len() - 1);
        }
        Ok(idx)
    }

    /// Where to put a new node: right of `after` (fanning out by output), clear of others.
    fn place(&self, after: Option<(usize, usize)>) -> [f64; 2] {
        let mut p = match after {
            Some((i, out)) => {
                let n = &self.wf.nodes[i];
                let outs = nodes::node_outputs(n).len().max(1) as f64;
                [n.position[0] + 270.0, n.position[1] + (out as f64 - (outs - 1.0) / 2.0) * 140.0]
            }
            None if self.wf.nodes.is_empty() => [120.0, 200.0],
            None => {
                let max_x = self.wf.nodes.iter().map(|n| n.position[0]).fold(f64::MIN, f64::max);
                [max_x + 270.0, 200.0]
            }
        };
        let busy = |p: [f64; 2]| self.wf.nodes.iter().any(|n| (n.position[0] - p[0]).abs() < 210.0 && (n.position[1] - p[1]).abs() < 95.0);
        let mut tries = 0;
        while busy(p) && tries < 30 {
            p[1] += 110.0;
            tries += 1;
        }
        [p[0].round(), p[1].round()]
    }

    /// Checks parameter names against the node type and fixes common shapes.
    fn coerce_params(&self, node_type: &str, params: &Map<String, Value>) -> Result<Map<String, Value>> {
        let defs = param_defs(node_type);
        let mut out = Map::new();
        for (k, v) in params {
            let def = defs.iter().find(|d| d["name"] == k.as_str()).ok_or_else(|| {
                anyhow!(
                    "{node_type} has no parameter '{k}'. Valid: {}",
                    defs.iter().filter_map(|d| d["name"].as_str()).collect::<Vec<_>>().join(", ")
                )
            })?;
            let kind = def["kind"].as_str().unwrap_or("string");
            let val = match (kind, v) {
                ("fields", Value::Object(m)) => Value::Array(m.iter().map(|(n, x)| json!({ "name": n, "value": as_text(x) })).collect()),
                ("fields", Value::Array(a)) => Value::Array(
                    a.iter()
                        .map(|f| json!({ "name": f["name"].as_str().unwrap_or(""), "value": as_text(&f["value"]) }))
                        .collect(),
                ),
                ("fields", _) => bail!("'{k}' must be a list of {{name, value}}"),
                ("conditions", Value::Array(_)) => v.clone(),
                ("conditions", _) => bail!("'{k}' must be a list of {{column, op, value}}"),
                ("agentTools", Value::Array(a)) => Value::Array(
                    a.iter()
                        .map(|t| {
                            let wf = t["workflowId"].as_str().or(t["workflow"].as_str()).unwrap_or("");
                            Ok(json!({ "workflowId": self.resolve_workflow(wf)?, "name": t["name"].as_str().unwrap_or(""), "description": t["description"].as_str().unwrap_or("") }))
                        })
                        .collect::<Result<Vec<_>>>()?,
                ),
                ("agentTools", _) => bail!("'{k}' must be a list of {{workflow, name, description}}"),
                ("boolean", Value::Bool(b)) => Value::Bool(*b),
                ("boolean", Value::String(s)) => Value::Bool(s.eq_ignore_ascii_case("true")),
                ("boolean", _) => bail!("'{k}' must be true or false"),
                ("number", Value::Number(_)) => v.clone(),
                ("number", Value::String(_)) => v.clone(),
                ("options", Value::String(s)) => {
                    let opts: Vec<&str> = def["options"].as_array().map(|o| o.iter().filter_map(|x| x.as_str()).collect()).unwrap_or_default();
                    let hit = opts.iter().find(|o| o.eq_ignore_ascii_case(s)).ok_or_else(|| anyhow!("'{k}' must be one of {}", opts.join(", ")))?;
                    Value::String(hit.to_string())
                }
                ("credential", Value::String(s)) => Value::String(self.resolve_credential(s, def["credentialType"].as_str())?),
                ("workflow", Value::String(s)) => Value::String(self.resolve_workflow(s)?),
                ("json", Value::String(_)) | ("code", Value::String(_)) | ("string", Value::String(_)) => v.clone(),
                ("json", other) => Value::String(serde_json::to_string_pretty(other)?),
                (_, other) => Value::String(as_text(other)),
            };
            out.insert(k.clone(), val);
        }
        Ok(out)
    }

    fn can_see_workflow(&self, id: &str) -> bool {
        match &self.user {
            None | Some((_, true)) => true,
            Some((uid, false)) => self.state.db.workflow_role(id, uid).ok().flatten().is_some(),
        }
    }

    fn can_use_credential(&self, id: &str) -> bool {
        match &self.user {
            None | Some((_, true)) => true,
            Some((uid, false)) => self.state.db.credential_role(id, uid).ok().flatten().is_some(),
        }
    }

    /// Accepts a workflow id or name.
    fn resolve_workflow(&self, s: &str) -> Result<String> {
        if s.trim().is_empty() {
            return Ok(String::new());
        }
        let wfs: Vec<Workflow> = self.state.db.list_workflows()?.into_iter().filter(|w| self.can_see_workflow(&w.id)).collect();
        let w = wfs
            .iter()
            .find(|w| w.id == s.trim())
            .or_else(|| wfs.iter().find(|w| w.name.eq_ignore_ascii_case(s.trim())))
            .ok_or_else(|| anyhow!("no workflow '{s}' (list_workflows shows them)"))?;
        if w.id == self.wf.id {
            bail!("a workflow can't execute itself");
        }
        Ok(w.id.clone())
    }

    /// Accepts a credential id or name.
    fn resolve_credential(&self, s: &str, want_type: Option<&str>) -> Result<String> {
        if s.trim().is_empty() {
            return Ok(String::new());
        }
        let creds: Vec<Value> = self.state.db.list_credentials()?.into_iter().filter(|c| self.can_use_credential(c["id"].as_str().unwrap_or(""))).collect();
        let found = creds
            .iter()
            .find(|c| c["id"] == s)
            .or_else(|| creds.iter().find(|c| c["name"].as_str().map(|n| n.eq_ignore_ascii_case(s.trim())).unwrap_or(false)))
            .ok_or_else(|| anyhow!("no credential '{s}'. Ask the user to create it on the Credentials page (never put secrets in parameters)."))?;
        if let Some(t) = want_type {
            if found["type"] != t {
                bail!("credential '{}' is {}, but this needs {t}", found["name"].as_str().unwrap_or(""), found["type"].as_str().unwrap_or(""));
            }
        }
        Ok(found["id"].as_str().unwrap_or("").to_string())
    }

    /// Runs one tool. Returns (text for the model, whether the workflow changed).
    pub async fn call(&mut self, name: &str, a: &Value) -> Result<(String, bool)> {
        let s = |k: &str| a[k].as_str().unwrap_or("").trim().to_string();
        match name {
            "get_workflow" => Ok((self.compact().to_string(), false)),
            "list_node_types" => {
                let t = s("type");
                let list: Vec<&Value> = nodes::descriptions().iter().filter(|d| t.is_empty() || d["type"] == t.as_str()).collect();
                if list.is_empty() {
                    bail!("unknown node type '{t}'");
                }
                Ok((json!(list).to_string(), false))
            }
            "add_node" => {
                let t = s("type");
                let desc = nodes::describe(&t).ok_or_else(|| {
                    anyhow!("unknown node type '{t}'. Types: {}", nodes::descriptions().iter().filter_map(|d| d["type"].as_str()).collect::<Vec<_>>().join(", "))
                })?;
                let params = match a.get("parameters") {
                    Some(Value::Object(m)) => self.coerce_params(&t, m)?,
                    _ => Map::new(),
                };
                let after = match a.get("after").and_then(|v| v.as_str()).filter(|v| !v.trim().is_empty()) {
                    Some(n) => {
                        let i = self.find(n)?;
                        let out = Self::output_index(&self.wf.nodes[i], a.get("after_output"))?;
                        if desc["inputs"].as_u64().unwrap_or(1) == 0 {
                            bail!("{t} is a trigger and can't have an input; add it without `after`");
                        }
                        Some((i, out))
                    }
                    None => None,
                };
                let wanted = s("name");
                let name = self.unique_name(if wanted.is_empty() { desc["displayName"].as_str().unwrap() } else { &wanted });
                let node = Node {
                    id: uuid::Uuid::new_v4().to_string(),
                    name: name.clone(),
                    node_type: t.clone(),
                    position: self.place(after),
                    parameters: params,
                    disabled: false,
                    settings: Default::default(),
                };
                let id = node.id.clone();
                self.wf.nodes.push(node);
                let mut msg = format!("added '{name}' ({t})");
                if let Some((i, out)) = after {
                    let src = self.wf.nodes[i].id.clone();
                    self.wf.connections.push(Connection { source: src, source_output: out, target: id, target_input: 0 });
                    msg.push_str(&format!(", connected from '{}'", self.wf.nodes[i].name));
                }
                Ok((msg, true))
            }
            "update_node" => {
                let i = self.find(&s("name"))?;
                let t = self.wf.nodes[i].node_type.clone();
                let mut done = vec![];
                if let Some(Value::Object(m)) = a.get("parameters") {
                    let mut m = m.clone();
                    m.retain(|_, v| v != HIDDEN); // the model echoing a placeholder back changes nothing
                    let p = self.coerce_params(&t, &m)?;
                    let keys: Vec<String> = p.keys().cloned().collect();
                    self.wf.nodes[i].parameters.extend(p);
                    done.push(format!("set {}", keys.join(", ")));
                }
                let nn = s("new_name");
                if !nn.is_empty() && nn != self.wf.nodes[i].name {
                    if self.wf.nodes.iter().any(|n| n.name == nn) {
                        bail!("a node named '{nn}' already exists");
                    }
                    self.wf.nodes[i].name = nn.clone();
                    done.push(format!("renamed to '{nn}'"));
                }
                if let Some(Value::Object(m)) = a.get("settings") {
                    let mut cur = serde_json::to_value(&self.wf.nodes[i].settings)?;
                    for (k, v) in m {
                        cur[k] = v.clone();
                    }
                    let ns: NodeSettings = serde_json::from_value(cur).map_err(|e| anyhow!("bad settings: {e}"))?;
                    if !["", "stop", "continue"].contains(&ns.on_error.as_str()) {
                        bail!("onError must be stop or continue");
                    }
                    self.wf.nodes[i].settings = ns;
                    done.push("updated settings".into());
                }
                if let Some(d) = a.get("disabled").and_then(|v| v.as_bool()) {
                    self.wf.nodes[i].disabled = d;
                    done.push(if d { "disabled".into() } else { "enabled".into() });
                }
                if done.is_empty() {
                    bail!("nothing to change: give parameters, new_name, disabled or settings");
                }
                Ok((format!("'{}': {}", self.wf.nodes[i].name, done.join("; ")), true))
            }
            "delete_node" => {
                let i = self.find(&s("name"))?;
                let n = self.wf.nodes.remove(i);
                self.wf.connections.retain(|c| c.source != n.id && c.target != n.id);
                Ok((format!("deleted '{}'", n.name), true))
            }
            "connect" => {
                let (f, t) = (self.find(&s("from"))?, self.find(&s("to"))?);
                if f == t {
                    bail!("a node can't connect to itself");
                }
                let out = Self::output_index(&self.wf.nodes[f], a.get("from_output"))?;
                let inputs = nodes::describe(&self.wf.nodes[t].node_type).and_then(|d| d["inputs"].as_u64()).unwrap_or(1) as usize;
                let input = a.get("to_input").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                if inputs == 0 {
                    bail!("'{}' is a trigger and has no inputs", self.wf.nodes[t].name);
                }
                if input >= inputs {
                    bail!("'{}' has {inputs} input(s)", self.wf.nodes[t].name);
                }
                let c = Connection { source: self.wf.nodes[f].id.clone(), source_output: out, target: self.wf.nodes[t].id.clone(), target_input: input };
                if self.wf.connections.contains(&c) {
                    return Ok(("already connected".into(), false));
                }
                self.wf.connections.push(c);
                Ok((format!("connected '{}' → '{}'", self.wf.nodes[f].name, self.wf.nodes[t].name), true))
            }
            "disconnect" => {
                let (f, t) = (self.wf.nodes[self.find(&s("from"))?].id.clone(), self.wf.nodes[self.find(&s("to"))?].id.clone());
                let before = self.wf.connections.len();
                self.wf.connections.retain(|c| !(c.source == f && c.target == t));
                let n = before - self.wf.connections.len();
                if n == 0 {
                    bail!("those nodes aren't connected");
                }
                Ok((format!("removed {n} connection(s)"), true))
            }
            "rename_workflow" => {
                let n = s("name");
                if n.is_empty() {
                    bail!("name can't be empty");
                }
                self.wf.name = n.clone();
                Ok((format!("workflow renamed to '{n}'"), true))
            }
            "list_templates" => Ok((json!(crate::ai::template_list()).to_string(), false)),
            "apply_template" => {
                let t = crate::ai::instantiate(&s("id"))?;
                let real = self.wf.nodes.iter().filter(|n| n.node_type != "manualTrigger").count();
                if real > 1 {
                    bail!("the canvas already has {real} nodes; ask the user before replacing them (or build the template's steps with add_node)");
                }
                self.wf.nodes = t.nodes;
                self.wf.connections = t.connections;
                if self.wf.name.trim().is_empty() || self.wf.name == "My workflow" {
                    self.wf.name = t.name;
                }
                self.wf.settings.contains_phi |= t.settings.contains_phi;
                Ok((format!("applied template; now fill in the credentials and placeholder values: {}", self.compact()), true))
            }
            "set_error_workflow" => {
                let w = s("workflow");
                if w.is_empty() {
                    self.wf.settings.error_workflow.clear();
                    return Ok(("error workflow cleared".into(), true));
                }
                let id = self.resolve_workflow(&w)?;
                let target = self.state.db.get_workflow(&id)?.ok_or_else(|| anyhow!("not found"))?;
                if !target.nodes.iter().any(|n| n.node_type == "errorTrigger") {
                    bail!("'{}' has no Error Trigger node; add one to it first", target.name);
                }
                self.wf.settings.error_workflow = id;
                Ok((format!("error workflow set to '{}'", target.name), true))
            }
            "list_variables" => {
                let vars = engine::load_vars(&self.state);
                let descs: std::collections::HashMap<String, String> = self.state.db.list_variables()?.into_iter().map(|(k, _, d, _)| (k, d)).collect();
                let list: Vec<Value> = vars.keys().map(|k| json!({ "key": k, "description": descs.get(k).cloned().unwrap_or_default() })).collect();
                Ok((if list.is_empty() { "no variables defined".into() } else { json!(list).to_string() }, false))
            }
            "list_workflows" => {
                let list: Vec<Value> = self
                    .state
                    .db
                    .list_workflows()?
                    .into_iter()
                    .filter(|w| w.id != self.wf.id && self.can_see_workflow(&w.id))
                    .map(|w| json!({ "id": w.id, "name": w.name, "active": w.active,
                                     "callable": w.nodes.iter().any(|n| n.node_type == "workflowTrigger") }))
                    .collect();
                Ok((if list.is_empty() { "no other workflows".into() } else { json!(list).to_string() }, false))
            }
            "list_credentials" => {
                let list: Vec<Value> = self
                    .state
                    .db
                    .list_credentials()?
                    .into_iter()
                    .filter(|c| self.can_use_credential(c["id"].as_str().unwrap_or("")))
                    .map(|c| json!({ "id": c["id"], "name": c["name"], "type": c["type"] }))
                    .collect();
                Ok((if list.is_empty() { "no credentials stored".into() } else { json!(list).to_string() }, false))
            }
            "get_executions" => {
                let limit = a["limit"].as_i64().unwrap_or(10).clamp(1, 50);
                let list: Vec<Value> = self
                    .state
                    .db
                    .list_executions(Some(&self.wf.id), limit)?
                    .into_iter()
                    .map(|e| {
                        json!({ "id": e["id"], "status": e["status"], "mode": e["mode"], "startedAt": e["startedAt"],
                                "error": e["error"].as_str().map(|x| redact(x, self.share)) })
                    })
                    .collect();
                Ok((if list.is_empty() { "no executions yet".into() } else { json!(list).to_string() }, false))
            }
            "get_execution" => {
                let id = s("id");
                let (meta, data) = self.state.db.get_execution(&id)?.ok_or_else(|| anyhow!("no execution '{id}'"))?;
                if meta["workflowId"] != self.wf.id.as_str() {
                    bail!("execution '{id}' belongs to another workflow");
                }
                self.state.audit(&self.actor, "execution.view", &id, "via copilot", None);
                let runs: Value = match data {
                    Some(sealed) => serde_json::from_str(&self.state.vault.open(&id, &sealed)?)?,
                    None => Value::Null,
                };
                Ok((
                    json!({
                        "status": meta["status"], "mode": meta["mode"], "startedAt": meta["startedAt"],
                        "error": meta["error"].as_str().map(|x| redact(x, self.share)),
                        "nodes": if runs.is_null() { json!("execution data was not saved") } else { summarize(&runs, self.share) },
                    })
                    .to_string(),
                    false,
                ))
            }
            "test_run" => {
                if !self.allow_run {
                    bail!("test runs are not allowed in this chat; ask the user to tick 'Allow test runs' or press Execute");
                }
                self.wf.validate().map_err(|e| anyhow!("the workflow is invalid: {e}"))?;
                let start = match s("start_node") {
                    x if x.is_empty() => None,
                    x => Some(self.wf.nodes[self.find(&x)?].id.clone()),
                };
                let pins = engine::load_pins(&self.state, &self.wf.id);
                let req = RunRequest { workflow: self.wf.clone(), mode: "copilot".into(), start_node: start, trigger_items: None, depth: 0, pins, resume: None, persist_waits: false };
                let res = engine::run_and_record(&self.state, req, &self.actor).await;
                let runs = serde_json::to_value(&res.node_runs)?;
                Ok((
                    json!({
                        "status": res.status, "executionId": res.execution_id,
                        "error": res.error.as_deref().map(|x| redact(x, self.share)),
                        "nodes": summarize(&runs, self.share),
                    })
                    .to_string(),
                    false,
                ))
            }
            other => bail!("unknown tool '{other}'"),
        }
    }

    /// Problems worth mentioning after an edit.
    pub fn warnings(&self) -> Vec<String> {
        let mut w = vec![];
        if let Err(e) = self.wf.validate() {
            w.push(e);
        }
        for n in &self.wf.nodes {
            let has_input = self.wf.connections.iter().any(|c| c.target == n.id);
            if !nodes::is_trigger(&n.node_type) && !has_input {
                w.push(format!("'{}' has no incoming connection, so it never runs", n.name));
            }
        }
        if !self.wf.nodes.iter().any(|n| nodes::is_trigger(&n.node_type)) && !self.wf.nodes.is_empty() {
            w.push("the workflow has no trigger".into());
        }
        w
    }
}

fn as_text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

/// Without data sharing, error texts are cut before anything that may echo a
/// response body (the HTTP node writes "HTTP 404 — <body>").
pub fn redact(err: &str, share: bool) -> String {
    let e = if share { err.to_string() } else { err.split(" — ").next().unwrap_or(err).to_string() };
    e.chars().take(if share { 1500 } else { 300 }).collect()
}

/// Per-node run summary for the model. Values only when sharing is on.
pub fn summarize(runs: &Value, share: bool) -> Value {
    let list = runs.as_array().cloned().unwrap_or_default();
    Value::Array(
        list.iter()
            .map(|r| {
                let outputs = r["outputs"].as_array().cloned().unwrap_or_default();
                let mut v = json!({
                    "node": r["nodeName"],
                    "items": outputs.iter().map(|o| o.as_array().map(|a| a.len()).unwrap_or(0)).collect::<Vec<_>>(),
                });
                if let Some(e) = r["error"].as_str() {
                    v["error"] = json!(redact(e, share));
                }
                let first = outputs.iter().find_map(|o| o.as_array().and_then(|a| a.first()).cloned());
                if let Some(item) = first {
                    if share {
                        let mut t = item.to_string();
                        if t.len() > 1500 {
                            let mut cut = 1500;
                            while !t.is_char_boundary(cut) {
                                cut -= 1;
                            }
                            t.truncate(cut);
                            t.push('…');
                        }
                        v["firstItem"] = json!(t);
                    } else {
                        v["fields"] = json!(field_paths(&item, "", 2));
                    }
                }
                v
            })
            .collect(),
    )
}

/// Field names (dotted, a couple of levels deep) — structure without values.
fn field_paths(v: &Value, prefix: &str, depth: usize) -> Vec<String> {
    let mut out = vec![];
    if let Value::Object(m) = v {
        for (k, x) in m.iter().take(40) {
            let p = if prefix.is_empty() { k.clone() } else { format!("{prefix}.{k}") };
            match x {
                Value::Object(_) if depth > 0 => out.extend(field_paths(x, &p, depth - 1)),
                Value::Array(_) => out.push(format!("{p}[]")),
                _ => out.push(p),
            }
        }
    }
    out
}

// ------------------------------------------------------------------ prompt

pub fn system_prompt(s: &Session, selected: Option<&str>) -> String {
    format!(
        "You are the Copilot inside n8r, an n8n-style workflow automation tool. The user asks you to build, change, \
explain or debug the workflow open in the editor. Carry out changes by calling tools, then answer in one or two short \
sentences saying what you did (it may be read aloud: no markdown, no ids). If the request is a question, answer it briefly.\n\
Rules:\n\
- Act, don't ask, when the intent is clear. Ask a short question only when it is genuinely ambiguous.\n\
- 'this node', 'it', 'the selected node' mean the selected node.\n\
- Refer to nodes by name. Every workflow needs a trigger: manualTrigger for testing, webhook or schedule to run on its own. \
  Build left to right with add_node(after=...). An If node routes items to its 'true' or 'false' output.\n\
- Never put passwords, API keys or tokens into parameters. Use a credential (list_credentials); if none fits, tell the \
  user to create one on the Credentials page. Webhooks use authentication headerAuth with an httpHeaderAuth credential \
  unless the user explicitly wants none.\n\
- Parameters accept expressions: {{{{ $json.field }}}}, {{{{ $json[\"a b\"] }}}}, {{{{ $node[\"Node Name\"].json.field }}}}, \
  {{{{ $json.qty * 2 }}}}, {{{{ \"Hi \" + $json.name }}}}, {{{{ $now }}}}, {{{{ $today }}}}, {{{{ $itemIndex }}}}. \
  The webhook item looks like {{headers, query, body, method, path}}, so posted JSON is $json.body.x.\n\
- Code nodes run Rhai, not JavaScript: `items` is an array of object maps. Modify by index \
  (`for i in 0..items.len() {{ items[i].total = items[i].qty * 2; }}`) because loop variables are copies; object map \
  literals are `#{{a: 1}}`; build arrays with `let out = []; out.push(x);`; a missing property is `()`; the last \
  expression (an array) is the result.\n\
- Switch: set `value`, `operation` and `rules` (each rule's name becomes an output, its value is compared); \
  connect from the rule's name or \"fallback\". Loop Over Items (splitInBatches): process items from its 'loop' output and \
  connect the last node of the loop back into it; results leave on 'done'. Reuse logic with Execute Workflow \
  (workflowId = another workflow's name) — the called workflow needs a workflowTrigger.\n\
- Reliability: for flaky calls set node settings {{retryOnFail: true, maxTries, waitBetweenTries}}; onError \"continue\" passes \
  items on with an `error` field instead of failing. To be alerted on failures, set_error_workflow to a workflow that \
  starts with an errorTrigger (its item has execution.error, execution.lastNode, workflow.name).\n\
- Use {{{{ $vars.KEY }}}} for environment-specific values such as base URLs (list_variables); never for secrets.\n\
- Messaging: sendEmail (smtp credential; to/cc/subject/body, format text|html), teams (teamsWebhook credential; title, \
  text, facts list, buttonText/buttonUrl), slack (slackWebhook or slackBot credential; channel for bots, text), \
  emailTrigger (imap credential) starts a workflow per new email ({{{{ $json.subject }}}}, from, text). \
  postgresTrigger (postgres credential): mode rowChanges (schema, table, events insert|update|delete|insert+update|all; \
  item {{op, table, new, old}}), channel (channel; item {{channel, payload}}) or poll (table, cursorColumn, pollSeconds). Never put PHI in \
  Teams/Slack messages unless the workflow is tagged PHI and the host is approved for it.\n\
- Data: sql (postgres/mysql/mssql credential; operation select|execute; query with placeholders $1 / ? / @P1 and \
  values in the `params` list — never build SQL text from expressions). For PostgreSQL prefer the postgres node: \
  operation select|insert|update|upsert|delete|executeQuery, schema (default public), table, conditions list \
  [{{column, op (= != < <= > >= LIKE ILIKE IN \"NOT IN\" \"IS NULL\" \"IS NOT NULL\"), value}}], combine AND|OR, sort \
  \"col DESC\", limit; writes use columnMode auto (item fields matching columns) or manual (columns list name→value), \
  matchColumns (empty = primary key) for update/upsert, returnRows, transaction all|none. sftp (operation list|download|upload|rename|\
  delete|mkdir, path, pattern like *.csv). To process new files on a schedule: schedule → sftp list → loop → sftp \
  download → … → sftp rename into a done/ folder.\n\
- Files travel in items as {{fileName, mimeType, size, data(base64)}}: emailTrigger attachments.N, webhook uploads \
  files.<field>, httpRequest downloads (responseFormat auto/file) $json.file, sftp download $json.file, localFiles \
  (operation list|read|write|move|delete|mkdir; path inside N8R_FILE_DIRS; fileField). httpRequest bodyType file \
  uploads a file.
- Documents: extractDocument (fileField; PDF/Word/PowerPoint/Excel/CSV/images; outputMode auto = spreadsheet rows \
  as items, otherwise $json.document {{text, pages|paragraphs|tables|slides}}; ocr auto|always|never for scans), \
  convertToFile (format xlsx|csv|json|text, mode all|each, fileName) → $json.file, pdf (operation info|split|pages|merge, \
  ranges \"1-3, 5\"), wordTemplate (templatePath inside N8R_FILE_DIRS or templateField; {{{{placeholders}}}} from item \
  fields) → $json.file. Typical: emailTrigger → extractDocument (fileField attachments.0) → ai/aiAgent.
- AI Agent (type aiAgent): prompt (per item), system (instructions), tools = list of {{workflow (name or id; it must \
  start with workflowTrigger), name, description}}, sqlCredentialId (postgres, read-only SELECTs), httpGet, maxSteps, \
  memory none|session with sessionKey; result in $json.agent.output. Use it when the task needs lookups or several \
  steps; use the plain ai node for one-shot summarize/classify/extract.
- AI node (type ai): operation summarize|classify (categories \"A, B, C\")|extract (fields list name→description)|prompt \
  (instructions); text param is the input; result goes to $json.ai (or outputField). It uses the same model as you.\n\
- Templates: list_templates / apply_template give a reviewed starting point for common IT and clinical flows.\n\
- Schedule cron has 6 fields: sec min hour day month weekday, e.g. \"0 0 8 * * Mon-Fri\".\n\
- Your edits change the editor's draft; the user saves with Save. You can't save, activate or delete the workflow.\n\
- To debug, read get_executions / get_execution{run}. Run results show item counts and field names{data}.\n\n\
Node types:\n{refs}\n\
Current workflow ({active}):\n{wf}\n{sel}",
        run = if s.allow_run { ", or call test_run" } else { " (test runs are off; the user can press Execute)" },
        data = if s.share { " and the first item's values" } else { ", not values (patient data stays private)" },
        refs = node_reference(),
        active = if s.wf.active { "ACTIVE — saved changes go live" } else { "inactive" },
        wf = s.compact(),
        sel = selected.map(|n| format!("Selected node: '{n}'.")).unwrap_or_else(|| "No node selected.".into()),
    )
}

// ------------------------------------------------------------------ model calls

pub type Call = (String, String, Value);

/// A plain completion (no tools) with the configured model — used by the AI node.
/// `json_mode` asks the model for a JSON object. Returns (text, cost in USD).
pub async fn complete(http: &reqwest::Client, backend: &Backend, messages: Vec<Value>, json_mode: bool) -> Result<(String, f64)> {
    match backend {
        Backend::OpenAi { url, key, model } => {
            let mut body = json!({ "model": model, "messages": messages, "temperature": 0.1, "usage": { "include": true } });
            if json_mode {
                body["response_format"] = json!({ "type": "json_object" });
            }
            privacy_routing(url, &mut body);
            let r = http.post(format!("{url}/chat/completions")).bearer_auth(key).header("X-Title", "n8r AI node").timeout(Duration::from_secs(180)).json(&body).send().await.map_err(|e| anyhow!("the model API isn't reachable ({e})"))?;
            let status = r.status();
            let v: Value = r.json().await.unwrap_or(Value::Null);
            if !status.is_success() {
                return Err(api_error(url, status.as_u16(), &v));
            }
            Ok((clean(v["choices"][0]["message"]["content"].as_str().unwrap_or("")), v["usage"]["cost"].as_f64().unwrap_or(0.0)))
        }
        Backend::Ollama { url, model } => {
            let mut body = json!({ "model": model, "messages": messages, "stream": false, "think": false, "options": { "num_ctx": 16384, "temperature": 0.1 } });
            if json_mode {
                body["format"] = json!("json");
            }
            for attempt in 0..2 {
                let r = http.post(format!("{url}/api/chat")).timeout(Duration::from_secs(300)).json(&body).send().await.map_err(|e| anyhow!("Ollama isn't reachable at {url} ({e})"))?;
                let status = r.status();
                let text = r.text().await.unwrap_or_default();
                if !status.is_success() {
                    if text.contains("does not support thinking") && attempt == 0 {
                        body.as_object_mut().unwrap().remove("think");
                        continue;
                    }
                    bail!("Ollama: HTTP {}: {}", status.as_u16(), text.chars().take(300).collect::<String>());
                }
                let v: Value = serde_json::from_str(&text)?;
                return Ok((clean(v["message"]["content"].as_str().unwrap_or("")), 0.0));
            }
            unreachable!()
        }
    }
}

/// One model turn: the assistant message (as it goes back into the history), its tool calls and the cost.
pub async fn ask(http: &reqwest::Client, backend: &Backend, messages: Vec<Value>, tools: &[Value]) -> Result<(Value, Vec<Call>, f64)> {
    match backend {
        Backend::OpenAi { url, key, model } => {
            let mut body = json!({ "model": model, "messages": messages, "tools": tools, "temperature": 0.2, "usage": { "include": true } });
            privacy_routing(url, &mut body);
            let r = http
                .post(format!("{url}/chat/completions"))
                .bearer_auth(key)
                .header("X-Title", "n8r Copilot")
                .timeout(Duration::from_secs(180))
                .json(&body)
                .send()
                .await
                .map_err(|e| anyhow!("the model API isn't reachable ({e})"))?;
            let status = r.status();
            let text = r.text().await.unwrap_or_default();
            if !status.is_success() {
                let msg = serde_json::from_str::<Value>(&text)
                    .ok()
                    .and_then(|v| v["error"]["message"].as_str().map(String::from))
                    .unwrap_or_else(|| text.chars().take(300).collect());
                bail!(match status.as_u16() {
                    401 | 403 => format!("the API key was rejected ({msg})"),
                    402 => format!("the API account is out of credit ({msg})"),
                    429 => format!("rate limited by the model API — try again shortly ({msg})"),
                    c => api_error(url, c, &json!({ "error": { "message": msg } })).to_string(),
                });
            }
            let v: Value = serde_json::from_str(&text).context("the model API returned unreadable JSON")?;
            if let Some(e) = v["error"]["message"].as_str() {
                bail!("model API error: {e}");
            }
            let mut msg = v["choices"][0]["message"].clone();
            if msg.is_null() {
                bail!("the model returned no message");
            }
            let cost = v["usage"]["cost"].as_f64().unwrap_or(0.0);
            let calls: Vec<Call> = msg["tool_calls"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .map(|c| {
                            let args = match &c["function"]["arguments"] {
                                Value::String(s) if s.trim().is_empty() => json!({}),
                                Value::String(s) => serde_json::from_str(s).unwrap_or_else(|_| json!({})),
                                v => v.clone(),
                            };
                            (c["id"].as_str().unwrap_or("").to_string(), c["function"]["name"].as_str().unwrap_or("").to_string(), args)
                        })
                        .collect()
                })
                .unwrap_or_default();
            // Keep only what the API accepts back in the history.
            let content = msg["content"].clone();
            let tool_calls = msg["tool_calls"].take();
            let mut m = json!({ "role": "assistant", "content": if content.is_null() { json!("") } else { content } });
            if tool_calls.as_array().is_some_and(|a| !a.is_empty()) {
                m["tool_calls"] = tool_calls;
            }
            Ok((m, calls, cost))
        }
        Backend::Ollama { url, model } => {
            let mut body = json!({
                "model": model, "messages": messages, "tools": tools, "stream": false, "think": false,
                "options": { "num_ctx": 16384, "temperature": 0.2 },
            });
            for attempt in 0..2 {
                let r = http
                    .post(format!("{url}/api/chat"))
                    .timeout(Duration::from_secs(300))
                    .json(&body)
                    .send()
                    .await
                    .map_err(|e| anyhow!("Ollama isn't reachable at {url} ({e}). Start Ollama, or ask an admin to switch the Copilot to another model."))?;
                let status = r.status();
                let text = r.text().await.unwrap_or_default();
                if !status.is_success() {
                    if text.contains("does not support thinking") && attempt == 0 {
                        body.as_object_mut().unwrap().remove("think");
                        continue;
                    }
                    if text.contains("does not support tools") {
                        bail!("the local model `{model}` can't use tools — pick qwen3 (or another tool-capable model) in Settings → AI Copilot");
                    }
                    if text.contains("not found") {
                        bail!("the local model `{model}` isn't installed — run `ollama pull {model}`");
                    }
                    bail!("Ollama: HTTP {}: {}", status.as_u16(), text.chars().take(300).collect::<String>());
                }
                let v: Value = serde_json::from_str(&text).context("Ollama returned unreadable JSON")?;
                let msg = v["message"].clone();
                let calls = msg["tool_calls"]
                    .as_array()
                    .map(|a| a.iter().map(|c| (String::new(), c["function"]["name"].as_str().unwrap_or("").to_string(), c["function"]["arguments"].clone())).collect())
                    .unwrap_or_default();
                return Ok((msg, calls, 0.0));
            }
            unreachable!()
        }
    }
}

/// Drops `<think>` blocks some local models emit and tidies whitespace.
pub fn clean(s: &str) -> String {
    let mut out = s.to_string();
    while let (Some(a), Some(b)) = (out.find("<think>"), out.find("</think>")) {
        if b < a {
            break;
        }
        out.replace_range(a..b + "</think>".len(), "");
    }
    out.trim().to_string()
}

/// Keeps the last ~40 messages, starting at a user message so tool replies keep their calls.
pub fn trim_history(history: &mut Vec<Value>) {
    if history.len() > 40 {
        let cut = history.iter().enumerate().skip(history.len() - 40).find(|(_, m)| m["role"] == "user").map(|(i, _)| i).unwrap_or(history.len());
        history.drain(..cut);
    }
}

/// A short, human-readable description of a tool call for the chat log.
fn describe(name: &str, a: &Value) -> String {
    let s = |k: &str| a[k].as_str().unwrap_or("").to_string();
    match name {
        "add_node" => format!("➕ add {} {}", s("type"), if s("name").is_empty() { String::new() } else { format!("'{}'", s("name")) }),
        "update_node" => format!("✏️ update '{}'", s("name")),
        "delete_node" => format!("🗑 delete '{}'", s("name")),
        "connect" => format!("🔗 connect '{}' → '{}'", s("from"), s("to")),
        "disconnect" => format!("✂️ disconnect '{}' → '{}'", s("from"), s("to")),
        "rename_workflow" => format!("✏️ rename workflow to '{}'", s("name")),
        "test_run" => "▶ test run".into(),
        "get_workflow" => "👀 read workflow".into(),
        "list_node_types" => "📖 node reference".into(),
        "list_credentials" => "🔑 list credentials".into(),
        "list_workflows" => "📚 list workflows".into(),
        "list_variables" => "🔧 list variables".into(),
        "list_templates" => "🧩 list templates".into(),
        "apply_template" => format!("🧩 apply template '{}'", s("id")),
        "set_error_workflow" => format!("🚨 error workflow → '{}'", s("workflow")),
        "get_executions" => "📜 recent executions".into(),
        "get_execution" => "🔍 inspect execution".into(),
        other => other.to_string(),
    }
}

// ------------------------------------------------------------------ the loop

async fn emit(tx: &Sender<Value>, v: Value) -> bool {
    tx.send(v).await.is_ok()
}

/// Runs one Copilot request, streaming events to `tx` until done. Stops early when the
/// browser goes away (the receiver is dropped).
pub async fn run(state: Arc<AppState>, actor: Actor, req: ChatRequest, tx: Sender<Value>) {
    let settings = Settings::load(&state);
    let saved = match state.db.get_workflow(&req.workflow_id) {
        Ok(Some(w)) => w,
        _ => {
            emit(&tx, json!({ "type": "error", "message": "workflow not found" })).await;
            return;
        }
    };
    // PHI status: the saved workflow or the draft may say PHI; only the saved one can vouch "no PHI".
    let mut draft_settings = req.workflow.settings;
    draft_settings.verified_no_phi = saved.settings.verified_no_phi;
    let phi = settings.treat_as_phi(&saved.settings) || settings.treat_as_phi(&draft_settings);
    let (backend, note) = match backend_for(&state, &settings, phi) {
        Ok(b) => b,
        Err(e) => {
            emit(&tx, json!({ "type": "error", "message": e.to_string() })).await;
            return;
        }
    };
    let wf = Workflow {
        id: saved.id.clone(),
        name: req.workflow.name,
        active: saved.active,
        nodes: req.workflow.nodes,
        connections: req.workflow.connections,
        settings: draft_settings,
        created_at: saved.created_at,
        updated_at: saved.updated_at,
    };
    let actor_label = format!("copilot via {}", actor.email);
    if let Some(n) = &note {
        emit(&tx, json!({ "type": "status", "text": n })).await;
    }
    // Data (item values, test data, error bodies) only ever goes to a local model.
    let share = settings.share_data && backend.local();
    let mut session = Session {
        state: state.clone(),
        wf,
        changed: false,
        allow_run: req.allow_run,
        share,
        actor: actor_label,
        user: Some((actor.user_id.clone(), actor.admin)),
    };
    let tools = tools(req.allow_run);
    let mut history = req.history;
    history.retain(|m| matches!(m["role"].as_str(), Some("user" | "assistant" | "tool")));
    if !backend.local() {
        // Earlier tool results may hold data seen by a local model: a cloud model only
        // gets the conversation text.
        history.retain(|m| m["role"] != "tool");
        for m in history.iter_mut() {
            if let Some(o) = m.as_object_mut() {
                o.remove("tool_calls");
            }
        }
        history.retain(|m| m["role"] == "user" || m["content"].as_str().is_some_and(|c| !c.trim().is_empty()));
    }
    trim_history(&mut history);
    history.push(json!({ "role": "user", "content": req.message }));

    emit(&tx, json!({ "type": "status", "text": format!("Thinking ({})…", backend.label()) })).await;
    let max_result = if backend.local() { 8_000 } else { 24_000 };
    let mut usd = 0.0;
    let mut steps = 0;
    let mut tool_count = 0;
    let mut reply = String::new();
    let mut failure: Option<String> = None;

    'outer: loop {
        if steps >= MAX_STEPS {
            reply = "I stopped after too many steps — tell me what's left and I'll continue.".into();
            emit(&tx, json!({ "type": "say", "text": reply, "last": true })).await;
            break;
        }
        steps += 1;
        if tx.is_closed() {
            break;
        }
        let mut messages = vec![json!({ "role": "system", "content": system_prompt(&session, req.selected_node.as_deref()) })];
        messages.extend(history.iter().cloned());
        let (msg, calls, cost) = match ask(&state.http, &backend, messages, &tools).await {
            Ok(x) => x,
            Err(e) => {
                failure = Some(format!("{e:#}"));
                break;
            }
        };
        usd += cost;
        let text = clean(msg["content"].as_str().unwrap_or(""));
        history.push(msg);
        if calls.is_empty() {
            reply = if text.is_empty() { "Done.".into() } else { text };
            emit(&tx, json!({ "type": "say", "text": reply, "last": true })).await;
            break;
        }
        if !text.is_empty() && !emit(&tx, json!({ "type": "say", "text": text, "last": false })).await {
            break;
        }
        for (id, name, args) in calls {
            tool_count += 1;
            let label = describe(&name, &args);
            let (mut content, ok) = match session.call(&name, &args).await {
                Ok((text, changed)) => {
                    if changed {
                        session.changed = true;
                        let draft = json!({ "name": session.wf.name, "nodes": session.wf.nodes, "connections": session.wf.connections, "settings": session.wf.settings });
                        if !emit(&tx, json!({ "type": "workflow", "workflow": draft })).await {
                            break 'outer;
                        }
                    }
                    (text, true)
                }
                Err(e) => (format!("ERROR: {e:#}"), false),
            };
            if !emit(&tx, json!({ "type": "tool", "name": name, "summary": label, "ok": ok, "detail": if ok { Value::Null } else { json!(content) } })).await {
                break 'outer;
            }
            if content.len() > max_result {
                let mut cut = max_result;
                while !content.is_char_boundary(cut) {
                    cut -= 1;
                }
                content.truncate(cut);
                content.push_str("\n…(truncated)");
            }
            history.push(match backend {
                Backend::OpenAi { .. } => json!({ "role": "tool", "tool_call_id": id, "content": content }),
                Backend::Ollama { .. } => json!({ "role": "tool", "tool_name": name, "content": content }),
            });
        }
    }

    state.audit(
        &actor.email,
        "copilot.request",
        &session.wf.id,
        &format!(
            "backend={} steps={steps} tools={tool_count} changed={} usd={usd:.4}{}",
            backend.label(),
            session.changed,
            if failure.is_some() { " failed" } else { "" }
        ),
        actor.ip.as_deref(),
    );
    match failure {
        Some(e) => {
            emit(&tx, json!({ "type": "error", "message": e, "history": history, "changed": session.changed })).await;
        }
        None => {
            emit(
                &tx,
                json!({ "type": "done", "reply": reply, "history": history, "usd": usd, "changed": session.changed,
                        "warnings": if session.changed { session.warnings() } else { vec![] } }),
            )
            .await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session() -> Session {
        let state = Arc::new(crate::test_state());
        let wf = Workflow { settings: Default::default(), id: "w1".into(), name: "T".into(), active: false, nodes: vec![], connections: vec![], created_at: String::new(), updated_at: String::new() };
        Session { state, wf, changed: false, allow_run: true, share: false, actor: "test".into(), user: None }
    }

    #[tokio::test]
    async fn builds_a_workflow_with_tools() {
        let mut s = session();
        s.call("add_node", &json!({ "type": "manualTrigger", "name": "Start" })).await.unwrap();
        s.call("add_node", &json!({ "type": "if", "name": "Check", "after": "start",
            "parameters": { "value1": "{{ $json.n }}", "operation": "GT", "value2": "5" } })).await.unwrap();
        s.call("add_node", &json!({ "type": "set", "name": "Big", "after": "Check", "after_output": "true",
            "parameters": { "fields": { "size": "big" }, "keepOnlySet": "true" } })).await.unwrap();
        s.call("add_node", &json!({ "type": "noOp", "name": "Small", "after": "Check", "after_output": 1 })).await.unwrap();
        assert_eq!(s.wf.nodes.len(), 4);
        assert_eq!(s.wf.connections.len(), 3);
        let big = &s.wf.nodes[2];
        assert_eq!(big.parameters["fields"], json!([{ "name": "size", "value": "big" }]));
        assert_eq!(big.parameters["keepOnlySet"], json!(true));
        assert_eq!(s.wf.nodes[1].parameters["operation"], json!("gt"));
        // true/false branches are fanned out, not stacked
        assert_ne!(s.wf.nodes[2].position, s.wf.nodes[3].position);
        assert!(s.warnings().is_empty(), "{:?}", s.warnings());
        let c = s.compact();
        assert_eq!(c["connections"][1]["output"], "true");

        // errors are informative
        let e = s.call("update_node", &json!({ "name": "Big", "parameters": { "nope": 1 } })).await.unwrap_err().to_string();
        assert!(e.contains("Valid: fields, keepOnlySet"), "{e}");
        assert!(s.call("add_node", &json!({ "type": "webhook", "after": "Start" })).await.is_err());
        assert!(s.call("connect", &json!({ "from": "Check", "to": "Big", "from_output": "maybe" })).await.is_err());

        s.call("delete_node", &json!({ "name": "Small" })).await.unwrap();
        assert_eq!(s.wf.connections.len(), 2);

        // test_run executes the draft; values stay private without sharing
        s.call("update_node", &json!({ "name": "Start", "parameters": { "testData": [{ "n": 9, "ssn": "123-45-6789" }] } })).await.unwrap();
        s.state.db.save_workflow(&mut s.wf.clone()).unwrap();
        let (out, _) = s.call("test_run", &json!({})).await.unwrap();
        assert!(out.contains("\"status\":\"success\""), "{out}");
        assert!(!out.contains("123-45-6789"), "{out}");
        assert!(out.contains("ssn"), "field names are shared: {out}");
    }

    #[tokio::test]
    async fn credentials_by_name_and_no_secrets() {
        let mut s = session();
        let (n, ct) = s.state.vault.encrypt("c1", br#"{"name":"X-Key","value":"topsecret"}"#).unwrap();
        s.state.db.insert_credential("c1", "Hook key", "httpHeaderAuth", &n, &ct).unwrap();
        s.call("add_node", &json!({ "type": "webhook", "parameters": { "path": "x", "credentialId": "hook key" } })).await.unwrap();
        assert_eq!(s.wf.nodes[0].parameters["credentialId"], "c1");
        let (list, _) = s.call("list_credentials", &json!({})).await.unwrap();
        assert!(list.contains("Hook key") && !list.contains("topsecret"));
    }

    #[test]
    fn redaction_and_history() {
        assert_eq!(redact("Fetch: HTTP 500 — {\"patient\":\"Ann\"}", false), "Fetch: HTTP 500");
        assert!(redact("HTTP 500 — body", true).contains("body"));
        let mut h: Vec<Value> = (0..50).map(|i| json!({ "role": if i % 3 == 0 { "user" } else { "tool" }, "content": i })).collect();
        trim_history(&mut h);
        assert!(h.len() <= 40 && h[0]["role"] == "user");
        assert_eq!(clean("<think>hmm</think> Done."), "Done.");
        assert!(node_reference().contains("httpRequest"));
        assert!(tools(false).iter().all(|t| t["function"]["name"] != "test_run"));
        for t in tools(true) {
            assert_eq!(t["function"]["parameters"]["type"], "object");
        }
    }

    #[test]
    fn phi_routing_rules() {
        use crate::models::WorkflowSettings;
        let state = crate::test_state();
        set_api_key(&state, Some("sk-test")).unwrap();
        let mut s = Settings { backend: "openai".into(), ..Default::default() };
        let plain = WorkflowSettings::default();
        let verified = WorkflowSettings { verified_no_phi: true, ..Default::default() };
        let tagged = WorkflowSettings { contains_phi: true, verified_no_phi: true, ..Default::default() };
        // PHI by default: only verified workflows count as non-PHI; the PHI tag always wins
        assert!(s.treat_as_phi(&plain));
        assert!(!s.treat_as_phi(&verified));
        assert!(s.treat_as_phi(&tagged));
        s.phi_by_default = false;
        assert!(!s.treat_as_phi(&plain));
        assert!(s.treat_as_phi(&tagged));

        // default route: PHI work falls back to the local model, with a note
        let (b, note) = backend_for(&state, &s, true).unwrap();
        assert!(b.local() && note.is_some());
        let (b, note) = backend_for(&state, &s, false).unwrap();
        assert!(!b.local() && note.is_none());
        s.phi_route = "block".into();
        assert!(backend_for(&state, &s, true).is_err());
        // cloud for PHI needs the BAA confirmation, and the host on the PHI-approved list
        s.phi_route = "cloud".into();
        assert!(s.validate().is_err());
        assert!(backend_for(&state, &s, true).is_err(), "no BAA → never cloud");
        s.cloud_baa = true;
        let e = backend_for(&state, &s, true).unwrap_err().to_string();
        assert!(e.to_lowercase().contains("phi"), "{e}");
        // settings saved before the option existed fall back to the local model
        let old: Settings = serde_json::from_value(json!({ "backend": "openai", "cloudBaa": true })).unwrap();
        assert_eq!(old.phi_route(), "local");
    }

    #[test]
    fn openrouter_requests_require_zero_retention() {
        let mut body = json!({ "model": "x" });
        privacy_routing("https://openrouter.ai/api/v1", &mut body);
        assert_eq!(body["provider"], json!({ "data_collection": "deny", "zdr": true }));
        let mut other = json!({ "model": "x" });
        privacy_routing("https://my-azure.openai.azure.com/openai/v1", &mut other);
        assert!(other.get("provider").is_none(), "other APIs may reject unknown fields");
        assert!(!is_openrouter("https://openrouter.ai.evil.example/api"));
        let e = api_error("https://openrouter.ai/api/v1", 404, &json!({ "error": { "message": "No endpoints found matching your data policy" } })).to_string();
        assert!(e.contains("zero data retention"), "{e}");
    }

    #[tokio::test]
    async fn cloud_context_hides_test_data() {
        let mut s = session();
        s.call("add_node", &json!({ "type": "manualTrigger", "name": "Start", "parameters": { "testData": [{ "mrn": "A100", "name": "Ann Lee" }] } })).await.unwrap();
        let c = s.compact().to_string();
        assert!(!c.contains("Ann Lee") && c.contains("hidden"), "{c}");
        // the model echoing the placeholder back doesn't overwrite the real data
        s.call("update_node", &json!({ "name": "Start", "parameters": { "testData": HIDDEN } })).await.unwrap();
        assert!(s.wf.nodes[0].parameters["testData"].to_string().contains("Ann Lee"));
        s.share = true;
        assert!(s.compact().to_string().contains("Ann Lee"), "a local model with sharing on sees it");
    }
}
