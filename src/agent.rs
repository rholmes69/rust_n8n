//! AI Agent node: a model that can call tools in a loop until it has an answer.
//! Tools are other workflows (started through their "When Called by Another
//! Workflow" trigger), an optional read-only PostgreSQL query, an optional HTTP GET,
//! and the current time. The model is chosen by the same PHI routing as the AI node.

use anyhow::{anyhow, bail, Result};
use serde_json::{json, Value};

use crate::copilot::{self, Backend, Settings};
use crate::models::Workflow;
use crate::AppState;

pub const MAX_STEPS_LIMIT: usize = 20;
const MEMORY_MESSAGES: usize = 20;
const TOOL_RESULT_CHARS: usize = 12_000;

#[derive(Debug, Clone)]
pub struct WorkflowTool {
    pub workflow_id: String,
    pub name: String,
    pub description: String,
}

pub struct AgentConfig {
    pub system: String,
    pub prompt: String,
    pub workflow_tools: Vec<WorkflowTool>,
    /// PostgreSQL credential id for the read-only `sql_query` tool.
    pub sql_credential: Option<String>,
    pub http_get: bool,
    pub max_steps: usize,
    /// Conversation memory key (None = no memory).
    pub session: Option<String>,
    pub local_model: String,
    pub cloud_model: String,
}

/// One tool call, as shown in the node output.
pub fn step(tool: &str, input: &Value, ok: bool, result: &str) -> Value {
    let short: String = result.chars().take(500).collect();
    json!({ "tool": tool, "input": input, "ok": ok, "result": if result.chars().count() > 500 { format!("{short}…") } else { short } })
}

/// Turns a label into a tool name the APIs accept (letters, digits, _; max 64).
pub fn tool_name(label: &str) -> String {
    let mut s: String = label.trim().chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '_' }).collect();
    while s.contains("__") {
        s = s.replace("__", "_");
    }
    let s = s.trim_matches('_').chars().take(64).collect::<String>();
    if s.is_empty() { "workflow".into() } else { s }
}

fn tool(name: &str, desc: &str, params: Value) -> Value {
    json!({ "type": "function", "function": { "name": name, "description": desc, "parameters": params } })
}

pub fn tool_specs(cfg: &AgentConfig) -> Vec<Value> {
    let mut v = vec![tool("current_time", "The current date and time (server time zone).", json!({ "type": "object", "properties": {} }))];
    for t in &cfg.workflow_tools {
        v.push(tool(
            &t.name,
            &t.description,
            json!({ "type": "object", "properties": { "query": { "type": "string", "description": "what to look up or do" } },
                    "required": ["query"], "additionalProperties": true }),
        ));
    }
    if cfg.sql_credential.is_some() {
        v.push(tool(
            "sql_query",
            "Run one read-only PostgreSQL SELECT and get up to 100 rows. Use information_schema to find tables and columns first if unsure.",
            json!({ "type": "object", "properties": { "sql": { "type": "string" } }, "required": ["sql"] }),
        ));
    }
    if cfg.http_get {
        v.push(tool(
            "http_get",
            "GET a URL (only hosts allowed by the n8r outbound policy) and return the status and up to 12,000 characters of the body.",
            json!({ "type": "object", "properties": { "url": { "type": "string" } }, "required": ["url"] }),
        ));
    }
    v
}

/// Applies per-node model overrides to whichever backend the PHI routing picked.
pub fn with_overrides(b: Backend, local: &str, cloud: &str) -> Backend {
    match b {
        Backend::Ollama { url, model } => Backend::Ollama { url, model: if local.trim().is_empty() { model } else { local.trim().to_string() } },
        Backend::OpenAi { url, key, model } => Backend::OpenAi { url, key, model: if cloud.trim().is_empty() { model } else { cloud.trim().to_string() } },
    }
}

fn memory_key(wf_id: &str, node_id: &str, session: &str) -> String {
    use sha2::Digest;
    format!("agentmem:{wf_id}:{node_id}:{}", &hex::encode(sha2::Sha256::digest(session.as_bytes()))[..24])
}

fn load_memory(state: &AppState, key: &str) -> Vec<Value> {
    state
        .db
        .get_setting(key)
        .ok()
        .flatten()
        .and_then(|sealed| state.vault.open(key, &sealed).ok())
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_memory(state: &AppState, key: &str, mut msgs: Vec<Value>) -> Result<()> {
    if msgs.len() > MEMORY_MESSAGES {
        msgs.drain(..msgs.len() - MEMORY_MESSAGES);
    }
    state.db.set_setting(key, &state.vault.seal(key, &serde_json::to_string(&msgs)?)?)
}

/// Whether the agent has to be treated as touching PHI (for choosing the model): its
/// own workflow, or any workflow it may call — those need "Verified: no PHI" too.
pub fn involves_phi(state: &AppState, s: &Settings, wf: &Workflow, cfg: &AgentConfig) -> Result<bool> {
    if s.treat_as_phi(&wf.settings) {
        return Ok(true);
    }
    for t in &cfg.workflow_tools {
        let target = state.db.get_workflow(&t.workflow_id)?.ok_or_else(|| anyhow!("tool '{}': workflow not found", t.name))?;
        if s.treat_as_phi(&target.settings) {
            return Ok(true);
        }
    }
    Ok(false)
}

pub struct Ctx<'a> {
    pub state: &'a AppState,
    pub workflow: &'a Workflow,
    pub node_id: &'a str,
    pub depth: usize,
}

/// Runs the agent on one prompt. Returns {output, steps, model, cost}.
pub async fn run(ctx: &Ctx<'_>, cfg: &AgentConfig) -> Result<Value> {
    if cfg.prompt.trim().is_empty() {
        bail!("the prompt is empty (check the Prompt parameter)");
    }
    let s = Settings::load(ctx.state);
    let phi = involves_phi(ctx.state, &s, ctx.workflow, cfg)?;
    let (backend, _) = copilot::backend_for(ctx.state, &s, phi)?;
    let backend = with_overrides(backend, &cfg.local_model, &cfg.cloud_model);
    let tools = tool_specs(cfg);
    let base = "You are an automation agent inside a hospital IT workflow tool. Use the tools when they help; never invent \
facts, IDs or results — if you can't find something, say so. When you have the answer, reply with it directly and concisely.";
    let system = if cfg.system.trim().is_empty() { base.to_string() } else { format!("{base}\n\n{}", cfg.system.trim()) };
    let mem_key = cfg.session.as_deref().filter(|k| !k.trim().is_empty()).map(|k| memory_key(&ctx.workflow.id, ctx.node_id, k));
    let memory = mem_key.as_deref().map(|k| load_memory(ctx.state, k)).unwrap_or_default();

    let mut messages = vec![json!({ "role": "system", "content": system })];
    messages.extend(memory.iter().cloned());
    messages.push(json!({ "role": "user", "content": cfg.prompt }));
    let mut steps = vec![];
    let mut cost = 0.0;
    let max = cfg.max_steps.clamp(1, MAX_STEPS_LIMIT);
    let mut answer = None;
    for _ in 0..max {
        let (msg, calls, c) = copilot::ask(&ctx.state.http, &backend, messages.clone(), &tools).await?;
        cost += c;
        messages.push(msg.clone());
        if calls.is_empty() {
            answer = Some(copilot::clean(msg["content"].as_str().unwrap_or("")));
            break;
        }
        for (id, name, args) in calls {
            // outbound checks follow the workflow's own PHI tag, like every other node
            let (ok, result) = match call_tool(ctx, cfg, ctx.workflow.settings.contains_phi, &name, &args).await {
                Ok(r) => (true, r),
                Err(e) => (false, format!("ERROR: {e:#}")),
            };
            steps.push(step(&name, &args, ok, &result));
            let mut content = result;
            if content.chars().count() > TOOL_RESULT_CHARS {
                content = content.chars().take(TOOL_RESULT_CHARS).collect::<String>() + "\n…(truncated)";
            }
            messages.push(match &backend {
                Backend::OpenAi { .. } => json!({ "role": "tool", "tool_call_id": id, "content": content }),
                Backend::Ollama { .. } => json!({ "role": "tool", "tool_name": name, "content": content }),
            });
        }
    }
    let answer = answer.ok_or_else(|| anyhow!("the agent didn't finish within {max} steps (raise Max steps, or simplify the task)"))?;
    if let Some(k) = &mem_key {
        let mut m = memory;
        m.push(json!({ "role": "user", "content": cfg.prompt }));
        m.push(json!({ "role": "assistant", "content": answer }));
        save_memory(ctx.state, k, m)?;
    }
    let mut out = json!({ "output": answer, "steps": steps, "model": backend.label() });
    if cost > 0.0 {
        out["cost"] = json!(cost);
    }
    Ok(out)
}

async fn call_tool(ctx: &Ctx<'_>, cfg: &AgentConfig, phi: bool, name: &str, args: &Value) -> Result<String> {
    if name == "current_time" {
        let now = chrono::Local::now();
        return Ok(json!({ "now": now.to_rfc3339(), "weekday": now.format("%A").to_string() }).to_string());
    }
    if name == "sql_query" {
        let cred_id = cfg.sql_credential.as_deref().ok_or_else(|| anyhow!("sql_query isn't enabled"))?;
        let sql = args["sql"].as_str().unwrap_or("").trim();
        if sql.is_empty() {
            bail!("give the SQL in `sql`");
        }
        let (ctype, cred) = ctx.state.load_credential(cred_id)?;
        if ctype != "postgres" {
            bail!("the SQL tool needs a PostgreSQL credential");
        }
        let client = crate::postgres::connect(ctx.state, &cred, phi).await?;
        // the database itself refuses writes in a READ ONLY transaction
        client.batch_execute("BEGIN READ ONLY; SET LOCAL statement_timeout = '15s'").await.map_err(|e| anyhow!("{}", crate::data::pg_err(&e)))?;
        let res = crate::data::pg_exec(&client, sql, &[], true, 100).await;
        let _ = client.batch_execute("ROLLBACK").await;
        return Ok(Value::Array(res?).to_string());
    }
    if name == "http_get" {
        if !cfg.http_get {
            bail!("http_get isn't enabled");
        }
        let url = args["url"].as_str().unwrap_or("").trim();
        let req = ctx.state.http_no_redirect.get(url).timeout(std::time::Duration::from_secs(30)).build().map_err(|e| anyhow!("bad URL: {e}"))?;
        let resp = crate::outbound::send(ctx.state, req, phi).await?;
        let status = resp.status().as_u16();
        let body = resp.text().await.unwrap_or_default();
        return Ok(json!({ "status": status, "body": body.chars().take(TOOL_RESULT_CHARS).collect::<String>() }).to_string());
    }
    let t = cfg.workflow_tools.iter().find(|t| t.name == name).ok_or_else(|| anyhow!("unknown tool '{name}'"))?;
    if ctx.depth >= crate::nodes::MAX_SUBWORKFLOW_DEPTH {
        bail!("workflows are nested too deep");
    }
    let wf = ctx.state.db.get_workflow(&t.workflow_id)?.ok_or_else(|| anyhow!("workflow for tool '{name}' not found"))?;
    let trigger = wf
        .nodes
        .iter()
        .find(|n| n.node_type == "workflowTrigger" && !n.disabled)
        .ok_or_else(|| anyhow!("workflow '{}' has no 'When Called by Another Workflow' trigger", wf.name))?
        .id
        .clone();
    let item = if args.is_object() { args.clone() } else { json!({ "query": args }) };
    let req = crate::engine::RunRequest {
        workflow: wf.clone(),
        mode: "subworkflow".into(),
        start_node: Some(trigger),
        trigger_items: Some(vec![item]),
        depth: ctx.depth + 1,
        pins: Default::default(),
        resume: None,
        persist_waits: false,
    };
    let actor = format!("AI agent in '{}' ({})", ctx.workflow.name, ctx.workflow.id);
    let res = crate::engine::run_nested(ctx.state, req, &actor).await;
    if res.status != "success" {
        bail!("workflow '{}' failed: {}", wf.name, res.error.unwrap_or_default());
    }
    Ok(Value::Array(res.last_output).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_specs() {
        assert_eq!(tool_name("Look up patient (EHR)!"), "look_up_patient_ehr");
        assert_eq!(tool_name("***"), "workflow");
        let cfg = AgentConfig {
            system: String::new(),
            prompt: "x".into(),
            workflow_tools: vec![WorkflowTool { workflow_id: "w".into(), name: "find_ticket".into(), description: "Finds a ticket".into() }],
            sql_credential: Some("c".into()),
            http_get: false,
            max_steps: 5,
            session: None,
            local_model: String::new(),
            cloud_model: String::new(),
        };
        let names: Vec<String> = tool_specs(&cfg).iter().map(|t| t["function"]["name"].as_str().unwrap().to_string()).collect();
        assert_eq!(names, ["current_time", "find_ticket", "sql_query"]);
        let b = with_overrides(Backend::Ollama { url: "u".into(), model: "qwen3:8b".into() }, "llama3.1:70b", "x/y");
        assert_eq!(b.label(), "local · llama3.1:70b");
        let b = with_overrides(Backend::OpenAi { url: "u".into(), key: "k".into(), model: "a/b".into() }, "", "");
        assert_eq!(b.label(), "cloud · a/b");
    }
}
