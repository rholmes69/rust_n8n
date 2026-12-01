//! Graph executor: runs a workflow starting at one trigger node, pushing items
//! along connections until no node has pending input.

use std::collections::{HashMap, VecDeque};
use std::time::Instant;

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::models::{Items, Workflow};
use crate::nodes::{self, NodeCtx};
use crate::AppState;

const MAX_NODE_RUNS: usize = 5_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeRun {
    pub node_id: String,
    pub node_name: String,
    pub started_at: String,
    pub duration_ms: u128,
    pub outputs: Vec<Items>,
    pub error: Option<String>,
    /// e.g. "pinned data", "succeeded on try 2", "failed — continued".
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notice: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RunResult {
    pub execution_id: String,
    pub status: String,
    pub mode: String,
    pub started_at: String,
    pub finished_at: String,
    pub node_runs: Vec<NodeRun>,
    pub last_output: Items,
    pub error: Option<String>,
    /// Set when the run paused at a long Wait: (resume at, RFC 3339; saved state).
    #[serde(skip)]
    pub paused: Option<(String, Snapshot)>,
}

/// Everything needed to continue an execution later (after a long Wait).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Snapshot {
    pub started_at: String,
    pub node_runs: Vec<NodeRun>,
    pub node_outputs: HashMap<String, Items>,
    pub last_output: Items,
    pub pending: HashMap<String, Vec<Option<Items>>>,
    pub queue: Vec<(String, Vec<Items>)>,
    pub node_state: HashMap<String, Value>,
    pub runs: usize,
}

pub struct RunRequest {
    pub workflow: Workflow,
    pub mode: String,
    pub start_node: Option<String>,
    pub trigger_items: Option<Items>,
    /// Sub-workflow nesting depth (0 for top-level runs).
    pub depth: usize,
    /// Pinned outputs by node id (used by manual/copilot runs only).
    pub pins: HashMap<String, Items>,
    /// Continue a paused execution.
    pub resume: Option<Snapshot>,
    /// Long Waits pause the execution (saved to the job queue) instead of sleeping.
    pub persist_waits: bool,
}



/// Runs that use pinned data and never trigger error workflows.
pub fn is_test_mode(mode: &str) -> bool {
    matches!(mode, "manual" | "copilot")
}

pub fn pin_aad(wf_id: &str, node_id: &str) -> String {
    format!("pin:{wf_id}:{node_id}")
}

/// Pinned outputs of a workflow, decrypted. Pins can hold PHI, so they're sealed at rest.
pub fn load_pins(state: &AppState, wf_id: &str) -> HashMap<String, Items> {
    let mut m = HashMap::new();
    for (node_id, sealed) in state.db.list_pins(wf_id).unwrap_or_default() {
        match state.vault.open(&pin_aad(wf_id, &node_id), &sealed).ok().and_then(|j| serde_json::from_str::<Items>(&j).ok()) {
            Some(items) => {
                m.insert(node_id, items);
            }
            None => tracing::warn!("pinned data for node {node_id} of workflow {wf_id} could not be decrypted"),
        }
    }
    m
}

/// `$vars`: stored variables, overridden by N8R_VAR_<KEY> environment variables.
pub fn load_vars(state: &AppState) -> serde_json::Map<String, Value> {
    let mut m = serde_json::Map::new();
    for (k, v, _, _) in state.db.list_variables().unwrap_or_default() {
        m.insert(k, Value::String(v));
    }
    for (k, v) in std::env::vars() {
        if let Some(key) = k.strip_prefix("N8R_VAR_") {
            if !key.is_empty() {
                m.insert(key.to_string(), Value::String(v));
            }
        }
    }
    m
}

/// Pick the node an execution starts from.
pub fn pick_start(wf: &Workflow, preferred: Option<&str>) -> Result<String> {
    if let Some(id) = preferred {
        return wf.node(id).map(|n| n.id.clone()).ok_or_else(|| anyhow!("start node not found"));
    }
    wf.nodes
        .iter()
        .find(|n| n.node_type == "manualTrigger" && !n.disabled)
        .or_else(|| wf.nodes.iter().find(|n| nodes::is_trigger(&n.node_type) && !n.disabled))
        .map(|n| n.id.clone())
        .ok_or_else(|| anyhow!("workflow has no trigger node"))
}

pub async fn run(state: &AppState, mut req: RunRequest, execution_id: String) -> RunResult {
    let snap = req.resume.take().unwrap_or_default();
    let resuming = !snap.started_at.is_empty();
    let started_at = if resuming { snap.started_at.clone() } else { chrono::Utc::now().to_rfc3339() };
    let wf = &req.workflow;
    let mut node_runs: Vec<NodeRun> = snap.node_runs;
    let mut node_outputs: HashMap<String, Items> = snap.node_outputs; // by node name, first output
    let mut last_output: Items = snap.last_output;
    let mut error: Option<String> = None;
    let node_state = std::sync::Mutex::new(snap.node_state);
    let vars = load_vars(state);
    let use_pins = is_test_mode(&req.mode);
    let mut pause_until: Option<String> = None;

    // pending[node_id][input_index] = Some(items) once data arrived
    let mut pending: HashMap<String, Vec<Option<Items>>> = snap.pending;
    let mut queue: VecDeque<(String, Vec<Items>)> = snap.queue.into_iter().collect();
    if !resuming {
        let start = match pick_start(wf, req.start_node.as_deref()) {
            Ok(s) => s,
            Err(e) => {
                return finish(execution_id, req.mode, started_at, node_runs, last_output, Some(e.to_string()));
            }
        };
        queue.push_back((start, vec![req.trigger_items.clone().unwrap_or_default()]));
    }

    let connected_inputs = |node_id: &str| -> Vec<usize> {
        let mut v: Vec<usize> = wf.connections.iter().filter(|c| c.target == node_id).map(|c| c.target_input).collect();
        v.sort();
        v.dedup();
        v
    };

    let mut runs = snap.runs;
    loop {
        if let Some(until) = &pause_until {
            let snapshot = Snapshot {
                started_at: started_at.clone(),
                node_runs: node_runs.clone(),
                node_outputs: node_outputs.clone(),
                last_output: last_output.clone(),
                pending: pending.clone(),
                queue: queue.iter().cloned().collect(),
                node_state: node_state.lock().unwrap_or_else(|p| p.into_inner()).clone(),
                runs,
            };
            let mut r = finish(execution_id, req.mode, started_at, node_runs, last_output, None);
            r.status = "waiting".into();
            r.paused = Some((until.clone(), snapshot));
            return r;
        }
        let (node_id, inputs) = match queue.pop_front() {
            Some(x) => x,
            None => {
                // Nodes that are still waiting on inputs that will never arrive
                // (e.g. a Merge behind an If branch) run with what they have.
                let partial = pending.iter().find(|(_, v)| v.iter().any(|x| x.is_some())).map(|(k, _)| k.clone());
                match partial {
                    Some(id) => {
                        let slots = pending.remove(&id).unwrap();
                        (id, slots.into_iter().map(|s| s.unwrap_or_default()).collect())
                    }
                    None => break,
                }
            }
        };
        runs += 1;
        if runs > MAX_NODE_RUNS {
            error = Some(format!("aborted: more than {MAX_NODE_RUNS} node runs (possible loop)"));
            break;
        }
        let node = match wf.node(&node_id) {
            Some(n) => n,
            None => continue,
        };
        let t0 = Instant::now();
        let node_started = chrono::Utc::now().to_rfc3339();

        let n_out = nodes::node_outputs(node).len().max(1);
        let mut notice: Option<String> = None;
        let result = if let Some(pin) = req.pins.get(&node.id).filter(|_| use_pins) {
            let mut outs = vec![vec![]; n_out];
            outs[0] = pin.clone();
            notice = Some("pinned data".into());
            Ok(outs)
        } else if node.disabled {
            let mut outs = vec![vec![]; n_out];
            outs[0] = inputs.into_iter().next().unwrap_or_default();
            Ok(outs)
        } else {
            let ctx = NodeCtx {
                node,
                workflow: wf,
                execution_id: &execution_id,
                node_outputs: &node_outputs,
                state,
                node_state: &node_state,
                depth: req.depth,
                vars: &vars,
                persist_waits: req.persist_waits && req.depth == 0,
            };
            let tries = node.settings.tries();
            let mut attempt = 0;
            let first_input: Items = inputs.first().cloned().unwrap_or_default();
            let r = loop {
                attempt += 1;
                match nodes::execute(&ctx, inputs.clone()).await {
                    Err(e) if e.downcast_ref::<nodes::WaitRequest>().is_some() => {
                        let until = e.downcast_ref::<nodes::WaitRequest>().unwrap().until.clone();
                        notice = Some(format!("waiting until {until}"));
                        pause_until = Some(until);
                        let mut outs = vec![vec![]; n_out];
                        outs[0] = first_input.clone();
                        break Ok(outs);
                    }
                    Ok(o) => {
                        if attempt > 1 {
                            notice = Some(format!("succeeded on try {attempt} of {tries}"));
                        }
                        break Ok(o);
                    }
                    Err(e) if attempt < tries => {
                        tracing::debug!("node '{}' failed on try {attempt}: {e:#}", node.name);
                        tokio::time::sleep(std::time::Duration::from_millis(node.settings.wait_ms())).await;
                    }
                    Err(e) => break Err(e),
                }
            };
            match r {
                Err(e) if node.settings.continue_on_error() => {
                    let msg = format!("{e:#}");
                    notice = Some(format!("failed{} — continued: {msg}", if tries > 1 { format!(" after {tries} tries") } else { String::new() }));
                    let items: Items = if first_input.is_empty() {
                        vec![serde_json::json!({ "error": msg })]
                    } else {
                        first_input
                            .into_iter()
                            .map(|mut it| {
                                if let Some(o) = it.as_object_mut() {
                                    o.insert("error".into(), Value::String(msg.clone()));
                                }
                                it
                            })
                            .collect()
                    };
                    let mut outs = vec![vec![]; n_out];
                    outs[0] = items;
                    Ok(outs)
                }
                Err(e) if tries > 1 => Err(e.context(format!("failed after {tries} tries"))),
                other => other,
            }
        };

        match result {
            Ok(outputs) => {
                node_runs.push(NodeRun {
                    node_id: node.id.clone(),
                    node_name: node.name.clone(),
                    started_at: node_started,
                    duration_ms: t0.elapsed().as_millis(),
                    outputs: outputs.clone(),
                    error: None,
                    notice,
                });
                node_outputs.insert(node.name.clone(), outputs.first().cloned().unwrap_or_default());
                // "last output" = the first non-empty output of the most recent node
                if let Some(o) = outputs.iter().find(|o| !o.is_empty()) {
                    last_output = o.clone();
                } else {
                    last_output = vec![];
                }
                for c in wf.connections.iter().filter(|c| c.source == node.id) {
                    let data = match outputs.get(c.source_output) {
                        Some(d) if !d.is_empty() => d.clone(),
                        _ => continue, // empty branches don't trigger downstream nodes
                    };
                    let needed = connected_inputs(&c.target);
                    let width = needed.iter().max().map(|m| m + 1).unwrap_or(1);
                    let slots = pending.entry(c.target.clone()).or_insert_with(|| vec![None; width]);
                    if slots.len() < width {
                        slots.resize(width, None);
                    }
                    match &mut slots[c.target_input] {
                        Some(existing) => existing.extend(data),
                        slot @ None => *slot = Some(data),
                    }
                    if needed.iter().all(|i| slots[*i].is_some()) {
                        let slots = pending.remove(&c.target).unwrap();
                        queue.push_back((c.target.clone(), slots.into_iter().map(|s| s.unwrap_or_default()).collect()));
                    }
                }
            }
            Err(e) => {
                let msg = format!("{}: {e:#}", node.name);
                node_runs.push(NodeRun {
                    node_id: node.id.clone(),
                    node_name: node.name.clone(),
                    started_at: node_started,
                    duration_ms: t0.elapsed().as_millis(),
                    outputs: vec![],
                    error: Some(format!("{e:#}")),
                    notice,
                });
                error = Some(msg);
                break;
            }
        }
    }

    finish(execution_id, req.mode, started_at, node_runs, last_output, error)
}

fn finish(id: String, mode: String, started_at: String, node_runs: Vec<NodeRun>, last_output: Items, error: Option<String>) -> RunResult {
    RunResult {
        execution_id: id,
        status: if error.is_some() { "error".into() } else { "success".into() },
        mode,
        started_at,
        finished_at: chrono::Utc::now().to_rfc3339(),
        node_runs,
        last_output,
        error,
        paused: None,
    }
}

/// Run a workflow and persist the execution record (subject to retention settings).
pub async fn run_and_record(state: &AppState, req: RunRequest, actor: &str) -> RunResult {
    let wf_meta = (req.workflow.id.clone(), req.workflow.name.clone(), req.workflow.settings.error_workflow.clone(), req.mode.clone());
    let res = {
        let _permit = state.exec_limit.acquire().await.expect("semaphore closed");
        record_as(state, req, actor, uuid::Uuid::new_v4().to_string(), false).await
    };
    if res.status == "error" {
        run_error_workflow(state, &wf_meta, &res).await;
    }
    res
}

/// Runs a queued job (the caller holds a concurrency slot). `resumed` = the
/// execution record already exists (continuing after a Wait).
pub async fn run_job(state: &AppState, req: RunRequest, actor: &str, execution_id: String, resumed: bool) -> RunResult {
    let wf_meta = (req.workflow.id.clone(), req.workflow.name.clone(), req.workflow.settings.error_workflow.clone(), req.mode.clone());
    let res = record_as(state, req, actor, execution_id, resumed).await;
    if res.status == "error" {
        run_error_workflow(state, &wf_meta, &res).await;
    }
    res
}

/// Runs the failed workflow's error workflow (production runs only; never for
/// test runs or for failures of an error workflow itself).
async fn run_error_workflow(state: &AppState, meta: &(String, String, String, String), res: &RunResult) {
    let (wf_id, wf_name, error_wf, mode) = meta;
    if error_wf.is_empty() || is_test_mode(mode) || mode == "error" || error_wf == wf_id {
        return;
    }
    let target = match state.db.get_workflow(error_wf) {
        Ok(Some(w)) => w,
        _ => {
            tracing::warn!("error workflow {error_wf} of workflow {wf_id} not found");
            return;
        }
    };
    let trigger = match target.nodes.iter().find(|n| n.node_type == "errorTrigger" && !n.disabled) {
        Some(n) => n.id.clone(),
        None => {
            tracing::warn!("error workflow '{}' has no Error Trigger", target.name);
            return;
        }
    };
    let last_node = res.node_runs.last().map(|r| r.node_name.clone()).unwrap_or_default();
    let item = serde_json::json!({
        "execution": { "id": res.execution_id, "error": res.error, "lastNode": last_node, "mode": mode, "startedAt": res.started_at },
        "workflow": { "id": wf_id, "name": wf_name },
    });
    let req = RunRequest { workflow: target, mode: "error".into(), start_node: Some(trigger), trigger_items: Some(vec![item]), depth: 0, pins: HashMap::new(), resume: None, persist_waits: false };
    let _permit = state.exec_limit.acquire().await.expect("semaphore closed");
    let r = record_as(state, req, &format!("error handler for workflow {wf_id}"), uuid::Uuid::new_v4().to_string(), false).await;
    if r.status != "success" {
        tracing::warn!("error workflow execution {} failed too", r.execution_id);
    }
}

/// A sub-workflow run: recorded like any execution, but it doesn't take another
/// concurrency slot (its parent holds one), so nesting can't deadlock.
pub fn run_nested<'a>(state: &'a AppState, req: RunRequest, actor: &'a str) -> std::pin::Pin<Box<dyn std::future::Future<Output = RunResult> + Send + 'a>> {
    Box::pin(record_as(state, req, actor, uuid::Uuid::new_v4().to_string(), false))
}

async fn record_as(state: &AppState, req: RunRequest, actor: &str, execution_id: String, resumed: bool) -> RunResult {
    let wf_id = req.workflow.id.clone();
    let wf_name = req.workflow.name.clone();
    let mode = req.mode.clone();
    let types: HashMap<String, String> = req.workflow.nodes.iter().map(|n| (n.id.clone(), n.node_type.clone())).collect();
    let t0 = std::time::Instant::now();
    if resumed {
        let _ = state.db.set_execution_status(&execution_id, "running");
        state.audit(actor, "execution.resume", &wf_id, &format!("execution={execution_id}"), None);
    } else {
        let _ = state.db.insert_execution_start(&execution_id, &wf_id, &wf_name, &mode);
        state.audit(actor, "execution.start", &wf_id, &format!("mode={mode} execution={execution_id}"), None);
    }

    let result = run(state, req, execution_id.clone()).await;
    if result.status == "waiting" {
        // keep the progress so far visible; the job queue holds the state to continue from
        let data = serde_json::to_string(&result.node_runs).ok().and_then(|j| state.vault.seal(&execution_id, &j).ok());
        let _ = state.db.finish_execution(&execution_id, "waiting", if state.config.save_execution_data == "all" { data.as_deref() } else { None }, None);
        state.audit(actor, "execution.wait", &wf_id, &format!("execution={execution_id} until={}", result.paused.as_ref().map(|p| p.0.as_str()).unwrap_or("")), None);
        return result;
    }

    let save_data = match state.config.save_execution_data.as_str() {
        "none" => false,
        "errors" => result.status == "error",
        _ => true,
    };
    // Execution data can contain PHI, so it is encrypted at rest with the vault key.
    let data: Option<String> = if save_data {
        serde_json::to_string(&result.node_runs).ok().and_then(|j| state.vault.seal(&execution_id, &j).ok())
    } else {
        None
    };
    if let Err(e) = state.db.finish_execution(&execution_id, &result.status, data.as_deref(), result.error.as_deref()) {
        tracing::error!("failed to record execution {execution_id}: {e}");
    }
    state.audit(actor, "execution.finish", &wf_id, &format!("execution={execution_id} status={}", result.status), None);

    // Dashboard/metrics: timings and counts only, never item data.
    state.metrics.execution(&result.status, &mode, t0.elapsed().as_secs_f64());
    let rows: Vec<(String, String, i64, i64, bool, String)> = result
        .node_runs
        .iter()
        .map(|r| {
            let t = types.get(&r.node_id).cloned().unwrap_or_default();
            if r.error.is_some() {
                state.metrics.node_failure(&t);
            }
            (r.node_name.clone(), t, r.duration_ms as i64, r.outputs.iter().map(|o| o.len() as i64).sum(), r.error.is_some(), r.started_at.clone())
        })
        .collect();
    if let Err(e) = state.db.insert_node_stats(&execution_id, &wf_id, &rows) {
        tracing::warn!("could not store node stats: {e}");
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{Connection, Node};
    use serde_json::json;

    fn node(id: &str, t: &str, params: Value) -> Node {
        Node { id: id.into(), name: id.into(), node_type: t.into(), position: [0.0, 0.0], parameters: params.as_object().cloned().unwrap_or_default(), disabled: false, settings: Default::default() }
    }
    fn conn(s: &str, so: usize, t: &str, ti: usize) -> Connection {
        Connection { source: s.into(), source_output: so, target: t.into(), target_input: ti }
    }

    #[tokio::test]
    async fn branching_and_merge() {
        let state = crate::test_state();
        let wf = Workflow { settings: Default::default(),
            id: "w".into(), name: "t".into(), active: false, created_at: String::new(), updated_at: String::new(),
            nodes: vec![
                node("Start", "manualTrigger", json!({"testData": "[{\"n\":1},{\"n\":5},{\"n\":10}]"})),
                node("Set", "set", json!({"fields": [{"name": "double", "value": "{{ $json.n * 2 }}"}, {"name": "meta.src", "value": "{{ $workflow.name }}"}]})),
                node("Big", "if", json!({"value1": "{{ $json.double }}", "operation": "gt", "value2": "5"})),
                node("Code", "code", json!({"code": "for i in 0..items.len() { items[i].big = true; } items"})),
                node("Small", "noOp", json!({})),
                node("Merge", "merge", json!({"mode": "append"})),
            ],
            connections: vec![
                conn("Start", 0, "Set", 0), conn("Set", 0, "Big", 0),
                conn("Big", 0, "Code", 0), conn("Big", 1, "Small", 0),
                conn("Code", 0, "Merge", 0), conn("Small", 0, "Merge", 1),
            ],
        };
        wf.validate().unwrap();
        let res = run(&state, RunRequest { workflow: wf, mode: "manual".into(), start_node: None, trigger_items: None, depth: 0, pins: Default::default(), resume: None, persist_waits: false }, "e".into()).await;
        assert_eq!(res.status, "success", "{:?}", res.error);
        assert_eq!(res.node_runs.last().unwrap().node_name, "Merge");
        let out = &res.last_output;
        assert_eq!(out.len(), 3);
        assert_eq!(out[0]["big"], json!(true));
        assert_eq!(out[0]["meta"]["src"], json!("t"));
        assert_eq!(out[2]["n"], json!(1)); // the small one came via input 2
    }

    #[tokio::test]
    async fn merge_runs_with_partial_input() {
        let state = crate::test_state();
        let wf = Workflow { settings: Default::default(),
            id: "w".into(), name: "t".into(), active: false, created_at: String::new(), updated_at: String::new(),
            nodes: vec![
                node("Start", "manualTrigger", json!({})),
                node("If", "if", json!({"value1": "a", "operation": "equals", "value2": "a"})),
                node("Merge", "merge", json!({})),
            ],
            connections: vec![conn("Start", 0, "If", 0), conn("If", 0, "Merge", 0), conn("If", 1, "Merge", 1)],
        };
        let res = run(&state, RunRequest { workflow: wf, mode: "manual".into(), start_node: None, trigger_items: None, depth: 0, pins: Default::default(), resume: None, persist_waits: false }, "e".into()).await;
        assert_eq!(res.status, "success");
        assert_eq!(res.node_runs.len(), 3);
    }

    fn wf_of(nodes: Vec<Node>, connections: Vec<Connection>) -> Workflow {
        Workflow { settings: Default::default(), id: uuid::Uuid::new_v4().to_string(), name: "t".into(), active: false, created_at: String::new(), updated_at: String::new(), nodes, connections }
    }
    fn req(wf: Workflow) -> RunRequest {
        RunRequest { workflow: wf, mode: "manual".into(), start_node: None, trigger_items: None, depth: 0, pins: Default::default(), resume: None, persist_waits: false }
    }

    #[tokio::test]
    async fn switch_routes_by_rule() {
        let state = crate::test_state();
        let wf = wf_of(
            vec![
                node("Start", "manualTrigger", json!({"testData": "[{\"p\":\"high\"},{\"p\":\"low\"},{\"p\":\"odd\"},{\"p\":\"high\"}]"})),
                node("Route", "switch", json!({"value": "{{ $json.p }}", "rules": [{"name": "urgent", "value": "high"}, {"name": "later", "value": "low"}]})),
                node("U", "noOp", json!({})), node("L", "noOp", json!({})), node("F", "noOp", json!({})),
            ],
            vec![conn("Start", 0, "Route", 0), conn("Route", 0, "U", 0), conn("Route", 1, "L", 0), conn("Route", 2, "F", 0)],
        );
        let res = run(&state, req(wf), "e".into()).await;
        assert_eq!(res.status, "success", "{:?}", res.error);
        let route = res.node_runs.iter().find(|r| r.node_name == "Route").unwrap();
        assert_eq!(route.outputs.iter().map(|o| o.len()).collect::<Vec<_>>(), vec![2, 1, 1]);
    }

    #[tokio::test]
    async fn loop_over_items_in_batches() {
        let state = crate::test_state();
        let data: Vec<Value> = (1..=5).map(|i| json!({ "n": i })).collect();
        let wf = wf_of(
            vec![
                node("Start", "manualTrigger", json!({ "testData": serde_json::to_string(&data).unwrap() })),
                node("Loop", "splitInBatches", json!({ "batchSize": 2 })),
                node("Work", "set", json!({ "fields": [{ "name": "doubled", "value": "{{ $json.n * 2 }}" }] })),
                node("After", "noOp", json!({})),
            ],
            vec![conn("Start", 0, "Loop", 0), conn("Loop", 1, "Work", 0), conn("Work", 0, "Loop", 0), conn("Loop", 0, "After", 0)],
        );
        let res = run(&state, req(wf), "e".into()).await;
        assert_eq!(res.status, "success", "{:?}", res.error);
        let works = res.node_runs.iter().filter(|r| r.node_name == "Work").count();
        assert_eq!(works, 3, "5 items in batches of 2");
        assert_eq!(res.node_runs.last().unwrap().node_name, "After");
        assert_eq!(res.last_output.len(), 5);
        assert_eq!(res.last_output[4]["doubled"], json!(10));
    }

    #[tokio::test]
    async fn sub_workflows_and_depth_limit() {
        let state = crate::test_state();
        let mut child = wf_of(
            vec![node("Called", "workflowTrigger", json!({})), node("Tag", "set", json!({ "fields": [{ "name": "seen", "value": "yes" }] }))],
            vec![conn("Called", 0, "Tag", 0)],
        );
        state.db.save_workflow(&mut child).unwrap();
        let parent = wf_of(
            vec![
                node("Start", "manualTrigger", json!({ "testData": "[{\"a\":1},{\"a\":2}]" })),
                node("Call", "executeWorkflow", json!({ "workflowId": child.id, "mode": "each" })),
            ],
            vec![conn("Start", 0, "Call", 0)],
        );
        let res = run(&state, req(parent), "e".into()).await;
        assert_eq!(res.status, "success", "{:?}", res.error);
        assert_eq!(res.last_output, vec![json!({"a": 1, "seen": "yes"}), json!({"a": 2, "seen": "yes"})]);
        let subs = state.db.list_executions(Some(&child.id), 10).unwrap();
        assert_eq!(subs.len(), 2);
        assert_eq!(subs[0]["mode"], "subworkflow");

        // a workflow that calls itself stops at the depth limit
        let mut selfish = wf_of(vec![node("Called", "workflowTrigger", json!({})), node("Again", "executeWorkflow", json!({}))], vec![conn("Called", 0, "Again", 0)]);
        let id = selfish.id.clone();
        selfish.nodes[1].parameters.insert("workflowId".into(), json!(id));
        state.db.save_workflow(&mut selfish).unwrap();
        let res = run(&state, RunRequest { workflow: selfish, mode: "manual".into(), start_node: None, trigger_items: None, depth: 0, pins: Default::default(), resume: None, persist_waits: false }, "e".into()).await;
        assert_eq!(res.status, "error");
        assert!(res.error.unwrap().contains("nested more than"));
    }

    #[tokio::test]
    async fn retries_and_continue_on_error() {
        let state = crate::test_state();
        let mut boom = node("Boom", "code", json!({ "code": "throw \"down\"" }));
        boom.settings = crate::models::NodeSettings { retry_on_fail: true, max_tries: 3, wait_between_tries: 10, ..Default::default() };
        let wf = wf_of(vec![node("Start", "manualTrigger", json!({})), boom.clone()], vec![conn("Start", 0, "Boom", 0)]);
        let t = std::time::Instant::now();
        let res = run(&state, req(wf), "e".into()).await;
        assert_eq!(res.status, "error");
        assert!(res.error.as_deref().unwrap().contains("failed after 3 tries"), "{:?}", res.error);
        assert!(t.elapsed().as_millis() >= 20, "waited between tries");

        boom.settings.on_error = "continue".into();
        let wf = wf_of(
            vec![node("Start", "manualTrigger", json!({ "testData": "[{\"id\":1}]" })), boom, node("Next", "noOp", json!({}))],
            vec![conn("Start", 0, "Boom", 0), conn("Boom", 0, "Next", 0)],
        );
        let res = run(&state, req(wf), "e".into()).await;
        assert_eq!(res.status, "success");
        assert_eq!(res.last_output[0]["id"], json!(1));
        assert!(res.last_output[0]["error"].as_str().unwrap().contains("down"));
        assert!(res.node_runs[1].notice.as_deref().unwrap().contains("continued"));
    }

    #[tokio::test]
    async fn pins_only_apply_to_test_runs_and_vars_resolve() {
        let state = crate::test_state();
        state.db.set_variable("GREETING", "hello", "").unwrap();
        let wf = wf_of(
            vec![
                node("Start", "manualTrigger", json!({})),
                node("Slow", "set", json!({ "fields": [{ "name": "real", "value": "{{ $vars.GREETING }}" }] })),
            ],
            vec![conn("Start", 0, "Slow", 0)],
        );
        let mut r = req(wf.clone());
        r.pins.insert("Slow".into(), vec![json!({ "pinned": true })]);
        let res = run(&state, r, "e".into()).await;
        assert_eq!(res.last_output, vec![json!({ "pinned": true })]);
        assert_eq!(res.node_runs[1].notice.as_deref(), Some("pinned data"));

        let mut r = req(wf);
        r.mode = "webhook".into();
        r.pins.insert("Slow".into(), vec![json!({ "pinned": true })]);
        let res = run(&state, r, "e".into()).await;
        assert_eq!(res.last_output, vec![json!({ "real": "hello" })]);
    }

    #[tokio::test]
    async fn error_workflow_runs_for_production_failures_only() {
        let state = crate::test_state();
        let mut handler = wf_of(
            vec![node("On error", "errorTrigger", json!({})), node("Log", "set", json!({ "fields": [{ "name": "failed", "value": "{{ $json.workflow.name }}: {{ $json.execution.lastNode }}" }] }))],
            vec![conn("On error", 0, "Log", 0)],
        );
        state.db.save_workflow(&mut handler).unwrap();
        let mut failing = wf_of(
            vec![node("Tick", "schedule", json!({})), node("Boom", "code", json!({ "code": "throw \"x\"" }))],
            vec![conn("Tick", 0, "Boom", 0)],
        );
        failing.name = "Nightly sync".into();
        failing.settings.error_workflow = handler.id.clone();

        let mut r = req(failing.clone());
        r.mode = "manual".into();
        run_and_record(&state, r, "t").await;
        assert!(state.db.list_executions(Some(&handler.id), 10).unwrap().is_empty(), "test runs don't alert");

        let mut r = req(failing);
        r.mode = "schedule".into();
        let res = run_and_record(&state, r, "t").await;
        assert_eq!(res.status, "error");
        let alerts = state.db.list_executions(Some(&handler.id), 10).unwrap();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0]["mode"], "error");
        assert_eq!(alerts[0]["status"], "success");
    }

    #[tokio::test]
    async fn long_waits_pause_and_resume() {
        let state = crate::test_state();
        let wf = wf_of(
            vec![
                node("Start", "manualTrigger", json!({ "testData": "[{\"a\":1}]" })),
                node("Wait", "wait", json!({ "seconds": 3600 })),
                node("After", "set", json!({ "fields": [{ "name": "resumed", "value": "yes" }] })),
            ],
            vec![conn("Start", 0, "Wait", 0), conn("Wait", 0, "After", 0)],
        );
        let mut r = req(wf.clone());
        r.mode = "schedule".into();
        r.persist_waits = true;
        let res = run(&state, r, "e1".into()).await;
        assert_eq!(res.status, "waiting");
        let (until, snap) = res.paused.clone().unwrap();
        assert!(chrono::DateTime::parse_from_rfc3339(&until).is_ok());
        assert_eq!(snap.queue.len(), 1, "After is queued");
        // the snapshot survives serialisation (it's stored encrypted in the jobs table)
        let snap: Snapshot = serde_json::from_str(&serde_json::to_string(&snap).unwrap()).unwrap();
        let mut r = req(wf);
        r.mode = "schedule".into();
        r.persist_waits = true;
        r.resume = Some(snap);
        let res = run(&state, r, "e1".into()).await;
        assert_eq!(res.status, "success", "{:?}", res.error);
        assert_eq!(res.last_output, vec![json!({ "a": 1, "resumed": "yes" })]);
        assert_eq!(res.node_runs.len(), 3, "earlier node runs are kept");
    }

    #[tokio::test]
    async fn errors_stop_execution() {
        let state = crate::test_state();
        let wf = Workflow { settings: Default::default(),
            id: "w".into(), name: "t".into(), active: false, created_at: String::new(), updated_at: String::new(),
            nodes: vec![node("Start", "manualTrigger", json!({})), node("Code", "code", json!({"code": "throw \"boom\""}))],
            connections: vec![conn("Start", 0, "Code", 0)],
        };
        let res = run(&state, RunRequest { workflow: wf, mode: "manual".into(), start_node: None, trigger_items: None, depth: 0, pins: Default::default(), resume: None, persist_waits: false }, "e".into()).await;
        assert_eq!(res.status, "error");
        assert!(res.error.unwrap().contains("boom"));
    }
}
