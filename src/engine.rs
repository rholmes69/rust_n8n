//! Graph executor: runs a workflow starting at one trigger node, pushing items
//! along connections until no node has pending input.

use std::collections::{HashMap, VecDeque};
use std::time::Instant;

use anyhow::{anyhow, Result};
use serde::Serialize;

use crate::models::{Items, Workflow};
use crate::nodes::{self, NodeCtx};
use crate::AppState;

const MAX_NODE_RUNS: usize = 5_000;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeRun {
    pub node_id: String,
    pub node_name: String,
    pub started_at: String,
    pub duration_ms: u128,
    pub outputs: Vec<Items>,
    pub error: Option<String>,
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
}

pub struct RunRequest {
    pub workflow: Workflow,
    pub mode: String,
    pub start_node: Option<String>,
    pub trigger_items: Option<Items>,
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

pub async fn run(state: &AppState, req: RunRequest, execution_id: String) -> RunResult {
    let started_at = chrono::Utc::now().to_rfc3339();
    let wf = &req.workflow;
    let mut node_runs: Vec<NodeRun> = vec![];
    let mut node_outputs: HashMap<String, Items> = HashMap::new(); // by node name, first output
    let mut last_output: Items = vec![];
    let mut error: Option<String> = None;

    let start = match pick_start(wf, req.start_node.as_deref()) {
        Ok(s) => s,
        Err(e) => {
            return finish(execution_id, req.mode, started_at, node_runs, last_output, Some(e.to_string()));
        }
    };

    // pending[node_id][input_index] = Some(items) once data arrived
    let mut pending: HashMap<String, Vec<Option<Items>>> = HashMap::new();
    let mut queue: VecDeque<(String, Vec<Items>)> = VecDeque::new();
    queue.push_back((start, vec![req.trigger_items.clone().unwrap_or_default()]));

    let connected_inputs = |node_id: &str| -> Vec<usize> {
        let mut v: Vec<usize> = wf.connections.iter().filter(|c| c.target == node_id).map(|c| c.target_input).collect();
        v.sort();
        v.dedup();
        v
    };

    let mut runs = 0usize;
    loop {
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

        let result = if node.disabled {
            let n_out = nodes::output_count(&node.node_type);
            let mut outs = vec![vec![]; n_out];
            outs[0] = inputs.into_iter().next().unwrap_or_default();
            Ok(outs)
        } else {
            let ctx = NodeCtx { node, workflow: wf, execution_id: &execution_id, node_outputs: &node_outputs, state };
            nodes::execute(&ctx, inputs).await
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
    }
}

/// Run a workflow and persist the execution record (subject to retention settings).
pub async fn run_and_record(state: &AppState, req: RunRequest, actor: &str) -> RunResult {
    let _permit = state.exec_limit.acquire().await.expect("semaphore closed");
    let execution_id = uuid::Uuid::new_v4().to_string();
    let wf_id = req.workflow.id.clone();
    let wf_name = req.workflow.name.clone();
    let mode = req.mode.clone();
    let _ = state.db.insert_execution_start(&execution_id, &wf_id, &wf_name, &mode);
    state.audit(actor, "execution.start", &wf_id, &format!("mode={mode} execution={execution_id}"), None);

    let result = run(state, req, execution_id.clone()).await;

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
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{Connection, Node};
    use serde_json::{json, Value};

    fn node(id: &str, t: &str, params: Value) -> Node {
        Node { id: id.into(), name: id.into(), node_type: t.into(), position: [0.0, 0.0], parameters: params.as_object().cloned().unwrap_or_default(), disabled: false }
    }
    fn conn(s: &str, so: usize, t: &str, ti: usize) -> Connection {
        Connection { source: s.into(), source_output: so, target: t.into(), target_input: ti }
    }

    #[tokio::test]
    async fn branching_and_merge() {
        let state = crate::test_state();
        let wf = Workflow {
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
        let res = run(&state, RunRequest { workflow: wf, mode: "manual".into(), start_node: None, trigger_items: None }, "e".into()).await;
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
        let wf = Workflow {
            id: "w".into(), name: "t".into(), active: false, created_at: String::new(), updated_at: String::new(),
            nodes: vec![
                node("Start", "manualTrigger", json!({})),
                node("If", "if", json!({"value1": "a", "operation": "equals", "value2": "a"})),
                node("Merge", "merge", json!({})),
            ],
            connections: vec![conn("Start", 0, "If", 0), conn("If", 0, "Merge", 0), conn("If", 1, "Merge", 1)],
        };
        let res = run(&state, RunRequest { workflow: wf, mode: "manual".into(), start_node: None, trigger_items: None }, "e".into()).await;
        assert_eq!(res.status, "success");
        assert_eq!(res.node_runs.len(), 3);
    }

    #[tokio::test]
    async fn errors_stop_execution() {
        let state = crate::test_state();
        let wf = Workflow {
            id: "w".into(), name: "t".into(), active: false, created_at: String::new(), updated_at: String::new(),
            nodes: vec![node("Start", "manualTrigger", json!({})), node("Code", "code", json!({"code": "throw \"boom\""}))],
            connections: vec![conn("Start", 0, "Code", 0)],
        };
        let res = run(&state, RunRequest { workflow: wf, mode: "manual".into(), start_node: None, trigger_items: None }, "e".into()).await;
        assert_eq!(res.status, "error");
        assert!(res.error.unwrap().contains("boom"));
    }
}
