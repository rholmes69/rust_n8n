//! Cron-driven Schedule Trigger support and periodic housekeeping.

use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use crate::engine::{self, RunRequest};
use crate::models::Workflow;
use crate::nodes;
use crate::AppState;

/// Start schedules for every active workflow (called at boot).
pub fn start_all(state: Arc<AppState>) {
    match state.db.list_workflows() {
        Ok(wfs) => {
            for wf in wfs.iter().filter(|w| w.active) {
                sync(state.clone(), wf);
            }
        }
        Err(e) => tracing::error!("could not load workflows for scheduling: {e}"),
    }
}

/// (Re)register the schedule tasks of one workflow. Call after save/activate/delete.
pub fn sync(state: Arc<AppState>, wf: &Workflow) {
    let mut map = state.schedules.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(handles) = map.remove(&wf.id) {
        for h in handles {
            h.abort();
        }
    }
    if !wf.active {
        return;
    }
    let mut handles = vec![];
    for node in wf.nodes.iter().filter(|n| n.node_type == "schedule" && !n.disabled) {
        let expr = nodes::normalize_cron(node.parameters.get("cron").and_then(|v| v.as_str()).unwrap_or(""));
        let schedule = match cron::Schedule::from_str(&expr) {
            Ok(s) => s,
            Err(e) => {
                tracing::error!("workflow {} node '{}': invalid cron '{expr}': {e}", wf.id, node.name);
                continue;
            }
        };
        let st = state.clone();
        let wf_id = wf.id.clone();
        let node_id = node.id.clone();
        handles.push(tokio::spawn(async move {
            loop {
                let next = match schedule.upcoming(chrono::Local).next() {
                    Some(n) => n,
                    None => return,
                };
                let wait = (next - chrono::Local::now()).to_std().unwrap_or(Duration::from_millis(0));
                tokio::time::sleep(wait).await;
                // Always run the latest saved version.
                let wf = match st.db.get_workflow(&wf_id) {
                    Ok(Some(w)) if w.active => w,
                    _ => return,
                };
                let req = RunRequest { workflow: wf, mode: "schedule".into(), start_node: Some(node_id.clone()), trigger_items: None, depth: 0, pins: Default::default() };
                let res = engine::run_and_record(&st, req, "scheduler").await;
                if res.status != "success" {
                    tracing::warn!("scheduled execution {} of workflow {wf_id} failed", res.execution_id);
                }
                // avoid double-firing within the same second
                tokio::time::sleep(Duration::from_millis(1100)).await;
            }
        }));
    }
    if !handles.is_empty() {
        map.insert(wf.id.clone(), handles);
    }
}

/// Next fire times of every enabled Schedule Trigger in active workflows.
pub fn upcoming(state: &AppState, limit: usize) -> Vec<serde_json::Value> {
    let mut out = vec![];
    for wf in state.db.list_workflows().unwrap_or_default().into_iter().filter(|w| w.active) {
        for n in wf.nodes.iter().filter(|n| n.node_type == "schedule" && !n.disabled) {
            let expr = nodes::normalize_cron(n.parameters.get("cron").and_then(|v| v.as_str()).unwrap_or(""));
            if let Ok(s) = cron::Schedule::from_str(&expr) {
                if let Some(next) = s.upcoming(chrono::Local).next() {
                    out.push(serde_json::json!({ "workflowId": wf.id, "workflowName": wf.name, "node": n.name, "cron": expr, "next": next.to_rfc3339() }));
                }
            }
        }
    }
    out.sort_by(|a, b| a["next"].as_str().cmp(&b["next"].as_str()));
    out.truncate(limit);
    out
}

pub fn remove(state: &AppState, wf_id: &str) {
    let mut map = state.schedules.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(handles) = map.remove(wf_id) {
        for h in handles {
            h.abort();
        }
    }
}

/// Hourly: prune old executions (retention policy) and expired sessions.
pub fn start_housekeeping(state: Arc<AppState>) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(3600));
        loop {
            tick.tick().await;
            if state.config.retention_days > 0 {
                let cutoff = (chrono::Utc::now() - chrono::Duration::days(state.config.retention_days)).to_rfc3339();
                match state.db.prune_executions(&cutoff) {
                    Ok(n) if n > 0 => state.audit("system", "execution.prune", "*", &format!("deleted {n} executions older than {cutoff}"), None),
                    Err(e) => tracing::error!("prune failed: {e}"),
                    _ => {}
                }
            }
            let _ = state.db.purge_expired_sessions();
        }
    });
}
