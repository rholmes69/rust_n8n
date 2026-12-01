//! Durable job queue (queue mode). Production executions — schedules, emails,
//! webhooks, HL7 messages — are written to the `jobs` table and run by workers:
//! the main process (N8R_MODE=main) and/or separate `N8R_MODE=worker` processes
//! sharing the same data directory. Jobs survive restarts; long Waits pause the
//! execution here and continue when due.
//!
//! Delivery is at-most-once: a job whose worker dies mid-run is marked failed,
//! never re-run, because its side effects may already have happened.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Result};
use serde_json::{json, Value};

use crate::engine::{self, RunRequest, RunResult, Snapshot};
use crate::models::{Items, Workflow};
use crate::AppState;

const LEASE_SECS: i64 = 300;

fn aad(job_id: &str, what: &str) -> String {
    format!("job:{job_id}:{what}")
}

/// Puts an execution on the queue. Returns the job id.
pub fn enqueue(state: &AppState, wf: &Workflow, mode: &str, start_node: Option<&str>, items: Option<&Items>, actor: &str) -> Result<String> {
    let id = uuid::Uuid::new_v4().to_string();
    let payload = match items {
        Some(i) => Some(state.vault.seal(&aad(&id, "payload"), &serde_json::to_string(i)?)?),
        None => None,
    };
    state.db.enqueue_job(&id, &wf.id, &serde_json::to_string(wf)?, mode, start_node, payload.as_deref(), actor, &chrono::Utc::now().to_rfc3339())?;
    state.job_notify.notify_one();
    Ok(id)
}

/// What a caller waiting on a job gets back.
pub struct JobOutcome {
    pub status: String,
    pub execution_id: Option<String>,
    #[allow(dead_code)]
    pub error: Option<String>,
    pub last_output: Items,
}

/// Enqueues and waits (polling the database, so it works with workers in other
/// processes). Returns early with status "waiting" if the execution paused, or
/// "queued"/"running" when `timeout` passes first.
pub async fn submit_and_wait(state: &AppState, wf: &Workflow, mode: &str, start_node: Option<&str>, items: Option<&Items>, actor: &str, timeout: Duration) -> Result<JobOutcome> {
    let id = enqueue(state, wf, mode, start_node, items, actor)?;
    let deadline = tokio::time::Instant::now() + timeout;
    let mut delay = Duration::from_millis(20);
    loop {
        let (status, result, exec) = state.db.job_state(&id)?.ok_or_else(|| anyhow!("job vanished"))?;
        match status.as_str() {
            "done" | "failed" => {
                let r: Value = result
                    .and_then(|s| state.vault.open(&aad(&id, "result"), &s).ok())
                    .and_then(|s| serde_json::from_str(&s).ok())
                    .unwrap_or_else(|| json!({ "status": "error", "error": "the worker stopped during this execution" }));
                return Ok(JobOutcome {
                    status: r["status"].as_str().unwrap_or("error").to_string(),
                    execution_id: exec,
                    error: r["error"].as_str().map(String::from),
                    last_output: serde_json::from_value(r["lastOutput"].clone()).unwrap_or_default(),
                });
            }
            "waiting" => return Ok(JobOutcome { status: "waiting".into(), execution_id: exec, error: None, last_output: vec![] }),
            other if tokio::time::Instant::now() >= deadline => {
                return Ok(JobOutcome { status: other.to_string(), execution_id: exec, error: None, last_output: vec![] });
            }
            _ => {}
        }
        tokio::time::sleep(delay).await;
        delay = (delay * 2).min(Duration::from_millis(250));
    }
}

/// For processes without a worker (web mode): still fail jobs whose worker died.
pub fn start_reaper(state: Arc<AppState>) {
    tokio::spawn(async move {
        loop {
            if let Ok(execs) = state.db.reap_stale_jobs() {
                if !execs.is_empty() {
                    tracing::warn!("{} job(s) lost their worker and were marked failed", execs.len());
                }
            }
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
    });
}

/// Runs jobs until the process exits. One job per free concurrency slot.
pub fn start_worker(state: Arc<AppState>, worker_id: String, mode: &'static str) {
    // heartbeat (also lets the dashboard list workers)
    {
        let st = state.clone();
        let id = worker_id.clone();
        let started = chrono::Utc::now().to_rfc3339();
        let host = std::env::var("COMPUTERNAME").or_else(|_| std::env::var("HOSTNAME")).unwrap_or_else(|_| "localhost".into());
        tokio::spawn(async move {
            loop {
                let running = (st.config.max_concurrent.max(1) - st.exec_limit.available_permits().min(st.config.max_concurrent.max(1))) as i64;
                let _ = st.db.heartbeat(&id, &host, std::process::id(), mode, &started, running);
                match st.db.reap_stale_jobs() {
                    Ok(execs) if !execs.is_empty() => tracing::warn!("{} job(s) lost their worker and were marked failed", execs.len()),
                    Err(e) => tracing::error!("job reaper: {e}"),
                    _ => {}
                }
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
        });
    }
    tokio::spawn(async move {
        tracing::info!("job worker {worker_id} started");
        loop {
            let permit = match state.exec_limit.clone().acquire_owned().await {
                Ok(p) => p,
                Err(_) => return,
            };
            match state.db.claim_job(&worker_id, LEASE_SECS) {
                Ok(Some(job)) => {
                    let st = state.clone();
                    tokio::spawn(async move {
                        let id = job["id"].as_str().unwrap_or("").to_string();
                        if let Err(e) = process(&st, &job).await {
                            tracing::error!("job {id}: {e:#}");
                            let r = json!({ "status": "error", "error": format!("{e:#}") }).to_string();
                            let sealed = st.vault.seal(&aad(&id, "result"), &r).ok();
                            let _ = st.db.finish_job(&id, "failed", sealed.as_deref());
                        }
                        drop(permit);
                        st.job_notify.notify_one();
                    });
                }
                Ok(None) => {
                    drop(permit);
                    // sleep until something is enqueued here, or poll (other processes / due waits)
                    let _ = tokio::time::timeout(Duration::from_secs(1), state.job_notify.notified()).await;
                }
                Err(e) => {
                    drop(permit);
                    tracing::error!("claiming a job failed: {e}");
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
            }
        }
    });
}

async fn process(st: &Arc<AppState>, job: &Value) -> Result<()> {
    let id = job["id"].as_str().unwrap_or("").to_string();
    let workflow: Workflow = serde_json::from_str(job["workflow"].as_str().unwrap_or("{}"))?;
    let items: Option<Items> = match job["payload"].as_str() {
        Some(s) => Some(serde_json::from_str(&st.vault.open(&aad(&id, "payload"), s)?)?),
        None => None,
    };
    let snapshot: Option<Snapshot> = match job["snapshot"].as_str() {
        Some(s) => Some(serde_json::from_str(&st.vault.open(&aad(&id, "snapshot"), s)?)?),
        None => None,
    };
    let resumed = snapshot.is_some();
    let execution_id = job["executionId"].as_str().map(String::from).unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    st.db.set_job_execution(&id, &execution_id)?;
    let req = RunRequest {
        workflow,
        mode: job["mode"].as_str().unwrap_or("queue").to_string(),
        start_node: job["startNode"].as_str().map(String::from),
        trigger_items: items,
        depth: 0,
        pins: Default::default(),
        resume: snapshot,
        persist_waits: true,
    };
    // keep the lease alive while long executions run
    let renew = {
        let db_id = id.clone();
        let st2 = st.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs((LEASE_SECS / 3) as u64)).await;
                let _ = st2.db.renew_job(&db_id, LEASE_SECS);
            }
        })
    };
    let actor = job["actor"].as_str().unwrap_or("queue").to_string();
    let res: RunResult = engine::run_job(st, req, &actor, execution_id, resumed).await;
    renew.abort();
    if let Some((until, snap)) = &res.paused {
        let sealed = st.vault.seal(&aad(&id, "snapshot"), &serde_json::to_string(snap)?)?;
        st.db.pause_job(&id, until, &sealed)?;
        return Ok(());
    }
    let r = json!({ "status": res.status, "error": res.error, "lastOutput": res.last_output }).to_string();
    let sealed = st.vault.seal(&aad(&id, "result"), &r)?;
    st.db.finish_job(&id, if res.status == "success" { "done" } else { "failed" }, Some(&sealed))?;
    Ok(())
}
