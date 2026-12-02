//! Cron-driven Schedule Trigger support and periodic housekeeping.

use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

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
    // Postgres Triggers: remove row triggers n8r installed for nodes that no longer
    // listen, then (re)start the active ones.
    let pg_nodes: Vec<(String, crate::postgres::TriggerConfig)> = if wf.active {
        wf.nodes
            .iter()
            .filter(|n| n.node_type == "postgresTrigger" && !n.disabled)
            .map(|n| (n.id.clone(), crate::postgres::TriggerConfig::from_params(&n.parameters)))
            .collect()
    } else {
        vec![]
    };
    let keep: Vec<(String, String, String)> = pg_nodes.iter().filter(|(_, c)| c.mode == "rowChanges").map(|(id, c)| (id.clone(), c.schema.clone(), c.table.clone())).collect();
    let pg_task = {
        let (st, wf_id) = (state.clone(), wf.id.clone());
        tokio::spawn(async move {
            crate::postgres::cleanup(st.clone(), wf_id.clone(), keep).await;
            futures::future::join_all(pg_nodes.into_iter().map(|(node_id, cfg)| crate::postgres::run_trigger(st.clone(), wf_id.clone(), node_id, cfg))).await;
        })
    };
    if !wf.active {
        return;
    }
    let mut handles = vec![pg_task];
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
                if let Err(e) = crate::jobs::enqueue(&st, &wf, "schedule", Some(&node_id), None, "scheduler") {
                    tracing::error!("could not queue scheduled run of workflow {wf_id}: {e}");
                }
                // avoid double-firing within the same second
                tokio::time::sleep(Duration::from_millis(1100)).await;
            }
        }));
    }
    for node in wf.nodes.iter().filter(|n| n.node_type == "hl7Trigger" && !n.disabled) {
        let p = |k: &str| node.parameters.get(k).cloned().unwrap_or(serde_json::Value::Null);
        let port = p("port").as_f64().or_else(|| p("port").as_str().and_then(|s| s.parse().ok())).unwrap_or(2575.0) as u16;
        let bind = p("bindAddress").as_str().map(str::trim).filter(|s| !s.is_empty()).unwrap_or("127.0.0.1").to_string();
        let allowed: Vec<String> = p("allowedIps").as_str().unwrap_or("").split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
        handles.push(tokio::spawn(hl7_listener(state.clone(), wf.id.clone(), node.id.clone(), bind, port, allowed)));
    }
    for node in wf.nodes.iter().filter(|n| n.node_type == "emailTrigger" && !n.disabled) {
        let st = state.clone();
        let wf_id = wf.id.clone();
        let node_id = node.id.clone();
        let p = |k: &str| node.parameters.get(k).cloned().unwrap_or(serde_json::Value::Null);
        let every = p("pollSeconds").as_f64().or_else(|| p("pollSeconds").as_str().and_then(|s| s.parse().ok())).unwrap_or(60.0).max(30.0);
        let mark_read = !matches!(p("markRead"), serde_json::Value::Bool(false));
        let mailbox = p("mailbox").as_str().unwrap_or("INBOX").to_string();
        let cred_id = p("credentialId").as_str().unwrap_or("").to_string();
        handles.push(tokio::spawn(async move {
            let key = format!("imap:{wf_id}:{node_id}");
            let mut last_error = String::new();
            loop {
                if let Err(e) = poll_mail(&st, &wf_id, &node_id, &key, &cred_id, &mailbox, mark_read).await {
                    let msg = format!("{e:#}");
                    if msg != last_error {
                        tracing::warn!("email trigger of workflow {wf_id}: {msg}");
                        st.audit("email-trigger", "trigger.error", &wf_id, &msg, None);
                        last_error = msg;
                    }
                } else {
                    last_error.clear();
                }
                tokio::time::sleep(Duration::from_secs_f64(every)).await;
            }
        }));
    }
    if !handles.is_empty() {
        map.insert(wf.id.clone(), handles);
    }
}

/// MLLP listener for an HL7 Listener trigger. Each message runs the workflow and is
/// answered with AA (success) or AE (failure, generic text — no data in the ACK).
async fn hl7_listener(st: Arc<AppState>, wf_id: String, node_id: String, bind: String, port: u16, allowed: Vec<String>) {
    use tokio::io::AsyncWriteExt;
    let listener = match tokio::net::TcpListener::bind((bind.as_str(), port)).await {
        Ok(l) => l,
        Err(e) => {
            let msg = format!("HL7 listener can't listen on {bind}:{port}: {e}");
            tracing::error!("{msg}");
            st.audit("hl7-listener", "trigger.error", &wf_id, &msg, None);
            return;
        }
    };
    tracing::info!("HL7 listener for workflow {wf_id} on {bind}:{port}");
    loop {
        let Ok((mut sock, peer)) = listener.accept().await else { continue };
        let ip = peer.ip().to_string();
        if !allowed.is_empty() && !allowed.contains(&ip) {
            st.audit("hl7-listener", "hl7.rejected", &wf_id, &format!("sender {ip} not allowed"), Some(&ip));
            continue; // drop the connection
        }
        let (st2, wf_id2, node_id2) = (st.clone(), wf_id.clone(), node_id.clone());
        tokio::spawn(async move {
            while let Ok(Some(raw)) = crate::healthcare::mllp_read(&mut sock).await {
                let (code, text, parsed) = match crate::healthcare::parse_hl7(&raw) {
                    Ok(parsed) => match st2.db.get_workflow(&wf_id2) {
                        Ok(Some(wf)) if wf.active => {
                            let items = vec![parsed.clone()];
                            match crate::jobs::submit_and_wait(&st2, &wf, "hl7", Some(&node_id2), Some(&items), &format!("hl7 ({ip})"), Duration::from_secs(60)).await {
                                // still running / waiting: it's safely on the queue, so accept
                                Ok(r) if r.status != "error" => ("AA", String::new(), parsed),
                                Ok(r) => ("AE", format!("processing failed (execution {})", r.execution_id.unwrap_or_default()), parsed),
                                Err(_) => ("AE", "could not queue the message".to_string(), parsed),
                            }
                        }
                        _ => ("AR", "receiver not active".to_string(), parsed),
                    },
                    Err(e) => ("AR", format!("{e}"), serde_json::json!({ "values": {} })),
                };
                let ack = crate::healthcare::ack_for(&parsed, code, &text);
                if sock.write_all(&crate::healthcare::mllp_frame(&ack)).await.is_err() {
                    break;
                }
            }
        });
    }
}

async fn poll_mail(st: &AppState, wf_id: &str, node_id: &str, key: &str, cred_id: &str, mailbox: &str, mark_read: bool) -> anyhow::Result<()> {
    let (ctype, cred) = st.load_credential_quiet(cred_id)?;
    if ctype != "imap" {
        anyhow::bail!("the email trigger needs an IMAP credential");
    }
    let wf = match st.db.get_workflow(wf_id)? {
        Some(w) if w.active => w,
        _ => return Ok(()),
    };
    let saved: serde_json::Value = st.db.get_setting(key)?.and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
    let opt = crate::messaging::ImapOptions {
        mailbox: mailbox.to_string(),
        mark_read,
        after_uid: saved["uid"].as_u64().map(|u| u as u32),
        max: 25,
        attachment_contents: wf.node(node_id).map(|n| n.parameters.get("attachmentContents") != Some(&serde_json::Value::Bool(false))).unwrap_or(true),
    };
    let (items, max_uid, validity) = crate::messaging::fetch_new_mail(st, &cred, &opt, wf.settings.contains_phi).await?;
    // UIDVALIDITY changed: the mailbox was rebuilt and old UIDs mean nothing.
    if saved["validity"].as_u64().is_some() && validity.map(|v| v as u64) != saved["validity"].as_u64() {
        st.db.set_setting(key, &serde_json::json!({ "validity": validity }).to_string())?;
        return Ok(());
    }
    for item in items {
        crate::jobs::enqueue(st, &wf, "email", Some(node_id), Some(&vec![item]), "email-trigger")?;
    }
    if let Some(u) = max_uid {
        st.db.set_setting(key, &serde_json::json!({ "uid": u, "validity": validity }).to_string())?;
    }
    Ok(())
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
