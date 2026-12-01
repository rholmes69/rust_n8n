//! SQLite persistence. A single connection behind a mutex is plenty for a
//! single-node deployment; it is never held across an `.await`.

use std::path::Path;
use std::sync::Mutex;

use anyhow::{anyhow, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};

use crate::models::Workflow;

type WfRow = (String, String, bool, String, String, String, String, String);
const WF_COLS: &str = "id,name,active,nodes,connections,created_at,updated_at,settings";

pub struct Db {
    conn: Mutex<Connection>,
}

fn now() -> String {
    chrono::Utc::now().to_rfc3339()
}

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin','member')),
    disabled INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS workflows (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 0,
    nodes TEXT NOT NULL,
    connections TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS executions (
    id TEXT PRIMARY KEY,
    workflow_id TEXT NOT NULL,
    workflow_name TEXT NOT NULL,
    mode TEXT NOT NULL,
    status TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    data TEXT,
    error TEXT
);
CREATE INDEX IF NOT EXISTS idx_exec_started ON executions(started_at);
CREATE INDEX IF NOT EXISTS idx_exec_wf ON executions(workflow_id);
CREATE TABLE IF NOT EXISTS credentials (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    type TEXT NOT NULL,
    nonce BLOB NOT NULL,
    ciphertext BLOB NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    detail TEXT NOT NULL,
    ip TEXT
);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts);
CREATE TABLE IF NOT EXISTS jobs (
    id TEXT PRIMARY KEY,
    workflow_id TEXT NOT NULL,
    workflow TEXT NOT NULL,          -- definition at enqueue time
    mode TEXT NOT NULL,
    start_node TEXT,
    payload TEXT,                    -- sealed trigger items
    snapshot TEXT,                   -- sealed engine state while waiting
    result TEXT,                     -- sealed {status, error, lastOutput}
    actor TEXT NOT NULL,
    status TEXT NOT NULL,            -- queued | running | waiting | done | failed
    attempts INTEGER NOT NULL DEFAULT 0,
    run_after TEXT NOT NULL,
    locked_by TEXT,
    locked_until TEXT,
    execution_id TEXT,
    created_at TEXT NOT NULL,
    finished_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_jobs_ready ON jobs(status, run_after);
CREATE TABLE IF NOT EXISTS workers (
    id TEXT PRIMARY KEY,
    host TEXT NOT NULL,
    pid INTEGER NOT NULL,
    mode TEXT NOT NULL,
    started_at TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    running INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS workflow_shares (
    workflow_id TEXT NOT NULL,
    user_id TEXT NOT NULL, -- a user id, or '*' for everyone
    role TEXT NOT NULL CHECK (role IN ('owner','editor','viewer')),
    PRIMARY KEY (workflow_id, user_id)
);
CREATE TABLE IF NOT EXISTS credential_shares (
    credential_id TEXT NOT NULL,
    user_id TEXT NOT NULL, -- a user id, or '*' for everyone
    role TEXT NOT NULL CHECK (role IN ('owner','user')),
    PRIMARY KEY (credential_id, user_id)
);
CREATE TABLE IF NOT EXISTS workflow_versions (
    workflow_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    name TEXT NOT NULL,
    nodes TEXT NOT NULL,
    connections TEXT NOT NULL,
    settings TEXT NOT NULL,
    author TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    PRIMARY KEY (workflow_id, version)
);
-- Per-node timings for the dashboard: names and numbers only, never item data.
CREATE TABLE IF NOT EXISTS node_stats (
    execution_id TEXT NOT NULL,
    workflow_id TEXT NOT NULL,
    node_name TEXT NOT NULL,
    node_type TEXT NOT NULL,
    duration_ms INTEGER NOT NULL,
    items_out INTEGER NOT NULL,
    failed INTEGER NOT NULL,
    started_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_node_stats_started ON node_stats(started_at);
CREATE TABLE IF NOT EXISTS pins (
    workflow_id TEXT NOT NULL,
    node_id TEXT NOT NULL,
    data TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (workflow_id, node_id)
);
CREATE TABLE IF NOT EXISTS variables (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
-- The audit log is append-only from the application's point of view.
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
"#;

/// Each audit row's hash covers the previous row's hash, so removing or editing a
/// row breaks every hash after it.
pub fn audit_hash(prev: &str, ts: &str, actor: &str, action: &str, target: &str, detail: &str, ip: Option<&str>) -> String {
    let mut h = sha2::Sha256::new();
    use sha2::Digest;
    for part in [prev, ts, actor, action, target, detail, ip.unwrap_or("")] {
        h.update(part.as_bytes());
        h.update([0x1f]);
    }
    hex::encode(h.finalize())
}

/// Additive schema changes for databases created by older versions.
fn migrate(conn: &Connection) -> Result<()> {
    let has = |table: &str, col: &str| -> Result<bool> {
        let mut st = conn.prepare(&format!("PRAGMA table_info({table})"))?;
        let cols = st.query_map([], |r| r.get::<_, String>(1))?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(cols.iter().any(|c| c == col))
    };
    if !has("workflows", "settings")? {
        conn.execute_batch("ALTER TABLE workflows ADD COLUMN settings TEXT NOT NULL DEFAULT '{}'")?;
    }
    if !has("audit_log", "hash")? {
        // Backfill the hash chain for existing rows (the append-only trigger has to step aside once).
        conn.execute_batch("ALTER TABLE audit_log ADD COLUMN hash TEXT; DROP TRIGGER IF EXISTS audit_no_update;")?;
        let rows: Vec<(i64, String, String, String, String, String, Option<String>)> = {
            let mut st = conn.prepare("SELECT id,ts,actor,action,target,detail,ip FROM audit_log ORDER BY id")?;
            let r = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
            r
        };
        let mut prev = String::new();
        for (id, ts, actor, action, target, detail, ip) in rows {
            let h = audit_hash(&prev, &ts, &actor, &action, &target, &detail, ip.as_deref());
            conn.execute("UPDATE audit_log SET hash=?2 WHERE id=?1", params![id, h])?;
            prev = h;
        }
        conn.execute_batch("CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;")?;
    }
    conn.execute_batch("CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_log BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;")?;
    for (col, decl) in [
        ("auth_source", "TEXT NOT NULL DEFAULT 'local'"),
        ("mfa_enabled", "INTEGER NOT NULL DEFAULT 0"),
        ("totp_secret", "TEXT"),
        ("totp_last_step", "INTEGER NOT NULL DEFAULT 0"),
        ("recovery_codes", "TEXT NOT NULL DEFAULT '[]'"),
    ] {
        if !has("users", col)? {
            conn.execute_batch(&format!("ALTER TABLE users ADD COLUMN {col} {decl}"))?;
        }
    }
    Ok(())
}

#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct User {
    pub id: String,
    pub email: String,
    pub role: String,
    pub disabled: bool,
    pub created_at: String,
    /// "local" (password) or "oidc" (single sign-on).
    pub auth_source: String,
    pub mfa_enabled: bool,
    #[serde(skip)]
    pub password_hash: String,
}

const USER_COLS: &str = "id,email,password_hash,role,disabled,created_at,auth_source,mfa_enabled";

impl Db {
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path)?;
        Self::init(conn)
    }

    pub fn open_in_memory() -> Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Self> {
        conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000;")?;
        conn.execute_batch(SCHEMA)?;
        migrate(&conn)?;
        Ok(Db { conn: Mutex::new(conn) })
    }

    fn c(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|p| p.into_inner())
    }

    // ------------------------------------------------------------ users

    pub fn user_count(&self) -> Result<i64> {
        Ok(self.c().query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))?)
    }

    pub fn create_user(&self, email: &str, password_hash: &str, role: &str) -> Result<User> {
        let id = uuid::Uuid::new_v4().to_string();
        let created = now();
        self.c()
            .execute(
                "INSERT INTO users (id,email,password_hash,role,created_at) VALUES (?1,?2,?3,?4,?5)",
                params![id, email, password_hash, role, created],
            )
            .map_err(|e| anyhow!("could not create user: {e}"))?;
        Ok(User { id, email: email.into(), role: role.into(), disabled: false, created_at: created, password_hash: password_hash.into(), auth_source: "local".into(), mfa_enabled: false })
    }

    fn row_user(r: &rusqlite::Row) -> rusqlite::Result<User> {
        Ok(User {
            id: r.get(0)?,
            email: r.get(1)?,
            password_hash: r.get(2)?,
            role: r.get(3)?,
            disabled: r.get::<_, i64>(4)? != 0,
            created_at: r.get(5)?,
            auth_source: r.get(6)?,
            mfa_enabled: r.get::<_, i64>(7)? != 0,
        })
    }

    pub fn user_by_email(&self, email: &str) -> Result<Option<User>> {
        Ok(self
            .c()
            .query_row(&format!("SELECT {USER_COLS} FROM users WHERE email=?1"), [email], Self::row_user)
            .optional()?)
    }

    pub fn user_by_id(&self, id: &str) -> Result<Option<User>> {
        Ok(self
            .c()
            .query_row(&format!("SELECT {USER_COLS} FROM users WHERE id=?1"), [id], Self::row_user)
            .optional()?)
    }

    pub fn list_users(&self) -> Result<Vec<User>> {
        let c = self.c();
        let mut st = c.prepare(&format!("SELECT {USER_COLS} FROM users ORDER BY created_at"))?;
        let rows = st.query_map([], Self::row_user)?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn set_user_disabled(&self, id: &str, disabled: bool) -> Result<()> {
        let c = self.c();
        c.execute("UPDATE users SET disabled=?2 WHERE id=?1", params![id, disabled as i64])?;
        if disabled {
            c.execute("DELETE FROM sessions WHERE user_id=?1", [id])?;
        }
        Ok(())
    }

    pub fn set_role(&self, id: &str, role: &str) -> Result<()> {
        self.c().execute("UPDATE users SET role=?2 WHERE id=?1", params![id, role])?;
        Ok(())
    }

    pub fn set_auth_source(&self, id: &str, source: &str) -> Result<()> {
        self.c().execute("UPDATE users SET auth_source=?2 WHERE id=?1", params![id, source])?;
        Ok(())
    }

    // ------------------------------------------------------------ MFA (secret sealed by the caller)

    pub fn set_totp_pending(&self, id: &str, sealed: &str) -> Result<()> {
        self.c().execute("UPDATE users SET totp_secret=?2, mfa_enabled=0, totp_last_step=0 WHERE id=?1", params![id, sealed])?;
        Ok(())
    }

    pub fn enable_mfa(&self, id: &str, recovery_hashes: &[String]) -> Result<()> {
        self.c().execute("UPDATE users SET mfa_enabled=1, recovery_codes=?2 WHERE id=?1", params![id, serde_json::to_string(recovery_hashes)?])?;
        Ok(())
    }

    pub fn disable_mfa(&self, id: &str) -> Result<()> {
        self.c().execute("UPDATE users SET mfa_enabled=0, totp_secret=NULL, totp_last_step=0, recovery_codes='[]' WHERE id=?1", [id])?;
        Ok(())
    }

    /// (sealed secret, last used time step, recovery code hashes)
    pub fn mfa_state(&self, id: &str) -> Result<Option<(Option<String>, i64, Vec<String>)>> {
        let row: Option<(Option<String>, i64, String)> = self
            .c()
            .query_row("SELECT totp_secret, totp_last_step, recovery_codes FROM users WHERE id=?1", [id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .optional()?;
        Ok(row.map(|(s, l, c)| (s, l, serde_json::from_str(&c).unwrap_or_default())))
    }

    pub fn set_totp_last_step(&self, id: &str, step: i64) -> Result<()> {
        self.c().execute("UPDATE users SET totp_last_step=?2 WHERE id=?1", params![id, step])?;
        Ok(())
    }

    pub fn set_recovery_codes(&self, id: &str, hashes: &[String]) -> Result<()> {
        self.c().execute("UPDATE users SET recovery_codes=?2 WHERE id=?1", params![id, serde_json::to_string(hashes)?])?;
        Ok(())
    }

    pub fn set_password(&self, id: &str, hash: &str) -> Result<()> {
        let c = self.c();
        c.execute("UPDATE users SET password_hash=?2 WHERE id=?1", params![id, hash])?;
        c.execute("DELETE FROM sessions WHERE user_id=?1", [id])?;
        Ok(())
    }

    // ------------------------------------------------------------ sessions

    pub fn create_session(&self, token_hash: &str, user_id: &str, expires_at: &str) -> Result<()> {
        self.c().execute(
            "INSERT INTO sessions (token_hash,user_id,created_at,expires_at) VALUES (?1,?2,?3,?4)",
            params![token_hash, user_id, now(), expires_at],
        )?;
        Ok(())
    }

    pub fn session_user(&self, token_hash: &str) -> Result<Option<User>> {
        let c = self.c();
        let uid: Option<String> = c
            .query_row(
                "SELECT user_id FROM sessions WHERE token_hash=?1 AND expires_at > ?2",
                params![token_hash, now()],
                |r| r.get(0),
            )
            .optional()?;
        drop(c);
        match uid {
            Some(id) => Ok(self.user_by_id(&id)?.filter(|u| !u.disabled)),
            None => Ok(None),
        }
    }

    pub fn delete_session(&self, token_hash: &str) -> Result<()> {
        self.c().execute("DELETE FROM sessions WHERE token_hash=?1", [token_hash])?;
        Ok(())
    }

    pub fn purge_expired_sessions(&self) -> Result<()> {
        self.c().execute("DELETE FROM sessions WHERE expires_at <= ?1", [now()])?;
        Ok(())
    }

    // ------------------------------------------------------------ workflows

    fn row_wf(r: &rusqlite::Row) -> rusqlite::Result<WfRow> {
        Ok((r.get(0)?, r.get(1)?, r.get::<_, i64>(2)? != 0, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?))
    }

    fn to_wf(t: WfRow) -> Result<Workflow> {
        Ok(Workflow {
            id: t.0,
            name: t.1,
            active: t.2,
            nodes: serde_json::from_str(&t.3)?,
            connections: serde_json::from_str(&t.4)?,
            settings: serde_json::from_str(&t.7).unwrap_or_default(),
            created_at: t.5,
            updated_at: t.6,
        })
    }

    pub fn list_workflows(&self) -> Result<Vec<Workflow>> {
        let c = self.c();
        let mut st = c.prepare(&format!("SELECT {WF_COLS} FROM workflows ORDER BY updated_at DESC"))?;
        let rows = st.query_map([], Self::row_wf)?.collect::<rusqlite::Result<Vec<_>>>()?;
        rows.into_iter().map(Self::to_wf).collect()
    }

    pub fn get_workflow(&self, id: &str) -> Result<Option<Workflow>> {
        let row = self.c().query_row(&format!("SELECT {WF_COLS} FROM workflows WHERE id=?1"), [id], Self::row_wf).optional()?;
        row.map(Self::to_wf).transpose()
    }

    pub fn save_workflow(&self, wf: &mut Workflow) -> Result<()> {
        let ts = now();
        if wf.id.is_empty() {
            wf.id = uuid::Uuid::new_v4().to_string();
        }
        if wf.created_at.is_empty() {
            wf.created_at = ts.clone();
        }
        wf.updated_at = ts;
        self.c().execute(
            "INSERT INTO workflows (id,name,active,nodes,connections,created_at,updated_at,settings) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)
             ON CONFLICT(id) DO UPDATE SET name=excluded.name, active=excluded.active, nodes=excluded.nodes,
             connections=excluded.connections, updated_at=excluded.updated_at, settings=excluded.settings",
            params![
                wf.id,
                wf.name,
                wf.active as i64,
                serde_json::to_string(&wf.nodes)?,
                serde_json::to_string(&wf.connections)?,
                wf.created_at,
                wf.updated_at,
                serde_json::to_string(&wf.settings)?
            ],
        )?;
        Ok(())
    }

    pub fn delete_workflow(&self, id: &str) -> Result<bool> {
        Ok(self.c().execute("DELETE FROM workflows WHERE id=?1", [id])? > 0)
    }

    // ------------------------------------------------------------ executions

    pub fn insert_execution_start(&self, id: &str, wf_id: &str, wf_name: &str, mode: &str) -> Result<()> {
        self.c().execute(
            "INSERT INTO executions (id,workflow_id,workflow_name,mode,status,started_at) VALUES (?1,?2,?3,?4,'running',?5)",
            params![id, wf_id, wf_name, mode, now()],
        )?;
        Ok(())
    }

    pub fn finish_execution(&self, id: &str, status: &str, data: Option<&str>, error: Option<&str>) -> Result<()> {
        self.c().execute(
            "UPDATE executions SET status=?2, finished_at=?3, data=?4, error=?5 WHERE id=?1",
            params![id, status, now(), data, error],
        )?;
        Ok(())
    }

    pub fn list_executions(&self, workflow_id: Option<&str>, limit: i64) -> Result<Vec<Value>> {
        let c = self.c();
        let mut st = c.prepare(
            "SELECT id,workflow_id,workflow_name,mode,status,started_at,finished_at,error, data IS NOT NULL
             FROM executions WHERE (?1 IS NULL OR workflow_id=?1) ORDER BY started_at DESC LIMIT ?2",
        )?;
        let rows = st
            .query_map(params![workflow_id, limit], |r| {
                Ok(json!({
                    "id": r.get::<_, String>(0)?, "workflowId": r.get::<_, String>(1)?, "workflowName": r.get::<_, String>(2)?,
                    "mode": r.get::<_, String>(3)?, "status": r.get::<_, String>(4)?, "startedAt": r.get::<_, String>(5)?,
                    "finishedAt": r.get::<_, Option<String>>(6)?, "error": r.get::<_, Option<String>>(7)?,
                    "hasData": r.get::<_, bool>(8)?,
                }))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Returns execution metadata plus the raw (encrypted) node-run payload.
    pub fn get_execution(&self, id: &str) -> Result<Option<(Value, Option<String>)>> {
        Ok(self
            .c()
            .query_row(
                "SELECT id,workflow_id,workflow_name,mode,status,started_at,finished_at,error,data FROM executions WHERE id=?1",
                [id],
                |r| {
                    Ok((
                        json!({
                            "id": r.get::<_, String>(0)?, "workflowId": r.get::<_, String>(1)?, "workflowName": r.get::<_, String>(2)?,
                            "mode": r.get::<_, String>(3)?, "status": r.get::<_, String>(4)?, "startedAt": r.get::<_, String>(5)?,
                            "finishedAt": r.get::<_, Option<String>>(6)?, "error": r.get::<_, Option<String>>(7)?,
                        }),
                        r.get::<_, Option<String>>(8)?,
                    ))
                },
            )
            .optional()?)
    }

    pub fn delete_execution(&self, id: &str) -> Result<bool> {
        Ok(self.c().execute("DELETE FROM executions WHERE id=?1", [id])? > 0)
    }

    pub fn prune_executions(&self, older_than: &str) -> Result<usize> {
        let c = self.c();
        c.execute("DELETE FROM node_stats WHERE started_at < ?1", [older_than])?;
        Ok(c.execute("DELETE FROM executions WHERE started_at < ?1", [older_than])?)
    }

    pub fn insert_node_stats(&self, execution_id: &str, workflow_id: &str, rows: &[(String, String, i64, i64, bool, String)]) -> Result<()> {
        let mut c = self.c();
        let tx = c.transaction()?;
        for (name, ntype, ms, items, failed, started) in rows {
            tx.execute(
                "INSERT INTO node_stats (execution_id,workflow_id,node_name,node_type,duration_ms,items_out,failed,started_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
                params![execution_id, workflow_id, name, ntype, ms, items, *failed as i64, started],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Dashboard numbers for executions started after `since` (RFC 3339).
    pub fn stats(&self, since: &str) -> Result<Value> {
        let c = self.c();
        let (total, ok, err, running): (i64, i64, i64, i64) = c.query_row(
            "SELECT COUNT(*), COALESCE(SUM(status='success'),0), COALESCE(SUM(status='error'),0), COALESCE(SUM(status='running'),0)
             FROM executions WHERE started_at >= ?1",
            [since],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )?;
        let avg_ms: Option<f64> = c.query_row(
            "SELECT AVG((julianday(finished_at) - julianday(started_at)) * 86400000.0) FROM executions WHERE started_at >= ?1 AND finished_at IS NOT NULL",
            [since],
            |r| r.get(0),
        )?;
        let mut st = c.prepare(
            "SELECT substr(started_at,1,13) h, SUM(status='success'), SUM(status='error') FROM executions WHERE started_at >= ?1 GROUP BY h ORDER BY h",
        )?;
        let by_hour = st
            .query_map([since], |r| Ok(json!({ "hour": format!("{}:00:00Z", r.get::<_, String>(0)?), "success": r.get::<_, i64>(1)?, "error": r.get::<_, i64>(2)? })))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut st = c.prepare(
            "SELECT e.workflow_id, e.workflow_name, COUNT(*), MAX(e.started_at),
                    (SELECT error FROM executions x WHERE x.workflow_id=e.workflow_id AND x.status='error' ORDER BY started_at DESC LIMIT 1)
             FROM executions e WHERE e.started_at >= ?1 AND e.status='error' GROUP BY e.workflow_id ORDER BY 3 DESC LIMIT 10",
        )?;
        let failing = st
            .query_map([since], |r| {
                Ok(json!({ "workflowId": r.get::<_, String>(0)?, "workflowName": r.get::<_, String>(1)?, "errors": r.get::<_, i64>(2)?,
                           "lastAt": r.get::<_, String>(3)?, "lastError": r.get::<_, Option<String>>(4)? }))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut st = c.prepare(
            "SELECT s.workflow_id, COALESCE(w.name, s.workflow_id), s.node_name, s.node_type, COUNT(*), AVG(s.duration_ms), MAX(s.duration_ms), SUM(s.failed)
             FROM node_stats s LEFT JOIN workflows w ON w.id = s.workflow_id
             WHERE s.started_at >= ?1 GROUP BY s.workflow_id, s.node_name ORDER BY 6 DESC LIMIT 10",
        )?;
        let slowest = st
            .query_map([since], |r| {
                Ok(json!({ "workflowId": r.get::<_, String>(0)?, "workflowName": r.get::<_, String>(1)?, "node": r.get::<_, String>(2)?,
                           "type": r.get::<_, String>(3)?, "runs": r.get::<_, i64>(4)?, "avgMs": r.get::<_, f64>(5)?.round(),
                           "maxMs": r.get::<_, i64>(6)?, "failures": r.get::<_, i64>(7)? }))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut st = c.prepare("SELECT mode, COUNT(*) FROM executions WHERE started_at >= ?1 GROUP BY mode ORDER BY 2 DESC")?;
        let by_mode = st
            .query_map([since], |r| Ok(json!({ "mode": r.get::<_, String>(0)?, "count": r.get::<_, i64>(1)? })))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(json!({
            "totals": { "total": total, "success": ok, "error": err, "running": running,
                        "failureRate": if total > 0 { err as f64 / total as f64 } else { 0.0 }, "avgMs": avg_ms.map(|v| v.round()) },
            "byHour": by_hour, "topFailing": failing, "slowestNodes": slowest, "byMode": by_mode,
        }))
    }

    pub fn count_running(&self) -> Result<i64> {
        Ok(self.c().query_row("SELECT COUNT(*) FROM executions WHERE status='running'", [], |r| r.get(0))?)
    }

    // ------------------------------------------------------------ versions

    /// Stores a snapshot when the definition differs from the latest version. Returns the version number.
    pub fn add_version(&self, wf: &Workflow, author: &str, note: &str) -> Result<i64> {
        let nodes = serde_json::to_string(&wf.nodes)?;
        let conns = serde_json::to_string(&wf.connections)?;
        let settings = serde_json::to_string(&wf.settings)?;
        let c = self.c();
        let last: Option<(i64, String, String, String, String)> = c
            .query_row(
                "SELECT version, name, nodes, connections, settings FROM workflow_versions WHERE workflow_id=?1 ORDER BY version DESC LIMIT 1",
                [&wf.id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?;
        if let Some((v, n, nd, cn, st)) = &last {
            if *n == wf.name && *nd == nodes && *cn == conns && *st == settings {
                return Ok(*v);
            }
        }
        let v = last.map(|l| l.0).unwrap_or(0) + 1;
        c.execute(
            "INSERT INTO workflow_versions (workflow_id,version,name,nodes,connections,settings,author,note,created_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            params![wf.id, v, wf.name, nodes, conns, settings, author, note, now()],
        )?;
        // keep the newest 200
        c.execute("DELETE FROM workflow_versions WHERE workflow_id=?1 AND version <= ?2", params![wf.id, v - 200])?;
        Ok(v)
    }

    pub fn list_versions(&self, wf_id: &str) -> Result<Vec<Value>> {
        let c = self.c();
        let mut st = c.prepare(
            "SELECT version, name, author, note, created_at, json_array_length(nodes) FROM workflow_versions WHERE workflow_id=?1 ORDER BY version DESC",
        )?;
        let rows = st
            .query_map([wf_id], |r| {
                Ok(json!({ "version": r.get::<_, i64>(0)?, "name": r.get::<_, String>(1)?, "author": r.get::<_, String>(2)?,
                           "note": r.get::<_, String>(3)?, "createdAt": r.get::<_, String>(4)?, "nodeCount": r.get::<_, i64>(5)? }))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn get_version(&self, wf_id: &str, version: i64) -> Result<Option<Value>> {
        let row = self
            .c()
            .query_row(
                "SELECT version, name, nodes, connections, settings, author, note, created_at FROM workflow_versions WHERE workflow_id=?1 AND version=?2",
                params![wf_id, version],
                |r| {
                    Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?, r.get::<_, String>(4)?,
                        r.get::<_, String>(5)?, r.get::<_, String>(6)?, r.get::<_, String>(7)?))
                },
            )
            .optional()?;
        Ok(match row {
            Some((v, name, nodes, conns, settings, author, note, at)) => Some(json!({
                "version": v, "name": name, "nodes": serde_json::from_str::<Value>(&nodes)?, "connections": serde_json::from_str::<Value>(&conns)?,
                "settings": serde_json::from_str::<Value>(&settings).unwrap_or(json!({})), "author": author, "note": note, "createdAt": at,
            })),
            None => None,
        })
    }

    pub fn delete_shares_for(&self, table: &str, col: &str, id: &str) -> Result<()> {
        self.c().execute(&format!("DELETE FROM {table} WHERE {col}=?1"), [id])?;
        Ok(())
    }

    pub fn delete_versions_for(&self, wf_id: &str) -> Result<()> {
        self.c().execute("DELETE FROM workflow_versions WHERE workflow_id=?1", [wf_id])?;
        Ok(())
    }

    /// Executions left in 'running' state by a crash/restart — except ones a live
    /// worker process still holds a lease on.
    pub fn mark_orphaned_executions(&self) -> Result<usize> {
        Ok(self.c().execute(
            "UPDATE executions SET status='error', error='server restarted during execution', finished_at=?1
             WHERE status='running' AND id NOT IN (SELECT execution_id FROM jobs WHERE status='running' AND locked_until > ?1 AND execution_id IS NOT NULL)",
            [now()],
        )?)
    }

    pub fn set_execution_status(&self, id: &str, status: &str) -> Result<()> {
        self.c().execute("UPDATE executions SET status=?2 WHERE id=?1", params![id, status])?;
        Ok(())
    }

    // ------------------------------------------------------------ job queue

    #[allow(clippy::too_many_arguments)]
    pub fn enqueue_job(&self, id: &str, wf_id: &str, workflow: &str, mode: &str, start_node: Option<&str>, payload: Option<&str>, actor: &str, run_after: &str) -> Result<()> {
        self.c().execute(
            "INSERT INTO jobs (id,workflow_id,workflow,mode,start_node,payload,actor,status,run_after,created_at) VALUES (?1,?2,?3,?4,?5,?6,?7,'queued',?8,?9)",
            params![id, wf_id, workflow, mode, start_node, payload, actor, run_after, now()],
        )?;
        Ok(())
    }

    /// Atomically claims the next ready job (queued, or waiting and due). Safe across processes.
    pub fn claim_job(&self, worker: &str, lease_secs: i64) -> Result<Option<Value>> {
        let ts = now();
        let until = (chrono::Utc::now() + chrono::Duration::seconds(lease_secs)).to_rfc3339();
        Ok(self
            .c()
            .query_row(
                "UPDATE jobs SET status='running', locked_by=?1, locked_until=?2, attempts=attempts+1
                 WHERE id = (SELECT id FROM jobs WHERE status IN ('queued','waiting') AND run_after <= ?3 ORDER BY run_after LIMIT 1)
                 RETURNING id, workflow_id, workflow, mode, start_node, payload, snapshot, actor, execution_id",
                params![worker, until, ts],
                |r| {
                    Ok(json!({ "id": r.get::<_, String>(0)?, "workflowId": r.get::<_, String>(1)?, "workflow": r.get::<_, String>(2)?,
                               "mode": r.get::<_, String>(3)?, "startNode": r.get::<_, Option<String>>(4)?, "payload": r.get::<_, Option<String>>(5)?,
                               "snapshot": r.get::<_, Option<String>>(6)?, "actor": r.get::<_, String>(7)?, "executionId": r.get::<_, Option<String>>(8)? }))
                },
            )
            .optional()?)
    }

    pub fn renew_job(&self, id: &str, lease_secs: i64) -> Result<()> {
        let until = (chrono::Utc::now() + chrono::Duration::seconds(lease_secs)).to_rfc3339();
        self.c().execute("UPDATE jobs SET locked_until=?2 WHERE id=?1 AND status='running'", params![id, until])?;
        Ok(())
    }

    pub fn set_job_execution(&self, id: &str, execution_id: &str) -> Result<()> {
        self.c().execute("UPDATE jobs SET execution_id=?2 WHERE id=?1", params![id, execution_id])?;
        Ok(())
    }

    pub fn pause_job(&self, id: &str, run_after: &str, snapshot: &str) -> Result<()> {
        self.c().execute(
            "UPDATE jobs SET status='waiting', run_after=?2, snapshot=?3, locked_by=NULL, locked_until=NULL, attempts=0 WHERE id=?1",
            params![id, run_after, snapshot],
        )?;
        Ok(())
    }

    pub fn finish_job(&self, id: &str, status: &str, result: Option<&str>) -> Result<()> {
        self.c().execute(
            "UPDATE jobs SET status=?2, result=?3, snapshot=NULL, payload=NULL, locked_by=NULL, locked_until=NULL, finished_at=?4 WHERE id=?1",
            params![id, status, result, now()],
        )?;
        Ok(())
    }

    /// (status, sealed result, execution id)
    pub fn job_state(&self, id: &str) -> Result<Option<(String, Option<String>, Option<String>)>> {
        Ok(self.c().query_row("SELECT status, result, execution_id FROM jobs WHERE id=?1", [id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).optional()?)
    }

    /// Jobs whose worker vanished (lease expired): mark failed, never re-run
    /// automatically (side effects may already have happened). Returns execution ids.
    pub fn reap_stale_jobs(&self) -> Result<Vec<String>> {
        let ts = now();
        let c = self.c();
        let mut st = c.prepare("SELECT id, execution_id FROM jobs WHERE status='running' AND locked_until < ?1")?;
        let rows = st.query_map([&ts], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
        drop(st);
        let mut execs = vec![];
        for (id, exec) in rows {
            c.execute("UPDATE jobs SET status='failed', finished_at=?2, locked_by=NULL, snapshot=NULL, payload=NULL WHERE id=?1", params![id, ts])?;
            if let Some(e) = exec {
                c.execute(
                    "UPDATE executions SET status='error', error='the worker running this execution stopped', finished_at=?2 WHERE id=?1 AND status IN ('running','waiting')",
                    params![e, ts],
                )?;
                execs.push(e);
            }
        }
        // finished jobs aren't needed for long
        let old = (chrono::Utc::now() - chrono::Duration::days(2)).to_rfc3339();
        c.execute("DELETE FROM jobs WHERE status IN ('done','failed') AND finished_at < ?1", [old])?;
        Ok(execs)
    }

    pub fn queue_stats(&self) -> Result<Value> {
        let c = self.c();
        let count = |status: &str| -> rusqlite::Result<i64> { c.query_row("SELECT COUNT(*) FROM jobs WHERE status=?1", [status], |r| r.get(0)) };
        let next_wait: Option<String> = c.query_row("SELECT MIN(run_after) FROM jobs WHERE status='waiting'", [], |r| r.get(0))?;
        let since = (chrono::Utc::now() - chrono::Duration::seconds(60)).to_rfc3339();
        let mut st = c.prepare("SELECT id, host, pid, mode, started_at, last_seen, running FROM workers WHERE last_seen >= ?1 ORDER BY started_at")?;
        let workers = st
            .query_map([since], |r| {
                Ok(json!({ "id": r.get::<_, String>(0)?, "host": r.get::<_, String>(1)?, "pid": r.get::<_, i64>(2)?, "mode": r.get::<_, String>(3)?,
                           "startedAt": r.get::<_, String>(4)?, "lastSeen": r.get::<_, String>(5)?, "running": r.get::<_, i64>(6)? }))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(json!({ "queued": count("queued")?, "running": count("running")?, "waiting": count("waiting")?, "nextResume": next_wait, "workers": workers }))
    }

    pub fn heartbeat(&self, id: &str, host: &str, pid: u32, mode: &str, started: &str, running: i64) -> Result<()> {
        self.c().execute(
            "INSERT INTO workers (id,host,pid,mode,started_at,last_seen,running) VALUES (?1,?2,?3,?4,?5,?6,?7)
             ON CONFLICT(id) DO UPDATE SET last_seen=excluded.last_seen, running=excluded.running",
            params![id, host, pid, mode, started, now(), running],
        )?;
        let old = (chrono::Utc::now() - chrono::Duration::hours(1)).to_rfc3339();
        self.c().execute("DELETE FROM workers WHERE last_seen < ?1", [old])?;
        Ok(())
    }

    // ------------------------------------------------------------ credentials

    pub fn insert_credential(&self, id: &str, name: &str, ctype: &str, nonce: &[u8], ct: &[u8]) -> Result<()> {
        let ts = now();
        self.c().execute(
            "INSERT INTO credentials (id,name,type,nonce,ciphertext,created_at,updated_at) VALUES (?1,?2,?3,?4,?5,?6,?6)
             ON CONFLICT(id) DO UPDATE SET name=excluded.name, type=excluded.type, nonce=excluded.nonce,
             ciphertext=excluded.ciphertext, updated_at=excluded.updated_at",
            params![id, name, ctype, nonce, ct, ts],
        )?;
        Ok(())
    }

    pub fn list_credentials(&self) -> Result<Vec<Value>> {
        let c = self.c();
        let mut st = c.prepare("SELECT id,name,type,created_at,updated_at FROM credentials ORDER BY name")?;
        let rows = st
            .query_map([], |r| {
                Ok(json!({"id": r.get::<_, String>(0)?, "name": r.get::<_, String>(1)?, "type": r.get::<_, String>(2)?,
                          "createdAt": r.get::<_, String>(3)?, "updatedAt": r.get::<_, String>(4)?}))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn get_credential_raw(&self, id: &str) -> Result<Option<(String, String, Vec<u8>, Vec<u8>)>> {
        Ok(self
            .c()
            .query_row("SELECT name,type,nonce,ciphertext FROM credentials WHERE id=?1", [id], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })
            .optional()?)
    }

    pub fn delete_credential(&self, id: &str) -> Result<bool> {
        Ok(self.c().execute("DELETE FROM credentials WHERE id=?1", [id])? > 0)
    }

    // ------------------------------------------------------------ pinned data (sealed by the caller)

    pub fn set_pin(&self, wf_id: &str, node_id: &str, sealed: &str) -> Result<()> {
        self.c().execute(
            "INSERT INTO pins (workflow_id,node_id,data,updated_at) VALUES (?1,?2,?3,?4)
             ON CONFLICT(workflow_id,node_id) DO UPDATE SET data=excluded.data, updated_at=excluded.updated_at",
            params![wf_id, node_id, sealed, now()],
        )?;
        Ok(())
    }

    pub fn delete_pin(&self, wf_id: &str, node_id: &str) -> Result<bool> {
        Ok(self.c().execute("DELETE FROM pins WHERE workflow_id=?1 AND node_id=?2", params![wf_id, node_id])? > 0)
    }

    pub fn list_pins(&self, wf_id: &str) -> Result<Vec<(String, String)>> {
        let c = self.c();
        let mut st = c.prepare("SELECT node_id, data FROM pins WHERE workflow_id=?1")?;
        let rows = st.query_map([wf_id], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn delete_pins_for(&self, wf_id: &str) -> Result<()> {
        self.c().execute("DELETE FROM pins WHERE workflow_id=?1", [wf_id])?;
        Ok(())
    }

    // ------------------------------------------------------------ variables

    pub fn list_variables(&self) -> Result<Vec<(String, String, String, String)>> {
        let c = self.c();
        let mut st = c.prepare("SELECT key, value, description, updated_at FROM variables ORDER BY key")?;
        let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn set_variable(&self, key: &str, value: &str, description: &str) -> Result<()> {
        self.c().execute(
            "INSERT INTO variables (key,value,description,updated_at) VALUES (?1,?2,?3,?4)
             ON CONFLICT(key) DO UPDATE SET value=excluded.value, description=excluded.description, updated_at=excluded.updated_at",
            params![key, value, description, now()],
        )?;
        Ok(())
    }

    pub fn delete_variable(&self, key: &str) -> Result<bool> {
        Ok(self.c().execute("DELETE FROM variables WHERE key=?1", [key])? > 0)
    }

    // ------------------------------------------------------------ settings

    pub fn get_setting(&self, key: &str) -> Result<Option<String>> {
        Ok(self.c().query_row("SELECT value FROM settings WHERE key=?1", [key], |r| r.get(0)).optional()?)
    }

    pub fn set_setting(&self, key: &str, value: &str) -> Result<()> {
        self.c().execute(
            "INSERT INTO settings (key,value,updated_at) VALUES (?1,?2,?3) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
            params![key, value, now()],
        )?;
        Ok(())
    }

    /// (key, value) of every setting whose key starts with `prefix`.
    pub fn settings_with_prefix(&self, prefix: &str) -> Result<Vec<(String, String)>> {
        let c = self.c();
        let mut st = c.prepare("SELECT key, value FROM settings WHERE substr(key, 1, length(?1)) = ?1 ORDER BY key")?;
        let rows = st.query_map([prefix], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn delete_setting(&self, key: &str) -> Result<()> {
        self.c().execute("DELETE FROM settings WHERE key=?1", [key])?;
        Ok(())
    }

    // ------------------------------------------------------------ audit

    /// Appends an audit row (hash-chained). Returns (id, ts, hash).
    pub fn audit(&self, actor: &str, action: &str, target: &str, detail: &str, ip: Option<&str>) -> Result<(i64, String, String)> {
        let c = self.c();
        let prev: String = c.query_row("SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1", [], |r| r.get::<_, Option<String>>(0)).optional()?.flatten().unwrap_or_default();
        let ts = now();
        let hash = audit_hash(&prev, &ts, actor, action, target, detail, ip);
        c.execute(
            "INSERT INTO audit_log (ts,actor,action,target,detail,ip,hash) VALUES (?1,?2,?3,?4,?5,?6,?7)",
            params![ts, actor, action, target, detail, ip, hash],
        )?;
        Ok((c.last_insert_rowid(), ts, hash))
    }

    /// Recomputes the hash chain. Returns (rows checked, first broken id).
    pub fn verify_audit(&self) -> Result<(i64, Option<i64>)> {
        let c = self.c();
        let mut st = c.prepare("SELECT id,ts,actor,action,target,detail,ip,hash FROM audit_log ORDER BY id")?;
        let mut rows = st.query([])?;
        let (mut prev, mut n) = (String::new(), 0i64);
        while let Some(r) = rows.next()? {
            n += 1;
            let id: i64 = r.get(0)?;
            let ip: Option<String> = r.get(6)?;
            let expect = audit_hash(&prev, &r.get::<_, String>(1)?, &r.get::<_, String>(2)?, &r.get::<_, String>(3)?, &r.get::<_, String>(4)?, &r.get::<_, String>(5)?, ip.as_deref());
            let stored: Option<String> = r.get(7)?;
            if stored.as_deref() != Some(expect.as_str()) {
                return Ok((n, Some(id)));
            }
            prev = expect;
        }
        Ok((n, None))
    }

    /// Rows in id order between two timestamps (for export).
    pub fn audit_range(&self, from: &str, to: &str) -> Result<Vec<Value>> {
        let c = self.c();
        let mut st = c.prepare("SELECT id,ts,actor,action,target,detail,ip,hash FROM audit_log WHERE ts >= ?1 AND ts <= ?2 ORDER BY id")?;
        let rows = st
            .query_map(params![from, to], |r| {
                Ok(json!({"id": r.get::<_, i64>(0)?, "ts": r.get::<_, String>(1)?, "actor": r.get::<_, String>(2)?,
                          "action": r.get::<_, String>(3)?, "target": r.get::<_, String>(4)?, "detail": r.get::<_, String>(5)?,
                          "ip": r.get::<_, Option<String>>(6)?, "hash": r.get::<_, Option<String>>(7)?}))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    // ------------------------------------------------------------ sharing

    /// Role of a user on a workflow: `None` = no access. Workflows nobody has
    /// been granted on (created before sharing existed) stay open to everyone.
    pub fn workflow_role(&self, wf_id: &str, user_id: &str) -> Result<Option<String>> {
        self.share_role("workflow_shares", "workflow_id", wf_id, user_id, "editor")
    }

    pub fn credential_role(&self, cred_id: &str, user_id: &str) -> Result<Option<String>> {
        self.share_role("credential_shares", "credential_id", cred_id, user_id, "user")
    }

    fn share_role(&self, table: &str, col: &str, id: &str, user_id: &str, legacy: &str) -> Result<Option<String>> {
        let c = self.c();
        let mut st = c.prepare(&format!("SELECT user_id, role FROM {table} WHERE {col}=?1"))?;
        let shares = st.query_map([id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
        if shares.is_empty() {
            return Ok(Some(legacy.to_string()));
        }
        Ok(shares.iter().find(|(u, _)| u == user_id).or_else(|| shares.iter().find(|(u, _)| u == "*")).map(|(_, r)| r.clone()))
    }

    pub fn list_shares(&self, table: &str, col: &str, id: &str) -> Result<Vec<(String, String)>> {
        let c = self.c();
        let mut st = c.prepare(&format!("SELECT user_id, role FROM {table} WHERE {col}=?1 ORDER BY role, user_id"))?;
        let rows = st.query_map([id], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn set_shares(&self, table: &str, col: &str, id: &str, shares: &[(String, String)]) -> Result<()> {
        let mut c = self.c();
        let tx = c.transaction()?;
        tx.execute(&format!("DELETE FROM {table} WHERE {col}=?1"), [id])?;
        for (u, r) in shares {
            tx.execute(&format!("INSERT INTO {table} ({col}, user_id, role) VALUES (?1,?2,?3)"), params![id, u, r])?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn list_audit(&self, limit: i64, before_id: Option<i64>) -> Result<Vec<Value>> {
        let c = self.c();
        let mut st = c.prepare(
            "SELECT id,ts,actor,action,target,detail,ip FROM audit_log WHERE (?2 IS NULL OR id < ?2) ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = st
            .query_map(params![limit, before_id], |r| {
                Ok(json!({"id": r.get::<_, i64>(0)?, "ts": r.get::<_, String>(1)?, "actor": r.get::<_, String>(2)?,
                          "action": r.get::<_, String>(3)?, "target": r.get::<_, String>(4)?, "detail": r.get::<_, String>(5)?,
                          "ip": r.get::<_, Option<String>>(6)?}))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_chain_detects_tampering() {
        let db = Db::open_in_memory().unwrap();
        for i in 0..5 {
            db.audit("a", "x", &i.to_string(), "d", None).unwrap();
        }
        assert_eq!(db.verify_audit().unwrap(), (5, None));
        assert!(db.c().execute("UPDATE audit_log SET detail='edited' WHERE id=3", []).is_err(), "append-only");
        assert!(db.c().execute("DELETE FROM audit_log WHERE id=3", []).is_err(), "append-only");
        // someone with raw file access bypasses the triggers
        db.c().execute_batch("DROP TRIGGER audit_no_update; UPDATE audit_log SET detail='edited' WHERE id=3;").unwrap();
        assert_eq!(db.verify_audit().unwrap().1, Some(3));
    }

    #[test]
    fn sharing_roles() {
        let db = Db::open_in_memory().unwrap();
        assert_eq!(db.workflow_role("w", "u1").unwrap().as_deref(), Some("editor"), "unshared legacy workflows stay open");
        db.set_shares("workflow_shares", "workflow_id", "w", &[("u1".into(), "owner".into())]).unwrap();
        assert_eq!(db.workflow_role("w", "u1").unwrap().as_deref(), Some("owner"));
        assert_eq!(db.workflow_role("w", "u2").unwrap(), None);
        db.set_shares("workflow_shares", "workflow_id", "w", &[("u1".into(), "owner".into()), ("*".into(), "viewer".into())]).unwrap();
        assert_eq!(db.workflow_role("w", "u2").unwrap().as_deref(), Some("viewer"));
        db.set_shares("credential_shares", "credential_id", "c", &[("u1".into(), "owner".into())]).unwrap();
        assert_eq!(db.credential_role("c", "u2").unwrap(), None);
    }

    #[test]
    fn versions_dedupe_and_stats() {
        let db = Db::open_in_memory().unwrap();
        let mut wf = Workflow { name: "A".into(), ..Default::default() };
        db.save_workflow(&mut wf).unwrap();
        assert_eq!(db.add_version(&wf, "me", "created").unwrap(), 1);
        assert_eq!(db.add_version(&wf, "me", "").unwrap(), 1, "unchanged saves don't add versions");
        wf.name = "B".into();
        assert_eq!(db.add_version(&wf, "you", "").unwrap(), 2);
        let list = db.list_versions(&wf.id).unwrap();
        assert_eq!(list[0]["version"], 2);
        assert_eq!(db.get_version(&wf.id, 1).unwrap().unwrap()["name"], "A");

        db.insert_execution_start("e1", &wf.id, "B", "webhook").unwrap();
        db.finish_execution("e1", "error", None, Some("boom")).unwrap();
        db.insert_execution_start("e2", &wf.id, "B", "schedule").unwrap();
        db.finish_execution("e2", "success", None, None).unwrap();
        db.insert_node_stats("e2", &wf.id, &[("HTTP".into(), "httpRequest".into(), 120, 3, false, now())]).unwrap();
        let s = db.stats("2000-01-01T00:00:00Z").unwrap();
        assert_eq!(s["totals"]["total"], 2);
        assert_eq!(s["totals"]["failureRate"], 0.5);
        assert_eq!(s["topFailing"][0]["lastError"], "boom");
        assert_eq!(s["slowestNodes"][0]["node"], "HTTP");
    }
}
