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
    #[serde(skip)]
    pub password_hash: String,
}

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
        Ok(User { id, email: email.into(), role: role.into(), disabled: false, created_at: created, password_hash: password_hash.into() })
    }

    fn row_user(r: &rusqlite::Row) -> rusqlite::Result<User> {
        Ok(User {
            id: r.get(0)?,
            email: r.get(1)?,
            password_hash: r.get(2)?,
            role: r.get(3)?,
            disabled: r.get::<_, i64>(4)? != 0,
            created_at: r.get(5)?,
        })
    }

    pub fn user_by_email(&self, email: &str) -> Result<Option<User>> {
        Ok(self
            .c()
            .query_row("SELECT id,email,password_hash,role,disabled,created_at FROM users WHERE email=?1", [email], Self::row_user)
            .optional()?)
    }

    pub fn user_by_id(&self, id: &str) -> Result<Option<User>> {
        Ok(self
            .c()
            .query_row("SELECT id,email,password_hash,role,disabled,created_at FROM users WHERE id=?1", [id], Self::row_user)
            .optional()?)
    }

    pub fn list_users(&self) -> Result<Vec<User>> {
        let c = self.c();
        let mut st = c.prepare("SELECT id,email,password_hash,role,disabled,created_at FROM users ORDER BY created_at")?;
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
        Ok(self.c().execute("DELETE FROM executions WHERE started_at < ?1", [older_than])?)
    }

    /// Executions left in 'running' state by a crash/restart.
    pub fn mark_orphaned_executions(&self) -> Result<usize> {
        Ok(self.c().execute(
            "UPDATE executions SET status='error', error='server restarted during execution', finished_at=?1 WHERE status='running'",
            [now()],
        )?)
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

    pub fn delete_setting(&self, key: &str) -> Result<()> {
        self.c().execute("DELETE FROM settings WHERE key=?1", [key])?;
        Ok(())
    }

    // ------------------------------------------------------------ audit

    pub fn audit(&self, actor: &str, action: &str, target: &str, detail: &str, ip: Option<&str>) -> Result<()> {
        self.c().execute(
            "INSERT INTO audit_log (ts,actor,action,target,detail,ip) VALUES (?1,?2,?3,?4,?5,?6)",
            params![now(), actor, action, target, detail, ip],
        )?;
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
