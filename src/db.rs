//! Persistence: embedded SQLite by default, or PostgreSQL when `N8R_DATABASE_URL`
//! is set (lets workers on several servers share one queue). Queries are written
//! once against `store::Conn`; the few dialect differences are branched inline.

use std::path::Path;
use std::sync::Mutex;

use anyhow::{anyhow, bail, Result};
use rusqlite::{params, Connection};
use serde_json::{json, Value};

use crate::models::Workflow;
use crate::p;
use crate::store::{Backend, Conn, Row, P, V};

const WF_COLS: &str = "id,name,active,nodes,connections,created_at,updated_at,settings";
/// Advisory lock ids (arbitrary constants).
const SCHEMA_LOCK: i64 = 0x6e38_7200;
const AUDIT_LOCK: i64 = 0x6e38_7201;

pub struct Db {
    b: Backend,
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

const PG_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    email TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin','member')),
    disabled BIGINT NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    auth_source TEXT NOT NULL DEFAULT 'local',
    mfa_enabled BIGINT NOT NULL DEFAULT 0,
    totp_secret TEXT,
    totp_last_step BIGINT NOT NULL DEFAULT 0,
    recovery_codes TEXT NOT NULL DEFAULT '[]'
);
CREATE UNIQUE INDEX IF NOT EXISTS users_email_lower ON users (lower(email));
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS workflows (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    active BIGINT NOT NULL DEFAULT 0,
    nodes TEXT NOT NULL,
    connections TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    settings TEXT NOT NULL DEFAULT '{}'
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
    nonce BYTEA NOT NULL,
    ciphertext BYTEA NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_log (
    id BIGSERIAL PRIMARY KEY,
    ts TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    detail TEXT NOT NULL,
    ip TEXT,
    hash TEXT
);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts);
CREATE TABLE IF NOT EXISTS jobs (
    id TEXT PRIMARY KEY,
    workflow_id TEXT NOT NULL,
    workflow TEXT NOT NULL,
    mode TEXT NOT NULL,
    start_node TEXT,
    payload TEXT,
    snapshot TEXT,
    result TEXT,
    actor TEXT NOT NULL,
    status TEXT NOT NULL,
    attempts BIGINT NOT NULL DEFAULT 0,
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
    pid BIGINT NOT NULL,
    mode TEXT NOT NULL,
    started_at TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    running BIGINT NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS workflow_shares (
    workflow_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('owner','editor','viewer')),
    PRIMARY KEY (workflow_id, user_id)
);
CREATE TABLE IF NOT EXISTS credential_shares (
    credential_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('owner','user')),
    PRIMARY KEY (credential_id, user_id)
);
CREATE TABLE IF NOT EXISTS workflow_versions (
    workflow_id TEXT NOT NULL,
    version BIGINT NOT NULL,
    name TEXT NOT NULL,
    nodes TEXT NOT NULL,
    connections TEXT NOT NULL,
    settings TEXT NOT NULL,
    author TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    PRIMARY KEY (workflow_id, version)
);
CREATE TABLE IF NOT EXISTS node_stats (
    execution_id TEXT NOT NULL,
    workflow_id TEXT NOT NULL,
    node_name TEXT NOT NULL,
    node_type TEXT NOT NULL,
    duration_ms BIGINT NOT NULL,
    items_out BIGINT NOT NULL,
    failed BIGINT NOT NULL,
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
CREATE OR REPLACE FUNCTION n8r_audit_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'audit_log is append-only'; END $$;
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'audit_no_change' AND tgrelid = 'audit_log'::regclass) THEN
    CREATE TRIGGER audit_no_change BEFORE UPDATE OR DELETE ON audit_log FOR EACH ROW EXECUTE FUNCTION n8r_audit_append_only();
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'audit_no_truncate' AND tgrelid = 'audit_log'::regclass) THEN
    CREATE TRIGGER audit_no_truncate BEFORE TRUNCATE ON audit_log FOR EACH STATEMENT EXECUTE FUNCTION n8r_audit_append_only();
  END IF;
END $$;
"#;

/// Tables copied by `migrate-to-postgres`, with their columns.
const COPY_TABLES: &[(&str, &str)] = &[
    ("users", "id,email,password_hash,role,disabled,created_at,auth_source,mfa_enabled,totp_secret,totp_last_step,recovery_codes"),
    ("sessions", "token_hash,user_id,created_at,expires_at"),
    ("workflows", "id,name,active,nodes,connections,created_at,updated_at,settings"),
    ("executions", "id,workflow_id,workflow_name,mode,status,started_at,finished_at,data,error"),
    ("credentials", "id,name,type,nonce,ciphertext,created_at,updated_at"),
    ("audit_log", "id,ts,actor,action,target,detail,ip,hash"),
    ("jobs", "id,workflow_id,workflow,mode,start_node,payload,snapshot,result,actor,status,attempts,run_after,locked_by,locked_until,execution_id,created_at,finished_at"),
    ("workflow_shares", "workflow_id,user_id,role"),
    ("credential_shares", "credential_id,user_id,role"),
    ("workflow_versions", "workflow_id,version,name,nodes,connections,settings,author,note,created_at"),
    ("node_stats", "execution_id,workflow_id,node_name,node_type,duration_ms,items_out,failed,started_at"),
    ("pins", "workflow_id,node_id,data,updated_at"),
    ("variables", "key,value,description,updated_at"),
    ("settings", "key,value,updated_at"),
];

impl Db {
    pub fn open(path: &Path) -> Result<Self> {
        Self::init_sqlite(Connection::open(path)?)
    }

    pub fn open_in_memory() -> Result<Self> {
        Self::init_sqlite(Connection::open_in_memory()?)
    }

    fn init_sqlite(conn: Connection) -> Result<Self> {
        conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000;")?;
        conn.execute_batch(SCHEMA)?;
        migrate(&conn)?;
        Ok(Db { b: Backend::Sqlite(Mutex::new(conn)) })
    }

    /// PostgreSQL storage (`N8R_DATABASE_URL`). Creates the tables on first use.
    pub fn open_postgres(url: &str) -> Result<Self> {
        let db = Db { b: Backend::Postgres { url: url.to_string(), client: Mutex::new(Default::default()) } };
        db.b.run(|c| {
            // one process at a time creates the schema
            c.batch(&format!("SET client_min_messages = warning; BEGIN; SELECT pg_advisory_xact_lock({SCHEMA_LOCK}); {PG_SCHEMA}; COMMIT; RESET client_min_messages;"))
        })?;
        Ok(db)
    }

    pub fn backend_name(&self) -> &'static str {
        if self.b.is_pg() { "PostgreSQL" } else { "SQLite" }
    }

    /// Copies everything from a SQLite database into this (empty) PostgreSQL database
    /// in one transaction. Returns (table, rows) counts.
    pub fn import_from(&self, src: &Db) -> Result<Vec<(String, usize)>> {
        if !self.b.is_pg() || src.b.is_pg() {
            bail!("import goes from SQLite into PostgreSQL");
        }
        let existing: i64 = self.b.run(|c| Ok(c.row("SELECT (SELECT COUNT(*) FROM users) + (SELECT COUNT(*) FROM workflows) + (SELECT COUNT(*) FROM credentials)", p![])?.map(|r| r.i(0)).transpose()?.unwrap_or(0)))?;
        if existing > 0 {
            bail!("the PostgreSQL database already has n8r users, workflows or credentials — import only into an empty database");
        }
        let mut counts = vec![];
        let mut data = vec![];
        for (table, cols) in COPY_TABLES {
            let rows = src.b.run(|c| c.rows(&format!("SELECT {cols} FROM {table}"), p![]))?;
            data.push((*table, *cols, rows));
        }
        self.b.tx(|c| {
            c.batch("DELETE FROM sessions; DELETE FROM jobs; DELETE FROM settings;")?;
            for (table, cols, rows) in &data {
                let n = cols.split(',').count();
                let ph: Vec<String> = (1..=n).map(|i| format!("?{i}")).collect();
                let sql = format!("INSERT INTO {table} ({cols}) VALUES ({})", ph.join(","));
                for r in rows {
                    let params: Vec<P> = r.0.iter().cloned().map(V::into_p).collect();
                    c.exec(&sql, &params)?;
                }
                counts.push((table.to_string(), rows.len()));
            }
            c.batch("SELECT setval(pg_get_serial_sequence('audit_log','id'), GREATEST((SELECT COALESCE(MAX(id), 0) FROM audit_log), 1))")?;
            Ok(())
        })?;
        Ok(counts)
    }

    fn run<T>(&self, f: impl FnOnce(&mut dyn Conn) -> Result<T>) -> Result<T> {
        self.b.run(f)
    }

    fn exec(&self, sql: &str, params: &[P]) -> Result<u64> {
        self.b.run(|c| c.exec(sql, params))
    }

    fn rows(&self, sql: &str, params: &[P]) -> Result<Vec<Row>> {
        self.b.run(|c| c.rows(sql, params))
    }

    fn row(&self, sql: &str, params: &[P]) -> Result<Option<Row>> {
        self.b.run(|c| c.row(sql, params))
    }

    fn count(&self, sql: &str, params: &[P]) -> Result<i64> {
        Ok(self.row(sql, params)?.map(|r| r.i(0)).transpose()?.unwrap_or(0))
    }

    // ------------------------------------------------------------ users

    pub fn user_count(&self) -> Result<i64> {
        self.count("SELECT COUNT(*) FROM users", p![])
    }

    pub fn create_user(&self, email: &str, password_hash: &str, role: &str) -> Result<User> {
        let id = uuid::Uuid::new_v4().to_string();
        let created = now();
        self.exec("INSERT INTO users (id,email,password_hash,role,created_at) VALUES (?1,?2,?3,?4,?5)", p![&id, email, password_hash, role, &created])
            .map_err(|e| anyhow!("could not create user: {e}"))?;
        Ok(User { id, email: email.into(), role: role.into(), disabled: false, created_at: created, password_hash: password_hash.into(), auth_source: "local".into(), mfa_enabled: false })
    }

    fn row_user(r: &Row) -> Result<User> {
        Ok(User {
            id: r.s(0)?,
            email: r.s(1)?,
            password_hash: r.s(2)?,
            role: r.s(3)?,
            disabled: r.b(4)?,
            created_at: r.s(5)?,
            auth_source: r.s(6)?,
            mfa_enabled: r.b(7)?,
        })
    }

    pub fn user_by_email(&self, email: &str) -> Result<Option<User>> {
        self.row(&format!("SELECT {USER_COLS} FROM users WHERE lower(email)=lower(?1)"), p![email])?.as_ref().map(Self::row_user).transpose()
    }

    pub fn user_by_id(&self, id: &str) -> Result<Option<User>> {
        self.row(&format!("SELECT {USER_COLS} FROM users WHERE id=?1"), p![id])?.as_ref().map(Self::row_user).transpose()
    }

    pub fn list_users(&self) -> Result<Vec<User>> {
        self.rows(&format!("SELECT {USER_COLS} FROM users ORDER BY created_at"), p![])?.iter().map(Self::row_user).collect()
    }

    pub fn set_user_disabled(&self, id: &str, disabled: bool) -> Result<()> {
        self.b.tx(|c| {
            c.exec("UPDATE users SET disabled=?2 WHERE id=?1", p![id, disabled])?;
            if disabled {
                c.exec("DELETE FROM sessions WHERE user_id=?1", p![id])?;
            }
            Ok(())
        })
    }

    pub fn set_role(&self, id: &str, role: &str) -> Result<()> {
        self.exec("UPDATE users SET role=?2 WHERE id=?1", p![id, role])?;
        Ok(())
    }

    pub fn set_auth_source(&self, id: &str, source: &str) -> Result<()> {
        self.exec("UPDATE users SET auth_source=?2 WHERE id=?1", p![id, source])?;
        Ok(())
    }

    // ------------------------------------------------------------ MFA (secret sealed by the caller)

    pub fn set_totp_pending(&self, id: &str, sealed: &str) -> Result<()> {
        self.exec("UPDATE users SET totp_secret=?2, mfa_enabled=0, totp_last_step=0 WHERE id=?1", p![id, sealed])?;
        Ok(())
    }

    pub fn enable_mfa(&self, id: &str, recovery_hashes: &[String]) -> Result<()> {
        self.exec("UPDATE users SET mfa_enabled=1, recovery_codes=?2 WHERE id=?1", p![id, serde_json::to_string(recovery_hashes)?])?;
        Ok(())
    }

    pub fn disable_mfa(&self, id: &str) -> Result<()> {
        self.exec("UPDATE users SET mfa_enabled=0, totp_secret=NULL, totp_last_step=0, recovery_codes='[]' WHERE id=?1", p![id])?;
        Ok(())
    }

    /// (sealed secret, last used time step, recovery code hashes)
    pub fn mfa_state(&self, id: &str) -> Result<Option<(Option<String>, i64, Vec<String>)>> {
        let r = self.row("SELECT totp_secret, totp_last_step, recovery_codes FROM users WHERE id=?1", p![id])?;
        r.map(|r| Ok((r.os(0)?, r.i(1)?, serde_json::from_str(&r.s(2)?).unwrap_or_default()))).transpose()
    }

    pub fn set_totp_last_step(&self, id: &str, step: i64) -> Result<()> {
        self.exec("UPDATE users SET totp_last_step=?2 WHERE id=?1", p![id, step])?;
        Ok(())
    }

    pub fn set_recovery_codes(&self, id: &str, hashes: &[String]) -> Result<()> {
        self.exec("UPDATE users SET recovery_codes=?2 WHERE id=?1", p![id, serde_json::to_string(hashes)?])?;
        Ok(())
    }

    pub fn set_password(&self, id: &str, hash: &str) -> Result<()> {
        self.b.tx(|c| {
            c.exec("UPDATE users SET password_hash=?2 WHERE id=?1", p![id, hash])?;
            c.exec("DELETE FROM sessions WHERE user_id=?1", p![id])?;
            Ok(())
        })
    }

    // ------------------------------------------------------------ sessions

    pub fn create_session(&self, token_hash: &str, user_id: &str, expires_at: &str) -> Result<()> {
        self.exec("INSERT INTO sessions (token_hash,user_id,created_at,expires_at) VALUES (?1,?2,?3,?4)", p![token_hash, user_id, now(), expires_at])?;
        Ok(())
    }

    pub fn session_user(&self, token_hash: &str) -> Result<Option<User>> {
        let uid = self.row("SELECT user_id FROM sessions WHERE token_hash=?1 AND expires_at > ?2", p![token_hash, now()])?;
        match uid {
            Some(r) => Ok(self.user_by_id(&r.s(0)?)?.filter(|u| !u.disabled)),
            None => Ok(None),
        }
    }

    pub fn delete_session(&self, token_hash: &str) -> Result<()> {
        self.exec("DELETE FROM sessions WHERE token_hash=?1", p![token_hash])?;
        Ok(())
    }

    pub fn purge_expired_sessions(&self) -> Result<()> {
        self.exec("DELETE FROM sessions WHERE expires_at <= ?1", p![now()])?;
        Ok(())
    }

    // ------------------------------------------------------------ workflows

    fn to_wf(r: &Row) -> Result<Workflow> {
        Ok(Workflow {
            id: r.s(0)?,
            name: r.s(1)?,
            active: r.b(2)?,
            nodes: serde_json::from_str(&r.s(3)?)?,
            connections: serde_json::from_str(&r.s(4)?)?,
            created_at: r.s(5)?,
            updated_at: r.s(6)?,
            settings: serde_json::from_str(&r.s(7)?).unwrap_or_default(),
        })
    }

    pub fn list_workflows(&self) -> Result<Vec<Workflow>> {
        self.rows(&format!("SELECT {WF_COLS} FROM workflows ORDER BY updated_at DESC"), p![])?.iter().map(Self::to_wf).collect()
    }

    pub fn get_workflow(&self, id: &str) -> Result<Option<Workflow>> {
        self.row(&format!("SELECT {WF_COLS} FROM workflows WHERE id=?1"), p![id])?.as_ref().map(Self::to_wf).transpose()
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
        self.exec(
            "INSERT INTO workflows (id,name,active,nodes,connections,created_at,updated_at,settings) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)
             ON CONFLICT(id) DO UPDATE SET name=excluded.name, active=excluded.active, nodes=excluded.nodes,
             connections=excluded.connections, updated_at=excluded.updated_at, settings=excluded.settings",
            p![
                &wf.id,
                &wf.name,
                wf.active,
                serde_json::to_string(&wf.nodes)?,
                serde_json::to_string(&wf.connections)?,
                &wf.created_at,
                &wf.updated_at,
                serde_json::to_string(&wf.settings)?
            ],
        )?;
        Ok(())
    }

    pub fn delete_workflow(&self, id: &str) -> Result<bool> {
        Ok(self.exec("DELETE FROM workflows WHERE id=?1", p![id])? > 0)
    }

    // ------------------------------------------------------------ executions

    pub fn insert_execution_start(&self, id: &str, wf_id: &str, wf_name: &str, mode: &str) -> Result<()> {
        self.exec("INSERT INTO executions (id,workflow_id,workflow_name,mode,status,started_at) VALUES (?1,?2,?3,?4,'running',?5)", p![id, wf_id, wf_name, mode, now()])?;
        Ok(())
    }

    pub fn finish_execution(&self, id: &str, status: &str, data: Option<&str>, error: Option<&str>) -> Result<()> {
        self.exec("UPDATE executions SET status=?2, finished_at=?3, data=?4, error=?5 WHERE id=?1", p![id, status, now(), data, error])?;
        Ok(())
    }

    fn exec_meta(r: &Row) -> Result<Value> {
        Ok(json!({
            "id": r.s(0)?, "workflowId": r.s(1)?, "workflowName": r.s(2)?, "mode": r.s(3)?, "status": r.s(4)?,
            "startedAt": r.s(5)?, "finishedAt": r.os(6)?, "error": r.os(7)?,
        }))
    }

    pub fn list_executions(&self, workflow_id: Option<&str>, limit: i64) -> Result<Vec<Value>> {
        self.rows(
            "SELECT id,workflow_id,workflow_name,mode,status,started_at,finished_at,error, CASE WHEN data IS NULL THEN 0 ELSE 1 END
             FROM executions WHERE (CAST(?1 AS TEXT) IS NULL OR workflow_id=?1) ORDER BY started_at DESC LIMIT ?2",
            p![workflow_id, limit],
        )?
        .iter()
        .map(|r| {
            let mut v = Self::exec_meta(r)?;
            v["hasData"] = json!(r.b(8)?);
            Ok(v)
        })
        .collect()
    }

    /// Returns execution metadata plus the raw (encrypted) node-run payload.
    pub fn get_execution(&self, id: &str) -> Result<Option<(Value, Option<String>)>> {
        self.row("SELECT id,workflow_id,workflow_name,mode,status,started_at,finished_at,error,data FROM executions WHERE id=?1", p![id])?
            .map(|r| Ok((Self::exec_meta(&r)?, r.os(8)?)))
            .transpose()
    }

    pub fn delete_execution(&self, id: &str) -> Result<bool> {
        Ok(self.exec("DELETE FROM executions WHERE id=?1", p![id])? > 0)
    }

    pub fn prune_executions(&self, older_than: &str) -> Result<usize> {
        self.b.tx(|c| {
            c.exec("DELETE FROM node_stats WHERE started_at < ?1", p![older_than])?;
            Ok(c.exec("DELETE FROM executions WHERE started_at < ?1", p![older_than])? as usize)
        })
    }

    pub fn insert_node_stats(&self, execution_id: &str, workflow_id: &str, rows: &[(String, String, i64, i64, bool, String)]) -> Result<()> {
        self.b.tx(|c| {
            for (name, ntype, ms, items, failed, started) in rows {
                c.exec(
                    "INSERT INTO node_stats (execution_id,workflow_id,node_name,node_type,duration_ms,items_out,failed,started_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
                    p![execution_id, workflow_id, name, ntype, *ms, *items, *failed, started],
                )?;
            }
            Ok(())
        })
    }

    /// Dashboard numbers for executions started after `since` (RFC 3339).
    pub fn stats(&self, since: &str) -> Result<Value> {
        self.run(|c| {
            let t = c
                .row(
                    "SELECT COUNT(*), CAST(COALESCE(SUM(CASE WHEN status='success' THEN 1 ELSE 0 END),0) AS BIGINT),
                            CAST(COALESCE(SUM(CASE WHEN status='error' THEN 1 ELSE 0 END),0) AS BIGINT),
                            CAST(COALESCE(SUM(CASE WHEN status='running' THEN 1 ELSE 0 END),0) AS BIGINT)
                     FROM executions WHERE started_at >= ?1",
                    p![since],
                )?
                .ok_or_else(|| anyhow!("no stats row"))?;
            let (total, ok, err, running) = (t.i(0)?, t.i(1)?, t.i(2)?, t.i(3)?);
            let dur = if c.is_pg() {
                "EXTRACT(EPOCH FROM (CAST(finished_at AS timestamptz) - CAST(started_at AS timestamptz))) * 1000.0"
            } else {
                "(julianday(finished_at) - julianday(started_at)) * 86400000.0"
            };
            let avg_ms = c
                .row(&format!("SELECT CAST(AVG({dur}) AS DOUBLE PRECISION) FROM executions WHERE started_at >= ?1 AND finished_at IS NOT NULL"), p![since])?
                .map(|r| r.of(0))
                .transpose()?
                .flatten();
            let by_hour = c
                .rows(
                    "SELECT substr(started_at,1,13) h, CAST(SUM(CASE WHEN status='success' THEN 1 ELSE 0 END) AS BIGINT), CAST(SUM(CASE WHEN status='error' THEN 1 ELSE 0 END) AS BIGINT)
                     FROM executions WHERE started_at >= ?1 GROUP BY substr(started_at,1,13) ORDER BY 1",
                    p![since],
                )?
                .iter()
                .map(|r| Ok(json!({ "hour": format!("{}:00:00Z", r.s(0)?), "success": r.i(1)?, "error": r.i(2)? })))
                .collect::<Result<Vec<_>>>()?;
            let failing = c
                .rows(
                    "SELECT e.workflow_id, MAX(e.workflow_name), COUNT(*), MAX(e.started_at),
                            (SELECT error FROM executions x WHERE x.workflow_id=e.workflow_id AND x.status='error' ORDER BY started_at DESC LIMIT 1)
                     FROM executions e WHERE e.started_at >= ?1 AND e.status='error' GROUP BY e.workflow_id ORDER BY 3 DESC LIMIT 10",
                    p![since],
                )?
                .iter()
                .map(|r| Ok(json!({ "workflowId": r.s(0)?, "workflowName": r.s(1)?, "errors": r.i(2)?, "lastAt": r.s(3)?, "lastError": r.os(4)? })))
                .collect::<Result<Vec<_>>>()?;
            let slowest = c
                .rows(
                    "SELECT s.workflow_id, COALESCE(MAX(w.name), s.workflow_id), s.node_name, MAX(s.node_type), COUNT(*),
                            CAST(AVG(s.duration_ms) AS DOUBLE PRECISION), MAX(s.duration_ms), CAST(SUM(s.failed) AS BIGINT)
                     FROM node_stats s LEFT JOIN workflows w ON w.id = s.workflow_id
                     WHERE s.started_at >= ?1 GROUP BY s.workflow_id, s.node_name ORDER BY 6 DESC LIMIT 10",
                    p![since],
                )?
                .iter()
                .map(|r| {
                    Ok(json!({ "workflowId": r.s(0)?, "workflowName": r.s(1)?, "node": r.s(2)?, "type": r.s(3)?, "runs": r.i(4)?,
                               "avgMs": r.of(5)?.unwrap_or(0.0).round(), "maxMs": r.i(6)?, "failures": r.i(7)? }))
                })
                .collect::<Result<Vec<_>>>()?;
            let by_mode = c
                .rows("SELECT mode, COUNT(*) FROM executions WHERE started_at >= ?1 GROUP BY mode ORDER BY 2 DESC", p![since])?
                .iter()
                .map(|r| Ok(json!({ "mode": r.s(0)?, "count": r.i(1)? })))
                .collect::<Result<Vec<_>>>()?;
            Ok(json!({
                "totals": { "total": total, "success": ok, "error": err, "running": running,
                            "failureRate": if total > 0 { err as f64 / total as f64 } else { 0.0 }, "avgMs": avg_ms.map(|v| v.round()) },
                "byHour": by_hour, "topFailing": failing, "slowestNodes": slowest, "byMode": by_mode,
            }))
        })
    }

    pub fn count_running(&self) -> Result<i64> {
        self.count("SELECT COUNT(*) FROM executions WHERE status='running'", p![])
    }

    // ------------------------------------------------------------ versions

    /// Stores a snapshot when the definition differs from the latest version. Returns the version number.
    pub fn add_version(&self, wf: &Workflow, author: &str, note: &str) -> Result<i64> {
        let nodes = serde_json::to_string(&wf.nodes)?;
        let conns = serde_json::to_string(&wf.connections)?;
        let settings = serde_json::to_string(&wf.settings)?;
        self.b.tx(|c| {
            let last = c.row(
                "SELECT version, name, nodes, connections, settings FROM workflow_versions WHERE workflow_id=?1 ORDER BY version DESC LIMIT 1",
                p![&wf.id],
            )?;
            if let Some(r) = &last {
                if r.s(1)? == wf.name && r.s(2)? == nodes && r.s(3)? == conns && r.s(4)? == settings {
                    return r.i(0);
                }
            }
            let v = last.map(|l| l.i(0)).transpose()?.unwrap_or(0) + 1;
            c.exec(
                "INSERT INTO workflow_versions (workflow_id,version,name,nodes,connections,settings,author,note,created_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                p![&wf.id, v, &wf.name, &nodes, &conns, &settings, author, note, now()],
            )?;
            // keep the newest 200
            c.exec("DELETE FROM workflow_versions WHERE workflow_id=?1 AND version <= ?2", p![&wf.id, v - 200])?;
            Ok(v)
        })
    }

    pub fn list_versions(&self, wf_id: &str) -> Result<Vec<Value>> {
        self.run(|c| {
            let len = if c.is_pg() { "json_array_length(CAST(nodes AS json))" } else { "json_array_length(nodes)" };
            c.rows(&format!("SELECT version, name, author, note, created_at, {len} FROM workflow_versions WHERE workflow_id=?1 ORDER BY version DESC"), p![wf_id])?
                .iter()
                .map(|r| Ok(json!({ "version": r.i(0)?, "name": r.s(1)?, "author": r.s(2)?, "note": r.s(3)?, "createdAt": r.s(4)?, "nodeCount": r.i(5)? })))
                .collect()
        })
    }

    pub fn get_version(&self, wf_id: &str, version: i64) -> Result<Option<Value>> {
        let r = self.row(
            "SELECT version, name, nodes, connections, settings, author, note, created_at FROM workflow_versions WHERE workflow_id=?1 AND version=?2",
            p![wf_id, version],
        )?;
        r.map(|r| {
            Ok(json!({
                "version": r.i(0)?, "name": r.s(1)?, "nodes": serde_json::from_str::<Value>(&r.s(2)?)?, "connections": serde_json::from_str::<Value>(&r.s(3)?)?,
                "settings": serde_json::from_str::<Value>(&r.s(4)?).unwrap_or(json!({})), "author": r.s(5)?, "note": r.s(6)?, "createdAt": r.s(7)?,
            }))
        })
        .transpose()
    }

    pub fn delete_shares_for(&self, table: &str, col: &str, id: &str) -> Result<()> {
        self.exec(&format!("DELETE FROM {table} WHERE {col}=?1"), p![id])?;
        Ok(())
    }

    pub fn delete_versions_for(&self, wf_id: &str) -> Result<()> {
        self.exec("DELETE FROM workflow_versions WHERE workflow_id=?1", p![wf_id])?;
        Ok(())
    }

    /// Executions left in 'running' state by a crash/restart — except ones a live
    /// worker process still holds a lease on.
    pub fn mark_orphaned_executions(&self) -> Result<usize> {
        Ok(self.exec(
            "UPDATE executions SET status='error', error='server restarted during execution', finished_at=?1
             WHERE status='running' AND id NOT IN (SELECT execution_id FROM jobs WHERE status='running' AND locked_until > ?1 AND execution_id IS NOT NULL)",
            p![now()],
        )? as usize)
    }

    pub fn set_execution_status(&self, id: &str, status: &str) -> Result<()> {
        self.exec("UPDATE executions SET status=?2 WHERE id=?1", p![id, status])?;
        Ok(())
    }

    // ------------------------------------------------------------ job queue

    #[allow(clippy::too_many_arguments)]
    pub fn enqueue_job(&self, id: &str, wf_id: &str, workflow: &str, mode: &str, start_node: Option<&str>, payload: Option<&str>, actor: &str, run_after: &str) -> Result<()> {
        self.exec(
            "INSERT INTO jobs (id,workflow_id,workflow,mode,start_node,payload,actor,status,run_after,created_at) VALUES (?1,?2,?3,?4,?5,?6,?7,'queued',?8,?9)",
            p![id, wf_id, workflow, mode, start_node, payload, actor, run_after, now()],
        )?;
        Ok(())
    }

    /// Atomically claims the next ready job (queued, or waiting and due). Safe across
    /// processes — and across servers on PostgreSQL (SKIP LOCKED).
    pub fn claim_job(&self, worker: &str, lease_secs: i64) -> Result<Option<Value>> {
        let ts = now();
        let until = (chrono::Utc::now() + chrono::Duration::seconds(lease_secs)).to_rfc3339();
        self.run(|c| {
            let lock = if c.is_pg() { " FOR UPDATE SKIP LOCKED" } else { "" };
            let r = c.row(
                &format!(
                    "UPDATE jobs SET status='running', locked_by=?1, locked_until=?2, attempts=attempts+1
                     WHERE id = (SELECT id FROM jobs WHERE status IN ('queued','waiting') AND run_after <= ?3 ORDER BY run_after LIMIT 1{lock})
                       AND status IN ('queued','waiting')
                     RETURNING id, workflow_id, workflow, mode, start_node, payload, snapshot, actor, execution_id"
                ),
                p![worker, &until, &ts],
            )?;
            r.map(|r| {
                Ok(json!({ "id": r.s(0)?, "workflowId": r.s(1)?, "workflow": r.s(2)?, "mode": r.s(3)?, "startNode": r.os(4)?,
                           "payload": r.os(5)?, "snapshot": r.os(6)?, "actor": r.s(7)?, "executionId": r.os(8)? }))
            })
            .transpose()
        })
    }

    pub fn renew_job(&self, id: &str, lease_secs: i64) -> Result<()> {
        let until = (chrono::Utc::now() + chrono::Duration::seconds(lease_secs)).to_rfc3339();
        self.exec("UPDATE jobs SET locked_until=?2 WHERE id=?1 AND status='running'", p![id, until])?;
        Ok(())
    }

    pub fn set_job_execution(&self, id: &str, execution_id: &str) -> Result<()> {
        self.exec("UPDATE jobs SET execution_id=?2 WHERE id=?1", p![id, execution_id])?;
        Ok(())
    }

    pub fn pause_job(&self, id: &str, run_after: &str, snapshot: &str) -> Result<()> {
        self.exec(
            "UPDATE jobs SET status='waiting', run_after=?2, snapshot=?3, locked_by=NULL, locked_until=NULL, attempts=0 WHERE id=?1",
            p![id, run_after, snapshot],
        )?;
        Ok(())
    }

    pub fn finish_job(&self, id: &str, status: &str, result: Option<&str>) -> Result<()> {
        self.exec(
            "UPDATE jobs SET status=?2, result=?3, snapshot=NULL, payload=NULL, locked_by=NULL, locked_until=NULL, finished_at=?4 WHERE id=?1",
            p![id, status, result, now()],
        )?;
        Ok(())
    }

    /// (status, sealed result, execution id)
    pub fn job_state(&self, id: &str) -> Result<Option<(String, Option<String>, Option<String>)>> {
        self.row("SELECT status, result, execution_id FROM jobs WHERE id=?1", p![id])?.map(|r| Ok((r.s(0)?, r.os(1)?, r.os(2)?))).transpose()
    }

    /// Jobs whose worker vanished (lease expired): mark failed, never re-run
    /// automatically (side effects may already have happened). Returns execution ids.
    pub fn reap_stale_jobs(&self) -> Result<Vec<String>> {
        let ts = now();
        let old = (chrono::Utc::now() - chrono::Duration::days(2)).to_rfc3339();
        self.b.tx(|c| {
            let rows = c.rows("SELECT id, execution_id FROM jobs WHERE status='running' AND locked_until < ?1", p![&ts])?;
            let mut execs = vec![];
            for r in rows {
                let (id, exec) = (r.s(0)?, r.os(1)?);
                c.exec("UPDATE jobs SET status='failed', finished_at=?2, locked_by=NULL, snapshot=NULL, payload=NULL WHERE id=?1 AND status='running'", p![&id, &ts])?;
                if let Some(e) = exec {
                    c.exec(
                        "UPDATE executions SET status='error', error='the worker running this execution stopped', finished_at=?2 WHERE id=?1 AND status IN ('running','waiting')",
                        p![&e, &ts],
                    )?;
                    execs.push(e);
                }
            }
            // finished jobs aren't needed for long
            c.exec("DELETE FROM jobs WHERE status IN ('done','failed') AND finished_at < ?1", p![&old])?;
            Ok(execs)
        })
    }

    pub fn queue_stats(&self) -> Result<Value> {
        let since = (chrono::Utc::now() - chrono::Duration::seconds(60)).to_rfc3339();
        self.run(|c| {
            let mut count = |status: &str| -> Result<i64> { Ok(c.row("SELECT COUNT(*) FROM jobs WHERE status=?1", p![status])?.map(|r| r.i(0)).transpose()?.unwrap_or(0)) };
            let (queued, running, waiting) = (count("queued")?, count("running")?, count("waiting")?);
            let next_wait = c.row("SELECT MIN(run_after) FROM jobs WHERE status='waiting'", p![])?.map(|r| r.os(0)).transpose()?.flatten();
            let workers = c
                .rows("SELECT id, host, pid, mode, started_at, last_seen, running FROM workers WHERE last_seen >= ?1 ORDER BY started_at", p![since])?
                .iter()
                .map(|r| {
                    Ok(json!({ "id": r.s(0)?, "host": r.s(1)?, "pid": r.i(2)?, "mode": r.s(3)?, "startedAt": r.s(4)?, "lastSeen": r.s(5)?, "running": r.i(6)? }))
                })
                .collect::<Result<Vec<_>>>()?;
            Ok(json!({ "queued": queued, "running": running, "waiting": waiting, "nextResume": next_wait, "workers": workers }))
        })
    }

    pub fn heartbeat(&self, id: &str, host: &str, pid: u32, mode: &str, started: &str, running: i64) -> Result<()> {
        let old = (chrono::Utc::now() - chrono::Duration::hours(1)).to_rfc3339();
        self.run(|c| {
            c.exec(
                "INSERT INTO workers (id,host,pid,mode,started_at,last_seen,running) VALUES (?1,?2,?3,?4,?5,?6,?7)
                 ON CONFLICT(id) DO UPDATE SET last_seen=excluded.last_seen, running=excluded.running",
                p![id, host, pid, mode, started, now(), running],
            )?;
            c.exec("DELETE FROM workers WHERE last_seen < ?1", p![old])?;
            Ok(())
        })
    }

    // ------------------------------------------------------------ credentials

    pub fn insert_credential(&self, id: &str, name: &str, ctype: &str, nonce: &[u8], ct: &[u8]) -> Result<()> {
        self.exec(
            "INSERT INTO credentials (id,name,type,nonce,ciphertext,created_at,updated_at) VALUES (?1,?2,?3,?4,?5,?6,?6)
             ON CONFLICT(id) DO UPDATE SET name=excluded.name, type=excluded.type, nonce=excluded.nonce,
             ciphertext=excluded.ciphertext, updated_at=excluded.updated_at",
            p![id, name, ctype, nonce, ct, now()],
        )?;
        Ok(())
    }

    pub fn list_credentials(&self) -> Result<Vec<Value>> {
        self.rows("SELECT id,name,type,created_at,updated_at FROM credentials ORDER BY name", p![])?
            .iter()
            .map(|r| Ok(json!({"id": r.s(0)?, "name": r.s(1)?, "type": r.s(2)?, "createdAt": r.s(3)?, "updatedAt": r.s(4)?})))
            .collect()
    }

    pub fn get_credential_raw(&self, id: &str) -> Result<Option<(String, String, Vec<u8>, Vec<u8>)>> {
        self.row("SELECT name,type,nonce,ciphertext FROM credentials WHERE id=?1", p![id])?.map(|r| Ok((r.s(0)?, r.s(1)?, r.blob(2)?, r.blob(3)?))).transpose()
    }

    pub fn delete_credential(&self, id: &str) -> Result<bool> {
        Ok(self.exec("DELETE FROM credentials WHERE id=?1", p![id])? > 0)
    }

    // ------------------------------------------------------------ pinned data (sealed by the caller)

    pub fn set_pin(&self, wf_id: &str, node_id: &str, sealed: &str) -> Result<()> {
        self.exec(
            "INSERT INTO pins (workflow_id,node_id,data,updated_at) VALUES (?1,?2,?3,?4)
             ON CONFLICT(workflow_id,node_id) DO UPDATE SET data=excluded.data, updated_at=excluded.updated_at",
            p![wf_id, node_id, sealed, now()],
        )?;
        Ok(())
    }

    pub fn delete_pin(&self, wf_id: &str, node_id: &str) -> Result<bool> {
        Ok(self.exec("DELETE FROM pins WHERE workflow_id=?1 AND node_id=?2", p![wf_id, node_id])? > 0)
    }

    pub fn list_pins(&self, wf_id: &str) -> Result<Vec<(String, String)>> {
        self.rows("SELECT node_id, data FROM pins WHERE workflow_id=?1", p![wf_id])?.iter().map(|r| Ok((r.s(0)?, r.s(1)?))).collect()
    }

    pub fn delete_pins_for(&self, wf_id: &str) -> Result<()> {
        self.exec("DELETE FROM pins WHERE workflow_id=?1", p![wf_id])?;
        Ok(())
    }

    // ------------------------------------------------------------ variables

    pub fn list_variables(&self) -> Result<Vec<(String, String, String, String)>> {
        self.rows("SELECT key, value, description, updated_at FROM variables ORDER BY key", p![])?.iter().map(|r| Ok((r.s(0)?, r.s(1)?, r.s(2)?, r.s(3)?))).collect()
    }

    pub fn set_variable(&self, key: &str, value: &str, description: &str) -> Result<()> {
        self.exec(
            "INSERT INTO variables (key,value,description,updated_at) VALUES (?1,?2,?3,?4)
             ON CONFLICT(key) DO UPDATE SET value=excluded.value, description=excluded.description, updated_at=excluded.updated_at",
            p![key, value, description, now()],
        )?;
        Ok(())
    }

    pub fn delete_variable(&self, key: &str) -> Result<bool> {
        Ok(self.exec("DELETE FROM variables WHERE key=?1", p![key])? > 0)
    }

    // ------------------------------------------------------------ settings

    pub fn get_setting(&self, key: &str) -> Result<Option<String>> {
        self.row("SELECT value FROM settings WHERE key=?1", p![key])?.map(|r| r.s(0)).transpose()
    }

    pub fn set_setting(&self, key: &str, value: &str) -> Result<()> {
        self.exec(
            "INSERT INTO settings (key,value,updated_at) VALUES (?1,?2,?3) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
            p![key, value, now()],
        )?;
        Ok(())
    }

    /// (key, value) of every setting whose key starts with `prefix`.
    pub fn settings_with_prefix(&self, prefix: &str) -> Result<Vec<(String, String)>> {
        self.rows("SELECT key, value FROM settings WHERE substr(key, 1, length(CAST(?1 AS TEXT))) = ?1 ORDER BY key", p![prefix])?
            .iter()
            .map(|r| Ok((r.s(0)?, r.s(1)?)))
            .collect()
    }

    pub fn delete_setting(&self, key: &str) -> Result<()> {
        self.exec("DELETE FROM settings WHERE key=?1", p![key])?;
        Ok(())
    }

    // ------------------------------------------------------------ audit

    /// Appends an audit row (hash-chained). Returns (id, ts, hash).
    pub fn audit(&self, actor: &str, action: &str, target: &str, detail: &str, ip: Option<&str>) -> Result<(i64, String, String)> {
        self.b.tx(|c| {
            if c.is_pg() {
                // several processes may write: serialise appends so the chain never forks
                c.exec("SELECT pg_advisory_xact_lock(?1)", p![AUDIT_LOCK])?;
            }
            let prev = c.row("SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1", p![])?.map(|r| r.os(0)).transpose()?.flatten().unwrap_or_default();
            let ts = now();
            let hash = audit_hash(&prev, &ts, actor, action, target, detail, ip);
            let id = c
                .row("INSERT INTO audit_log (ts,actor,action,target,detail,ip,hash) VALUES (?1,?2,?3,?4,?5,?6,?7) RETURNING id", p![&ts, actor, action, target, detail, ip, &hash])?
                .ok_or_else(|| anyhow!("audit insert returned no id"))?
                .i(0)?;
            Ok((id, ts, hash))
        })
    }

    /// Recomputes the hash chain. Returns (rows checked, first broken id).
    pub fn verify_audit(&self) -> Result<(i64, Option<i64>)> {
        let rows = self.rows("SELECT id,ts,actor,action,target,detail,ip,hash FROM audit_log ORDER BY id", p![])?;
        let (mut prev, mut n) = (String::new(), 0i64);
        for r in rows {
            n += 1;
            let ip = r.os(6)?;
            let expect = audit_hash(&prev, &r.s(1)?, &r.s(2)?, &r.s(3)?, &r.s(4)?, &r.s(5)?, ip.as_deref());
            if r.os(7)?.as_deref() != Some(expect.as_str()) {
                return Ok((n, Some(r.i(0)?)));
            }
            prev = expect;
        }
        Ok((n, None))
    }

    fn audit_row(r: &Row) -> Result<Value> {
        Ok(json!({"id": r.i(0)?, "ts": r.s(1)?, "actor": r.s(2)?, "action": r.s(3)?, "target": r.s(4)?, "detail": r.s(5)?, "ip": r.os(6)?}))
    }

    /// Rows in id order between two timestamps (for export).
    pub fn audit_range(&self, from: &str, to: &str) -> Result<Vec<Value>> {
        self.rows("SELECT id,ts,actor,action,target,detail,ip,hash FROM audit_log WHERE ts >= ?1 AND ts <= ?2 ORDER BY id", p![from, to])?
            .iter()
            .map(|r| {
                let mut v = Self::audit_row(r)?;
                v["hash"] = json!(r.os(7)?);
                Ok(v)
            })
            .collect()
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
        let shares = self.list_shares(table, col, id)?;
        if shares.is_empty() {
            return Ok(Some(legacy.to_string()));
        }
        Ok(shares.iter().find(|(u, _)| u == user_id).or_else(|| shares.iter().find(|(u, _)| u == "*")).map(|(_, r)| r.clone()))
    }

    pub fn list_shares(&self, table: &str, col: &str, id: &str) -> Result<Vec<(String, String)>> {
        self.rows(&format!("SELECT user_id, role FROM {table} WHERE {col}=?1 ORDER BY role, user_id"), p![id])?.iter().map(|r| Ok((r.s(0)?, r.s(1)?))).collect()
    }

    pub fn set_shares(&self, table: &str, col: &str, id: &str, shares: &[(String, String)]) -> Result<()> {
        self.b.tx(|c| {
            c.exec(&format!("DELETE FROM {table} WHERE {col}=?1"), p![id])?;
            for (u, r) in shares {
                c.exec(&format!("INSERT INTO {table} ({col}, user_id, role) VALUES (?1,?2,?3)"), p![id, u, r])?;
            }
            Ok(())
        })
    }

    pub fn list_audit(&self, limit: i64, before_id: Option<i64>) -> Result<Vec<Value>> {
        self.rows("SELECT id,ts,actor,action,target,detail,ip FROM audit_log WHERE (CAST(?2 AS BIGINT) IS NULL OR id < ?2) ORDER BY id DESC LIMIT ?1", p![limit, before_id])?
            .iter()
            .map(Self::audit_row)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs the shared checks against SQLite, and against PostgreSQL when
    /// `N8R_TEST_DATABASE_URL` points at a scratch database.
    fn backends() -> Vec<Db> {
        let mut v = vec![Db::open_in_memory().unwrap()];
        if let Ok(url) = std::env::var("N8R_TEST_DATABASE_URL") {
            let db = Db::open_postgres(&url).unwrap();
            db.run(|c| {
                c.batch("DROP TRIGGER IF EXISTS audit_no_change ON audit_log; DROP TRIGGER IF EXISTS audit_no_truncate ON audit_log;")?;
                for (t, _) in COPY_TABLES {
                    c.batch(&format!("TRUNCATE {t} CASCADE"))?;
                }
                c.batch("TRUNCATE workers")
            })
            .unwrap();
            let db = Db::open_postgres(&url).unwrap(); // recreate the triggers
            v.push(db);
        }
        v
    }

    #[test]
    fn audit_chain_detects_tampering() {
        for db in backends() {
            for i in 0..5 {
                db.audit("a", "x", &i.to_string(), "d", None).unwrap();
            }
            let (n, broken) = db.verify_audit().unwrap();
            assert_eq!((n, broken), (5, None));
            let first: i64 = db.count("SELECT MIN(id) FROM audit_log", p![]).unwrap();
            let third = first + 2;
            assert!(db.exec("UPDATE audit_log SET detail='edited' WHERE id=?1", p![third]).is_err(), "append-only");
            assert!(db.exec("DELETE FROM audit_log WHERE id=?1", p![third]).is_err(), "append-only");
            // someone with raw database access bypasses the triggers
            let drop = if db.b.is_pg() { "DROP TRIGGER audit_no_change ON audit_log" } else { "DROP TRIGGER audit_no_update" };
            db.run(|c| c.batch(drop)).unwrap();
            db.exec("UPDATE audit_log SET detail='edited' WHERE id=?1", p![third]).unwrap();
            assert_eq!(db.verify_audit().unwrap().1, Some(third));
        }
    }

    #[test]
    fn sharing_roles() {
        for db in backends() {
            assert_eq!(db.workflow_role("w", "u1").unwrap().as_deref(), Some("editor"), "unshared legacy workflows stay open");
            db.set_shares("workflow_shares", "workflow_id", "w", &[("u1".into(), "owner".into())]).unwrap();
            assert_eq!(db.workflow_role("w", "u1").unwrap().as_deref(), Some("owner"));
            assert_eq!(db.workflow_role("w", "u2").unwrap(), None);
            db.set_shares("workflow_shares", "workflow_id", "w", &[("u1".into(), "owner".into()), ("*".into(), "viewer".into())]).unwrap();
            assert_eq!(db.workflow_role("w", "u2").unwrap().as_deref(), Some("viewer"));
            db.set_shares("credential_shares", "credential_id", "c", &[("u1".into(), "owner".into())]).unwrap();
            assert_eq!(db.credential_role("c", "u2").unwrap(), None);
        }
    }

    #[test]
    fn versions_dedupe_and_stats() {
        for db in backends() {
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
            db.finish_execution("e2", "success", Some("x"), None).unwrap();
            db.insert_node_stats("e2", &wf.id, &[("HTTP".into(), "httpRequest".into(), 120, 3, false, now())]).unwrap();
            let s = db.stats("2000-01-01T00:00:00Z").unwrap();
            assert_eq!(s["totals"]["total"], 2);
            assert_eq!(s["totals"]["failureRate"], 0.5);
            assert!(s["totals"]["avgMs"].is_number());
            assert_eq!(s["topFailing"][0]["lastError"], "boom");
            assert_eq!(s["slowestNodes"][0]["node"], "HTTP");
            assert_eq!(s["slowestNodes"][0]["avgMs"], 120.0);
            let list = db.list_executions(Some(&wf.id), 10).unwrap();
            assert_eq!(list.len(), 2);
            assert_eq!(list.iter().filter(|e| e["hasData"] == true).count(), 1);
            assert_eq!(db.list_executions(None, 1).unwrap().len(), 1);
        }
    }

    #[test]
    fn users_credentials_settings_and_jobs() {
        for db in backends() {
            let u = db.create_user("Ann@Example.org", "h", "admin").unwrap();
            assert!(db.create_user("ann@example.org", "h", "member").is_err(), "emails are unique ignoring case");
            assert_eq!(db.user_by_email("ANN@example.ORG").unwrap().unwrap().id, u.id);
            db.set_user_disabled(&u.id, true).unwrap();
            assert!(db.user_by_id(&u.id).unwrap().unwrap().disabled);
            db.insert_credential("c1", "Cred", "postgres", &[1, 2, 3], &[0, 255, 7]).unwrap();
            assert_eq!(db.get_credential_raw("c1").unwrap().unwrap().3, vec![0, 255, 7]);
            db.set_setting("pg:a:1", "x").unwrap();
            db.set_setting("pg:a:2", "y").unwrap();
            db.set_setting("pg:b:1", "z").unwrap();
            assert_eq!(db.settings_with_prefix("pg:a:").unwrap().len(), 2);
            let past = "2000-01-01T00:00:00Z";
            db.enqueue_job("j1", "w", "{}", "manual", None, None, "me", past).unwrap();
            let j = db.claim_job("worker-1", 60).unwrap().unwrap();
            assert_eq!(j["id"], "j1");
            assert!(db.claim_job("worker-2", 60).unwrap().is_none(), "claimed once");
            db.finish_job("j1", "done", Some("r")).unwrap();
            assert_eq!(db.job_state("j1").unwrap().unwrap().0, "done");
            db.heartbeat("w1", "host", 42, "worker", &now(), 1).unwrap();
            assert_eq!(db.queue_stats().unwrap()["workers"][0]["pid"], 42);
            assert!(db.list_audit(10, None).unwrap().is_empty() || db.b.is_pg());
        }
    }
}
