//! n8r — a self-hosted, n8n-style workflow automation server written in Rust.

mod agent;
mod ai;
mod api;
mod auth;
mod copilot;
mod crypto;
mod db;
mod data;
mod documents;
mod directory;
mod engine;
mod expr;
mod files;
mod jobs;
mod healthcare;
mod messaging;
mod metrics;
mod models;
mod n8n;
mod nodes;
mod outbound;
mod postgres;
mod store;
mod scheduler;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use anyhow::{anyhow, Context, Result};
use serde_json::Value;

#[derive(Debug, Clone)]
pub struct Config {
    pub host: String,
    pub port: u16,
    pub data_dir: PathBuf,
    pub session_hours: i64,
    pub save_execution_data: String,
    pub retention_days: i64,
    pub max_concurrent: usize,
    pub secure_cookie: bool,
    pub trust_proxy: bool,
    /// Bearer token required by /metrics; the endpoint is off when unset.
    pub metrics_token: Option<String>,
    /// Local (password) accounts must enrol in MFA before using the app.
    pub require_mfa: bool,
    /// "main" (web + worker), "web" (no worker) or "worker" (jobs only).
    pub mode: String,
    pub webhook_timeout: std::time::Duration,
}

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key).ok().filter(|v| !v.trim().is_empty()).unwrap_or_else(|| default.to_string())
}

impl Config {
    pub fn from_env() -> Result<Self> {
        let save = env_or("N8R_SAVE_EXECUTION_DATA", "all").to_lowercase();
        if !["all", "errors", "none"].contains(&save.as_str()) {
            return Err(anyhow!("N8R_SAVE_EXECUTION_DATA must be all, errors or none"));
        }
        Ok(Config {
            host: env_or("N8R_HOST", "127.0.0.1"),
            port: env_or("N8R_PORT", "5678").parse().context("N8R_PORT")?,
            data_dir: PathBuf::from(env_or("N8R_DATA_DIR", "./data")),
            session_hours: env_or("N8R_SESSION_HOURS", "8").parse().context("N8R_SESSION_HOURS")?,
            save_execution_data: save,
            retention_days: env_or("N8R_EXECUTION_RETENTION_DAYS", "30").parse().context("N8R_EXECUTION_RETENTION_DAYS")?,
            max_concurrent: env_or("N8R_MAX_CONCURRENT", "10").parse().context("N8R_MAX_CONCURRENT")?,
            secure_cookie: env_or("N8R_SECURE_COOKIE", "false") == "true",
            trust_proxy: env_or("N8R_TRUST_PROXY", "false") == "true",
            metrics_token: std::env::var("N8R_METRICS_TOKEN").ok().map(|t| t.trim().to_string()).filter(|t| t.len() >= 16),
            require_mfa: env_or("N8R_REQUIRE_MFA", "false") == "true",
            mode: {
                let m = env_or("N8R_MODE", "main").to_lowercase();
                if !["main", "web", "worker"].contains(&m.as_str()) {
                    return Err(anyhow!("N8R_MODE must be main, web or worker"));
                }
                m
            },
            webhook_timeout: std::time::Duration::from_secs(env_or("N8R_WEBHOOK_TIMEOUT", "120").parse().context("N8R_WEBHOOK_TIMEOUT")?),
        })
    }
}

pub struct AppState {
    pub config: Config,
    pub db: db::Db,
    pub vault: crypto::Vault,
    pub http: reqwest::Client,
    /// For node traffic: redirects are followed by `outbound::send`, which checks each hop.
    pub http_no_redirect: reqwest::Client,
    pub syslog: Option<outbound::Syslog>,
    pub exec_limit: Arc<tokio::sync::Semaphore>,
    /// Wakes the local job worker when something is enqueued.
    pub job_notify: tokio::sync::Notify,
    pub schedules: Mutex<HashMap<String, Vec<tokio::task::JoinHandle<()>>>>,
    pub login_failures: Mutex<HashMap<String, (u32, Instant)>>,
    pub metrics: metrics::Metrics,
    /// Password-verified logins waiting for an MFA code (user id).
    pub mfa_pending: auth::Pending<String>,
    /// OIDC authorization requests by `state`.
    pub oidc_pending: auth::Pending<auth::OidcRequest>,
    pub oidc: Option<auth::OidcConfig>,
    pub oidc_cache: auth::OidcCache,
}

impl AppState {
    pub fn audit(&self, actor: &str, action: &str, target: &str, detail: &str, ip: Option<&str>) {
        match self.db.audit(actor, action, target, detail, ip) {
            Ok((_, ts, hash)) => {
                if let Some(s) = &self.syslog {
                    s.send(&ts, actor, action, target, detail, ip, &hash);
                }
            }
            Err(e) => tracing::error!("audit write failed: {e}"),
        }
    }

    /// Like `load_credential`, without an audit entry (for frequent background polling).
    pub fn load_credential_quiet(&self, id: &str) -> Result<(String, Value)> {
        let (_, ctype, nonce, ct) = self.db.get_credential_raw(id)?.ok_or_else(|| anyhow!("credential not found"))?;
        Ok((ctype, serde_json::from_slice(&self.vault.decrypt(id, &nonce, &ct)?)?))
    }

    /// Decrypt a stored credential. Returns (type, data).
    pub fn load_credential(&self, id: &str) -> Result<(String, Value)> {
        let (name, ctype, nonce, ct) = self.db.get_credential_raw(id)?.ok_or_else(|| anyhow!("credential not found"))?;
        let plain = self.vault.decrypt(id, &nonce, &ct)?;
        self.audit("engine", "credential.use", id, &format!("name={name}"), None);
        Ok((ctype, serde_json::from_slice(&plain)?))
    }

    pub fn build(config: Config, db: db::Db) -> Result<Self> {
        std::fs::create_dir_all(&config.data_dir)?;
        let vault = crypto::Vault::load(std::env::var("N8R_ENCRYPTION_KEY").ok().as_deref(), &config.data_dir)?;
        let http = reqwest::Client::builder()
            .user_agent(concat!("n8r/", env!("CARGO_PKG_VERSION")))
            .redirect(reqwest::redirect::Policy::limited(5))
            .build()?;
        let http_no_redirect = reqwest::Client::builder()
            .user_agent(concat!("n8r/", env!("CARGO_PKG_VERSION")))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(AppState {
            http_no_redirect,
            syslog: outbound::Syslog::from_env(),
            exec_limit: Arc::new(tokio::sync::Semaphore::new(config.max_concurrent.max(1))),
            job_notify: tokio::sync::Notify::new(),
            config,
            db,
            vault,
            http,
            schedules: Mutex::new(HashMap::new()),
            login_failures: Mutex::new(HashMap::new()),
            metrics: metrics::Metrics::default(),
            mfa_pending: auth::Pending::new(std::time::Duration::from_secs(300)),
            oidc_pending: auth::Pending::new(std::time::Duration::from_secs(600)),
            oidc: auth::OidcConfig::from_env(),
            oidc_cache: auth::OidcCache::default(),
        })
    }
}

/// `n8r migrate-to-postgres`: copies the SQLite database in N8R_DATA_DIR into the
/// (empty) PostgreSQL database in N8R_DATABASE_URL. The SQLite file is left as it is.
fn migrate_to_postgres(config: &Config, url: Option<&str>) -> Result<()> {
    let url = url.ok_or_else(|| anyhow!("set N8R_DATABASE_URL to the PostgreSQL database to copy into"))?;
    let path = config.data_dir.join("n8r.sqlite");
    if !path.exists() {
        anyhow::bail!("{} doesn't exist (set N8R_DATA_DIR to the folder that has n8r.sqlite)", path.display());
    }
    let src = db::Db::open(&path)?;
    let dst = db::Db::open_postgres(url.trim()).context("connecting to N8R_DATABASE_URL")?;
    let counts = dst.import_from(&src)?;
    println!("Copied {} into PostgreSQL:", path.display());
    for (table, n) in counts {
        println!("  {table:<18} {n}");
    }
    println!("Credentials and execution data stay encrypted with the key in {} — keep using that key (or N8R_ENCRYPTION_KEY) on every server.", config.data_dir.join("encryption.key").display());
    Ok(())
}

/// Loads settings from a .env file: `N8R_ENV_FILE`, else `.env` in the current folder,
/// else `.env` next to the executable. Variables already in the environment win.
/// Returns the file used, or an error when N8R_ENV_FILE names a missing/bad file.
fn load_env_file() -> Result<Option<PathBuf>> {
    if let Some(p) = std::env::var_os("N8R_ENV_FILE").filter(|p| !p.is_empty()) {
        let p = PathBuf::from(p);
        dotenvy::from_path(&p).with_context(|| format!("loading N8R_ENV_FILE {}", p.display()))?;
        return Ok(Some(p));
    }
    let mut candidates = vec![PathBuf::from(".env")];
    if let Some(dir) = std::env::current_exe().ok().and_then(|e| e.parent().map(|d| d.to_path_buf())) {
        candidates.push(dir.join(".env"));
    }
    for p in candidates {
        if p.is_file() {
            dotenvy::from_path(&p).with_context(|| format!("reading {}", p.display()))?;
            return Ok(Some(if p.is_relative() { std::env::current_dir().map(|d| d.join(&p)).unwrap_or(p) } else { p }));
        }
    }
    Ok(None)
}

#[tokio::main]
async fn main() -> Result<()> {
    // before logging starts, so RUST_LOG in the file applies
    let env_file = load_env_file()?;
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info,n8r=info".into()))
        .init();

    if let Some(p) = &env_file {
        tracing::info!("settings loaded from {}", p.display());
    }
    let config = Config::from_env()?;
    std::fs::create_dir_all(&config.data_dir).with_context(|| format!("creating {}", config.data_dir.display()))?;
    let db_url = std::env::var("N8R_DATABASE_URL").ok().filter(|u| !u.trim().is_empty());
    if std::env::args().nth(1).as_deref() == Some("migrate-to-postgres") {
        return migrate_to_postgres(&config, db_url.as_deref());
    }
    let db = match &db_url {
        Some(url) => db::Db::open_postgres(url.trim()).context("connecting to N8R_DATABASE_URL")?,
        None => db::Db::open(&config.data_dir.join("n8r.sqlite"))?,
    };
    tracing::info!("storage: {}", db.backend_name());
    if db_url.is_some() && std::env::var("N8R_ENCRYPTION_KEY").map(|k| k.trim().is_empty()).unwrap_or(true) {
        tracing::warn!("PostgreSQL storage without N8R_ENCRYPTION_KEY: every n8r process sharing this database needs the same key (copy {} or set N8R_ENCRYPTION_KEY)", config.data_dir.join("encryption.key").display());
    }
    let state = Arc::new(AppState::build(config.clone(), db)?);

    let worker_id = format!("{}-{}", config.mode, &uuid::Uuid::new_v4().to_string()[..8]);
    if config.mode == "worker" {
        tracing::info!("n8r worker {worker_id}: running queued jobs from {} (max {} at a time)", config.data_dir.display(), config.max_concurrent);
        jobs::start_worker(state.clone(), worker_id, "worker");
        let _ = tokio::signal::ctrl_c().await;
        tracing::info!("worker shutting down");
        return Ok(());
    }

    let orphaned = state.db.mark_orphaned_executions()?;
    if orphaned > 0 {
        tracing::warn!("marked {orphaned} interrupted execution(s) as failed");
    }
    bootstrap_admin(&state)?;
    scheduler::start_all(state.clone());
    scheduler::start_housekeeping(state.clone());
    if config.mode == "main" {
        jobs::start_worker(state.clone(), worker_id, "main");
    } else {
        jobs::start_reaper(state.clone());
        tracing::info!("web mode: queued executions run in separate `N8R_MODE=worker` processes");
    }

    let app = api::router(state.clone());
    let addr: SocketAddr = format!("{}:{}", config.host, config.port).parse().context("bad N8R_HOST/N8R_PORT")?;
    if !addr.ip().is_loopback() {
        tracing::warn!("listening on {addr} (not loopback). Put n8r behind an HTTPS reverse proxy and set N8R_SECURE_COOKIE=true.");
    }
    if let Some(o) = &state.oidc {
        tracing::info!("single sign-on enabled with {}", o.issuer);
    }
    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!("n8r listening on http://{addr}");
    if state.db.user_count()? == 0 {
        tracing::info!("no users yet — open the editor in a browser to create the admin account");
    }
    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
            tracing::info!("shutting down");
        })
        .await?;
    Ok(())
}

/// Optionally create the first admin from N8R_ADMIN_EMAIL / N8R_ADMIN_PASSWORD.
fn bootstrap_admin(state: &AppState) -> Result<()> {
    if state.db.user_count()? > 0 {
        return Ok(());
    }
    if let (Ok(email), Ok(pw)) = (std::env::var("N8R_ADMIN_EMAIL"), std::env::var("N8R_ADMIN_PASSWORD")) {
        crypto::validate_password_strength(&pw)?;
        let u = state.db.create_user(email.trim(), &crypto::hash_password(&pw)?, "admin")?;
        state.audit("system", "user.create", &u.id, &format!("bootstrap admin {}", u.email), None);
        tracing::info!("created admin user {}", u.email);
    }
    Ok(())
}

#[cfg(test)]
pub fn test_state() -> AppState {
    let dir = std::env::temp_dir().join(format!("n8r-state-{}", uuid::Uuid::new_v4()));
    let config = Config {
        host: "127.0.0.1".into(),
        port: 0,
        data_dir: dir,
        session_hours: 1,
        save_execution_data: "all".into(),
        retention_days: 30,
        max_concurrent: 4,
        secure_cookie: false,
        trust_proxy: false,
        metrics_token: None,
        require_mfa: false,
        mode: "main".into(),
        webhook_timeout: std::time::Duration::from_secs(30),
    };
    AppState::build(config, db::Db::open_in_memory().unwrap()).unwrap()
}
