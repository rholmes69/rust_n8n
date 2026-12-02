//! Data integrations: SQL databases (PostgreSQL, MySQL/MariaDB, Microsoft SQL
//! Server) with parameterised queries, and SFTP file transfer.
//! Every connection is checked against the outbound policy first.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use base64::Engine as _;
use serde_json::{json, Map, Value};

use crate::outbound::Policy;
use crate::AppState;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);

fn s(v: &Value, k: &str) -> String {
    v[k].as_str().unwrap_or("").trim().to_string()
}

fn port(v: &Value, default: u16) -> u16 {
    s(v, "port").parse().unwrap_or(default)
}

/// Decimal text as a JSON number when that loses nothing, otherwise as a string.
fn num_or_string(t: String) -> Value {
    fn norm(x: &str) -> &str {
        if x.contains('.') { x.trim_end_matches('0').trim_end_matches('.') } else { x }
    }
    if !t.contains('.') {
        if let Ok(i) = t.parse::<i64>() {
            return json!(i);
        }
    }
    match t.parse::<f64>() {
        Ok(f) if f.is_finite() && norm(&f.to_string()) == norm(&t) => json!(f),
        _ => Value::String(t),
    }
}

// ------------------------------------------------------------------ SQL

pub struct SqlRequest {
    pub sql: String,
    pub params: Vec<Value>,
    /// true: return rows; false: return the number of affected rows.
    pub select: bool,
    pub max_rows: usize,
}

/// Runs one statement. Returns rows (select) or `[{"rowsAffected": n}]`.
pub async fn run_sql(state: &AppState, cred_type: &str, cred: &Value, req: &SqlRequest, phi: bool) -> Result<Vec<Value>> {
    let host = s(cred, "host");
    if host.is_empty() {
        bail!("the database credential has no host");
    }
    Policy::load(state).check_host(&host, phi)?;
    let fut = async {
        match cred_type {
            "postgres" => pg(cred, req).await,
            "mysql" => mysql(cred, req).await,
            "mssql" => mssql(cred, req).await,
            other => bail!("'{other}' isn't a database credential"),
        }
    };
    tokio::time::timeout(Duration::from_secs(300), fut).await.map_err(|_| anyhow!("the query took longer than 5 minutes"))?
}

// --- PostgreSQL

async fn pg(cred: &Value, req: &SqlRequest) -> Result<Vec<Value>> {
    let client = pg_client(cred).await?;
    pg_exec(&client, &req.sql, &req.params, req.select, req.max_rows).await
}

/// Opens a PostgreSQL connection from a `postgres` credential (TLS unless `tls` is "off").
/// Callers check the outbound policy first.
pub async fn pg_client(cred: &Value) -> Result<tokio_postgres::Client> {
    let mut cfg = tokio_postgres::Config::new();
    cfg.host(&s(cred, "host"))
        .port(port(cred, 5432))
        .dbname(&s(cred, "database"))
        .user(&s(cred, "username"))
        .password(s(cred, "password"))
        .connect_timeout(CONNECT_TIMEOUT)
        .application_name("n8r");
    if s(cred, "tls") == "off" {
        let (c, conn) = cfg.connect(tokio_postgres::NoTls).await.map_err(|e| anyhow!("PostgreSQL: {e}"))?;
        tokio::spawn(conn);
        Ok(c)
    } else {
        cfg.ssl_mode(tokio_postgres::config::SslMode::Require);
        let tls = tokio_postgres_rustls::MakeRustlsConnect::new((*crate::messaging::tls_config()?).clone());
        let (c, conn) = cfg.connect(tls).await.map_err(|e| anyhow!("PostgreSQL: {e}"))?;
        tokio::spawn(conn);
        Ok(c)
    }
}

/// Opens a connection that also delivers LISTEN/NOTIFY messages. The receiver
/// closes when the connection drops.
pub async fn pg_listener(cred: &Value) -> Result<(tokio_postgres::Client, tokio::sync::mpsc::UnboundedReceiver<tokio_postgres::Notification>)> {
    use futures::StreamExt;
    let mut cfg = tokio_postgres::Config::new();
    cfg.host(&s(cred, "host"))
        .port(port(cred, 5432))
        .dbname(&s(cred, "database"))
        .user(&s(cred, "username"))
        .password(s(cred, "password"))
        .connect_timeout(CONNECT_TIMEOUT)
        .keepalives_idle(Duration::from_secs(60))
        .application_name("n8r-trigger");
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    fn pump<S, T>(mut conn: tokio_postgres::Connection<S, T>, tx: tokio::sync::mpsc::UnboundedSender<tokio_postgres::Notification>)
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
        T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        tokio::spawn(async move {
            let mut stream = futures::stream::poll_fn(move |cx| conn.poll_message(cx));
            while let Some(msg) = stream.next().await {
                match msg {
                    Ok(tokio_postgres::AsyncMessage::Notification(n)) => {
                        if tx.send(n).is_err() {
                            break;
                        }
                    }
                    Ok(_) => {}
                    Err(e) => {
                        tracing::warn!("PostgreSQL listener connection: {e}");
                        break;
                    }
                }
            }
        });
    }
    let client = if s(cred, "tls") == "off" {
        let (c, conn) = cfg.connect(tokio_postgres::NoTls).await.map_err(|e| anyhow!("PostgreSQL: {e}"))?;
        pump(conn, tx);
        c
    } else {
        cfg.ssl_mode(tokio_postgres::config::SslMode::Require);
        let tls = tokio_postgres_rustls::MakeRustlsConnect::new((*crate::messaging::tls_config()?).clone());
        let (c, conn) = cfg.connect(tls).await.map_err(|e| anyhow!("PostgreSQL: {e}"))?;
        pump(conn, tx);
        c
    };
    Ok((client, rx))
}

/// Runs one parameterised statement on an open connection. Values are converted
/// to the types PostgreSQL expects for each `$n`.
pub async fn pg_exec(client: &tokio_postgres::Client, sql: &str, params: &[Value], select: bool, max_rows: usize) -> Result<Vec<Value>> {
    use tokio_postgres::types::ToSql;
    let stmt = client.prepare(sql).await.map_err(|e| anyhow!("PostgreSQL: {}", pg_err(&e)))?;
    if stmt.params().len() != params.len() {
        bail!("the query has {} parameter(s) ($1…) but {} value(s) were given", stmt.params().len(), params.len());
    }
    let mut boxed: Vec<Box<dyn ToSql + Sync + Send>> = vec![];
    for (i, (v, ty)) in params.iter().zip(stmt.params()).enumerate() {
        boxed.push(pg_param(v, ty).with_context(|| format!("parameter ${}", i + 1))?);
    }
    let refs: Vec<&(dyn ToSql + Sync)> = boxed.iter().map(|b| b.as_ref() as &(dyn ToSql + Sync)).collect();
    if !select {
        let n = client.execute(&stmt, &refs).await.map_err(|e| anyhow!("PostgreSQL: {}", pg_err(&e)))?;
        return Ok(vec![json!({ "rowsAffected": n })]);
    }
    let rows = client.query(&stmt, &refs).await.map_err(|e| anyhow!("PostgreSQL: {}", pg_err(&e)))?;
    Ok(rows.iter().take(max_rows).map(pg_row).collect())
}

/// The server's message (and detail) rather than tokio-postgres' generic "db error".
pub fn pg_err(e: &tokio_postgres::Error) -> String {
    match e.as_db_error() {
        Some(d) => match d.detail() {
            Some(det) => format!("{} ({det})", d.message()),
            None => d.message().to_string(),
        },
        None => e.to_string(),
    }
}

pub fn pg_row(row: &tokio_postgres::Row) -> Value {
    let mut m = Map::new();
    for (i, col) in row.columns().iter().enumerate() {
        m.insert(col.name().to_string(), pg_value(row, i, col.type_()));
    }
    Value::Object(m)
}

fn pg_param(v: &Value, ty: &tokio_postgres::types::Type) -> Result<Box<dyn tokio_postgres::types::ToSql + Sync + Send>> {
    use tokio_postgres::types::Type;
    let text = || match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    };
    let null = v.is_null() || (v.as_str() == Some("") && *ty != Type::TEXT && *ty != Type::VARCHAR);
    macro_rules! opt {
        ($t:ty, $conv:expr) => {{
            let val: Option<$t> = if null { None } else { Some($conv) };
            Ok(Box::new(val))
        }};
    }
    let num = || -> Result<f64> { v.as_f64().or_else(|| v.as_str().and_then(|s| s.trim().parse().ok())).ok_or_else(|| anyhow!("'{}' isn't a number", text())) };
    match *ty {
        Type::BOOL => opt!(bool, v.as_bool().unwrap_or_else(|| matches!(text().to_lowercase().as_str(), "true" | "t" | "1" | "yes"))),
        Type::INT2 => opt!(i16, num()? as i16),
        Type::INT4 => opt!(i32, num()? as i32),
        Type::INT8 => opt!(i64, v.as_i64().map(Ok).unwrap_or_else(|| text().trim().parse::<i64>().map_err(|_| anyhow!("'{}' isn't an integer", text())))?),
        Type::FLOAT4 => opt!(f32, num()? as f32),
        Type::FLOAT8 => opt!(f64, num()?),
        Type::NUMERIC => opt!(rust_decimal::Decimal, text().trim().parse::<rust_decimal::Decimal>().map_err(|e| anyhow!("'{}' isn't a decimal: {e}", text()))?),
        Type::JSON | Type::JSONB => opt!(Value, if let Value::String(s) = v { serde_json::from_str(s).unwrap_or(Value::String(s.clone())) } else { v.clone() }),
        Type::UUID => opt!(uuid::Uuid, uuid::Uuid::parse_str(text().trim()).map_err(|e| anyhow!("bad UUID: {e}"))?),
        Type::TIMESTAMPTZ => opt!(chrono::DateTime<chrono::Utc>, chrono::DateTime::parse_from_rfc3339(text().trim()).map_err(|e| anyhow!("bad timestamp '{}': {e}", text()))?.with_timezone(&chrono::Utc)),
        Type::TIMESTAMP => opt!(chrono::NaiveDateTime, parse_naive(&text())?),
        Type::DATE => opt!(chrono::NaiveDate, chrono::NaiveDate::parse_from_str(text().trim().get(..10).unwrap_or(""), "%Y-%m-%d").map_err(|e| anyhow!("bad date '{}': {e}", text()))?),
        _ => opt!(String, text()),
    }
}

fn parse_naive(t: &str) -> Result<chrono::NaiveDateTime> {
    let t = t.trim();
    if let Ok(d) = chrono::DateTime::parse_from_rfc3339(t) {
        return Ok(d.naive_utc());
    }
    for f in ["%Y-%m-%d %H:%M:%S%.f", "%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%d %H:%M", "%Y-%m-%d"] {
        if let Ok(d) = chrono::NaiveDateTime::parse_from_str(t, f) {
            return Ok(d);
        }
        if let Ok(d) = chrono::NaiveDate::parse_from_str(t, f) {
            return Ok(d.and_hms_opt(0, 0, 0).unwrap());
        }
    }
    bail!("bad date/time '{t}'")
}

fn pg_value(row: &tokio_postgres::Row, i: usize, ty: &tokio_postgres::types::Type) -> Value {
    use tokio_postgres::types::Type;
    macro_rules! get {
        ($t:ty, $f:expr) => {
            match row.try_get::<_, Option<$t>>(i) {
                Ok(Some(v)) => $f(v),
                Ok(None) => Value::Null,
                Err(e) => json!(format!("<{e}>")),
            }
        };
    }
    match *ty {
        Type::BOOL => get!(bool, |v| json!(v)),
        Type::INT2 => get!(i16, |v| json!(v)),
        Type::INT4 => get!(i32, |v| json!(v)),
        Type::INT8 => get!(i64, |v| json!(v)),
        Type::OID => get!(u32, |v| json!(v)),
        Type::FLOAT4 => get!(f32, |v| json!(v)),
        Type::FLOAT8 => get!(f64, |v| json!(v)),
        Type::NUMERIC => get!(rust_decimal::Decimal, |v: rust_decimal::Decimal| num_or_string(v.to_string())),
        Type::JSON | Type::JSONB => get!(Value, |v| v),
        Type::UUID => get!(uuid::Uuid, |v: uuid::Uuid| json!(v.to_string())),
        Type::TIMESTAMPTZ => get!(chrono::DateTime<chrono::Utc>, |v: chrono::DateTime<chrono::Utc>| json!(v.to_rfc3339())),
        Type::TIMESTAMP => get!(chrono::NaiveDateTime, |v: chrono::NaiveDateTime| json!(v.format("%Y-%m-%dT%H:%M:%S%.f").to_string())),
        Type::DATE => get!(chrono::NaiveDate, |v: chrono::NaiveDate| json!(v.to_string())),
        Type::BYTEA => get!(Vec<u8>, |v: Vec<u8>| json!(base64::engine::general_purpose::STANDARD.encode(v))),
        _ => match row.try_get::<_, Option<String>>(i) {
            Ok(Some(v)) => json!(v),
            Ok(None) => Value::Null,
            Err(_) => json!(format!("<unsupported type {}>", ty.name())),
        },
    }
}

// --- MySQL / MariaDB

async fn mysql(cred: &Value, req: &SqlRequest) -> Result<Vec<Value>> {
    use mysql_async::prelude::*;
    let mut opts = mysql_async::OptsBuilder::default()
        .ip_or_hostname(s(cred, "host"))
        .tcp_port(port(cred, 3306))
        .user(Some(s(cred, "username")))
        .pass(Some(s(cred, "password")))
        .db_name(Some(s(cred, "database")).filter(|d| !d.is_empty()));
    if s(cred, "tls") != "off" {
        opts = opts.ssl_opts(Some(mysql_async::SslOpts::default()));
    }
    let mut conn = tokio::time::timeout(CONNECT_TIMEOUT, mysql_async::Conn::new(opts))
        .await
        .map_err(|_| anyhow!("MySQL: connection timed out"))?
        .map_err(|e| anyhow!("MySQL: {e}"))?;
    let params: Vec<mysql_async::Value> = req
        .params
        .iter()
        .map(|v| match v {
            Value::Null => mysql_async::Value::NULL,
            Value::Bool(b) => mysql_async::Value::Int(*b as i64),
            Value::Number(n) if n.is_i64() => mysql_async::Value::Int(n.as_i64().unwrap()),
            Value::Number(n) if n.is_u64() => mysql_async::Value::UInt(n.as_u64().unwrap()),
            Value::Number(n) => mysql_async::Value::Double(n.as_f64().unwrap_or(0.0)),
            Value::String(s) => mysql_async::Value::Bytes(s.clone().into_bytes()),
            other => mysql_async::Value::Bytes(other.to_string().into_bytes()),
        })
        .collect();
    let p = if params.is_empty() { mysql_async::Params::Empty } else { mysql_async::Params::Positional(params) };
    if !req.select {
        conn.exec_drop(&req.sql, p).await.map_err(|e| anyhow!("MySQL: {e}"))?;
        let n = conn.affected_rows();
        let id = conn.last_insert_id();
        let _ = conn.disconnect().await;
        return Ok(vec![json!({ "rowsAffected": n, "lastInsertId": id })]);
    }
    let rows: Vec<mysql_async::Row> = conn.exec(&req.sql, p).await.map_err(|e| anyhow!("MySQL: {e}"))?;
    let _ = conn.disconnect().await;
    Ok(rows
        .into_iter()
        .take(req.max_rows)
        .map(|r| {
            let mut m = Map::new();
            for (i, c) in r.columns_ref().iter().enumerate() {
                let v = match r.as_ref(i) {
                    None | Some(mysql_async::Value::NULL) => Value::Null,
                    Some(mysql_async::Value::Int(x)) => json!(x),
                    Some(mysql_async::Value::UInt(x)) => json!(x),
                    Some(mysql_async::Value::Float(x)) => json!(x),
                    Some(mysql_async::Value::Double(x)) => json!(x),
                    Some(mysql_async::Value::Bytes(b)) => match std::str::from_utf8(b) {
                        Ok(t) if matches!(c.column_type(), mysql_async::consts::ColumnType::MYSQL_TYPE_NEWDECIMAL | mysql_async::consts::ColumnType::MYSQL_TYPE_DECIMAL) => num_or_string(t.to_string()),
                        Ok(t) => json!(t),
                        Err(_) => json!(base64::engine::general_purpose::STANDARD.encode(b)),
                    },
                    Some(mysql_async::Value::Date(y, mo, d, h, mi, s, us)) => {
                        json!(format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}{}", if *us > 0 { format!(".{us:06}") } else { String::new() }))
                    }
                    Some(mysql_async::Value::Time(neg, d, h, mi, s, _)) => json!(format!("{}{:02}:{mi:02}:{s:02}", if *neg { "-" } else { "" }, *d * 24 + *h as u32)),
                };
                m.insert(c.name_str().to_string(), v);
            }
            Value::Object(m)
        })
        .collect())
}

// --- Microsoft SQL Server

async fn mssql(cred: &Value, req: &SqlRequest) -> Result<Vec<Value>> {
    use tokio_util::compat::TokioAsyncWriteCompatExt;
    let mut cfg = tiberius::Config::new();
    cfg.host(s(cred, "host"));
    cfg.port(port(cred, 1433));
    let db = s(cred, "database");
    if !db.is_empty() {
        cfg.database(db);
    }
    cfg.application_name("n8r");
    let user = s(cred, "username");
    // DOMAIN\user → Windows authentication; empty user → the service account (integrated);
    // otherwise SQL Server authentication. Windows auth needs n8r itself to run on Windows.
    if user.contains('\\') || user.is_empty() {
        #[cfg(windows)]
        {
            if user.is_empty() {
                cfg.authentication(tiberius::AuthMethod::Integrated);
            } else {
                cfg.authentication(tiberius::AuthMethod::windows(user, s(cred, "password")));
            }
        }
        #[cfg(not(windows))]
        bail!("Windows authentication (DOMAIN\\user or blank user) needs n8r running on Windows; use a SQL login here");
    } else {
        cfg.authentication(tiberius::AuthMethod::sql_server(user, s(cred, "password")));
    }
    match s(cred, "tls").as_str() {
        "off" => cfg.encryption(tiberius::EncryptionLevel::NotSupported),
        "trust" => {
            cfg.encryption(tiberius::EncryptionLevel::Required);
            cfg.trust_cert();
        }
        _ => cfg.encryption(tiberius::EncryptionLevel::Required),
    }
    let tcp = tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::TcpStream::connect(cfg.get_addr()))
        .await
        .map_err(|_| anyhow!("SQL Server: connection timed out"))?
        .map_err(|e| anyhow!("SQL Server: {e}"))?;
    tcp.set_nodelay(true)?;
    let mut client = tiberius::Client::connect(cfg, tcp.compat_write()).await.map_err(|e| anyhow!("SQL Server: {e}"))?;
    let mut q = tiberius::Query::new(req.sql.clone());
    for v in &req.params {
        match v {
            Value::Null => q.bind(Option::<String>::None),
            Value::Bool(b) => q.bind(*b),
            Value::Number(n) if n.is_i64() => q.bind(n.as_i64().unwrap()),
            Value::Number(n) => q.bind(n.as_f64().unwrap_or(0.0)),
            Value::String(s) => q.bind(s.clone()),
            other => q.bind(other.to_string()),
        }
    }
    if !req.select {
        let r = q.execute(&mut client).await.map_err(|e| anyhow!("SQL Server: {e}"))?;
        return Ok(vec![json!({ "rowsAffected": r.total() })]);
    }
    let rows = q.query(&mut client).await.map_err(|e| anyhow!("SQL Server: {e}"))?.into_first_result().await.map_err(|e| anyhow!("SQL Server: {e}"))?;
    let mut out = vec![];
    for row in rows.iter().take(req.max_rows) {
        let mut m = Map::new();
        for (i, (col, cell)) in row.cells().enumerate() {
            m.insert(col.name().to_string(), mssql_value(row, i, cell));
        }
        out.push(Value::Object(m));
    }
    Ok(out)
}

fn mssql_value(row: &tiberius::Row, i: usize, cell: &tiberius::ColumnData<'_>) -> Value {
    use tiberius::ColumnData as C;
    match cell {
        C::U8(v) => json!(v),
        C::I16(v) => json!(v),
        C::I32(v) => json!(v),
        C::I64(v) => json!(v),
        C::F32(v) => json!(v),
        C::F64(v) => json!(v),
        C::Bit(v) => json!(v),
        C::String(v) => json!(v),
        C::Guid(v) => json!(v.map(|g| g.to_string())),
        C::Binary(v) => json!(v.as_ref().map(|b| base64::engine::general_purpose::STANDARD.encode(b))),
        C::Numeric(v) => v.map(|n| num_or_string(n.to_string())).unwrap_or(Value::Null),
        C::Xml(v) => json!(v.as_ref().map(|x| x.to_string())),
        C::DateTime(_) | C::SmallDateTime(_) | C::DateTime2(_) => {
            json!(row.try_get::<chrono::NaiveDateTime, _>(i).ok().flatten().map(|d| d.format("%Y-%m-%dT%H:%M:%S%.f").to_string()))
        }
        C::DateTimeOffset(_) => json!(row.try_get::<chrono::DateTime<chrono::Utc>, _>(i).ok().flatten().map(|d| d.to_rfc3339())),
        C::Date(_) => json!(row.try_get::<chrono::NaiveDate, _>(i).ok().flatten().map(|d| d.to_string())),
        C::Time(_) => json!(row.try_get::<chrono::NaiveTime, _>(i).ok().flatten().map(|d| d.to_string())),
    }
}

// ------------------------------------------------------------------ SFTP

struct HostKeyCheck {
    expected: String,
    seen: Arc<Mutex<Option<String>>>,
}

impl russh::client::Handler for HostKeyCheck {
    type Error = russh::Error;

    async fn check_server_key(&mut self, key: &russh::keys::PublicKey) -> Result<bool, Self::Error> {
        let fp = key.fingerprint(russh::keys::HashAlg::Sha256).to_string();
        *self.seen.lock().unwrap_or_else(|p| p.into_inner()) = Some(fp.clone());
        Ok(!self.expected.is_empty() && fp == self.expected)
    }
}

pub struct Sftp {
    pub session: russh_sftp::client::SftpSession,
    _handle: russh::client::Handle<HostKeyCheck>,
}

/// Opens an SFTP session (credential `sftp`). The server's host key must match the
/// credential's SHA256 fingerprint; when it doesn't, the error shows the fingerprint seen.
pub async fn sftp_connect(state: &AppState, cred: &Value, phi: bool) -> Result<Sftp> {
    let host = s(cred, "host");
    if host.is_empty() {
        bail!("the SFTP credential has no host");
    }
    Policy::load(state).check_host(&host, phi)?;
    let expected = s(cred, "hostKey");
    let seen = Arc::new(Mutex::new(None));
    let handler = HostKeyCheck { expected: expected.clone(), seen: seen.clone() };
    let config = Arc::new(russh::client::Config { inactivity_timeout: Some(Duration::from_secs(120)), ..Default::default() });
    let mut handle = match tokio::time::timeout(CONNECT_TIMEOUT, russh::client::connect(config, (host.as_str(), port(cred, 22)), handler)).await {
        Err(_) => bail!("SFTP: connection to {host} timed out"),
        Ok(Ok(h)) => h,
        Ok(Err(e)) => {
            let fp = seen.lock().unwrap_or_else(|p| p.into_inner()).clone();
            return Err(match (fp, expected.is_empty()) {
                (Some(fp), true) => anyhow!("SFTP: the credential has no host key. Verify the server's key out-of-band, then set Host key to {fp}"),
                (Some(fp), false) => anyhow!("SFTP: HOST KEY MISMATCH — the server presented {fp}, the credential expects {expected}. Don't connect until IT confirms the change."),
                (None, _) => anyhow!("SFTP: {e}"),
            });
        }
    };
    let user = s(cred, "username");
    let key = cred["privateKey"].as_str().unwrap_or("").trim().to_string();
    let auth = if !key.is_empty() {
        let pass = s(cred, "passphrase");
        let k = russh::keys::decode_secret_key(&key, if pass.is_empty() { None } else { Some(pass.as_str()) }).map_err(|e| anyhow!("SFTP: can't read the private key: {e}"))?;
        let hash = handle.best_supported_rsa_hash().await.ok().flatten().flatten();
        handle.authenticate_publickey(user, russh::keys::PrivateKeyWithHashAlg::new(Arc::new(k), hash)).await?
    } else {
        handle.authenticate_password(user, s(cred, "password")).await?
    };
    if !auth.success() {
        bail!("SFTP: authentication failed");
    }
    let channel = handle.channel_open_session().await?;
    channel.request_subsystem(true, "sftp").await?;
    let session = russh_sftp::client::SftpSession::new(channel.into_stream()).await.map_err(|e| anyhow!("SFTP: {e}"))?;
    Ok(Sftp { session, _handle: handle })
}

pub const MAX_FILE: usize = 25 * 1024 * 1024;

/// Simple glob: `*` and `?`.
pub fn glob_match(pattern: &str, name: &str) -> bool {
    fn m(p: &[char], n: &[char]) -> bool {
        match (p.first(), n.first()) {
            (None, None) => true,
            (Some('*'), _) => m(&p[1..], n) || (!n.is_empty() && m(p, &n[1..])),
            (Some('?'), Some(_)) => m(&p[1..], &n[1..]),
            (Some(a), Some(b)) if a.eq_ignore_ascii_case(b) => m(&p[1..], &n[1..]),
            _ => false,
        }
    }
    let p: Vec<char> = pattern.chars().collect();
    let n: Vec<char> = name.chars().collect();
    pattern.is_empty() || m(&p, &n)
}

impl Sftp {
    pub async fn list(&self, dir: &str, pattern: &str) -> Result<Vec<Value>> {
        let dir = if dir.is_empty() { "." } else { dir };
        let mut out = vec![];
        for e in self.session.read_dir(dir).await.map_err(|e| anyhow!("SFTP list {dir}: {e}"))? {
            let name = e.file_name();
            if name == "." || name == ".." || !glob_match(pattern, &name) {
                continue;
            }
            let md = e.metadata();
            let modified = md.mtime.and_then(|t| chrono::DateTime::from_timestamp(t as i64, 0)).map(|d| d.to_rfc3339());
            out.push(json!({
                "name": name, "path": format!("{}/{}", dir.trim_end_matches('/'), name),
                "size": md.size, "modified": modified, "isDir": e.file_type().is_dir(),
            }));
        }
        out.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
        Ok(out)
    }

    pub async fn download(&self, path: &str, as_text: bool) -> Result<Value> {
        let md = self.session.metadata(path).await.map_err(|e| anyhow!("SFTP {path}: {e}"))?;
        if md.size.unwrap_or(0) as usize > MAX_FILE {
            bail!("{path} is larger than 25 MB");
        }
        let data = self.session.read(path).await.map_err(|e| anyhow!("SFTP read {path}: {e}"))?;
        let (content, encoding) = match (as_text, String::from_utf8(data.clone())) {
            (true, Ok(t)) => (t, "text"),
            _ => (base64::engine::general_purpose::STANDARD.encode(&data), "base64"),
        };
        let name = path.rsplit('/').next().unwrap_or(path);
        Ok(json!({ "path": path, "size": data.len(), "encoding": encoding, "content": content, "file": crate::files::file_value(name, None, &data) }))
    }

    pub async fn upload(&self, path: &str, content: &str, base64_in: bool) -> Result<Value> {
        use tokio::io::AsyncWriteExt;
        let bytes = if base64_in {
            base64::engine::general_purpose::STANDARD.decode(content.trim()).context("content isn't valid base64")?
        } else {
            content.as_bytes().to_vec()
        };
        if bytes.len() > MAX_FILE {
            bail!("file is larger than 25 MB");
        }
        let mut f = self.session.create(path).await.map_err(|e| anyhow!("SFTP create {path}: {e}"))?;
        f.write_all(&bytes).await.map_err(|e| anyhow!("SFTP write {path}: {e}"))?;
        f.shutdown().await.ok();
        Ok(json!({ "path": path, "size": bytes.len(), "uploaded": true }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn globs() {
        assert!(glob_match("*.csv", "claims_2026.CSV"));
        assert!(glob_match("lab_??.txt", "lab_01.txt"));
        assert!(!glob_match("*.csv", "notes.txt"));
        assert!(glob_match("", "anything"));
    }

    #[test]
    fn numbers() {
        assert_eq!(num_or_string("12.50".into()), json!(12.5));
        assert_eq!(num_or_string("3".into()), json!(3));
        assert_eq!(num_or_string("0.00".into()), json!(0.0));
        assert_eq!(num_or_string("12345678901234567890.123".into()), json!("12345678901234567890.123"));
        assert!(parse_naive("2026-12-01 10:30:00").is_ok());
        assert!(parse_naive("2026-12-01").is_ok());
    }
}
