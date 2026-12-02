//! Storage backends behind `Db`: embedded SQLite (default) or PostgreSQL
//! (`N8R_DATABASE_URL`). Queries are written once with `?1`-style placeholders and
//! portable SQL; the PostgreSQL side rewrites placeholders to `$1`.

use std::sync::Mutex;

use anyhow::{anyhow, bail, Context, Result};

/// A bind parameter.
#[derive(Debug, Clone)]
pub enum P {
    T(String),
    I(i64),
    F(f64),
    B(Vec<u8>),
    N,
}

impl From<&str> for P {
    fn from(v: &str) -> Self {
        P::T(v.to_string())
    }
}
impl From<String> for P {
    fn from(v: String) -> Self {
        P::T(v)
    }
}
impl From<&String> for P {
    fn from(v: &String) -> Self {
        P::T(v.clone())
    }
}
impl From<i64> for P {
    fn from(v: i64) -> Self {
        P::I(v)
    }
}
impl From<u32> for P {
    fn from(v: u32) -> Self {
        P::I(v as i64)
    }
}
impl From<bool> for P {
    fn from(v: bool) -> Self {
        P::I(v as i64)
    }
}
impl From<&[u8]> for P {
    fn from(v: &[u8]) -> Self {
        P::B(v.to_vec())
    }
}
impl From<Option<&str>> for P {
    fn from(v: Option<&str>) -> Self {
        v.map(P::from).unwrap_or(P::N)
    }
}
impl From<Option<String>> for P {
    fn from(v: Option<String>) -> Self {
        v.map(P::T).unwrap_or(P::N)
    }
}
impl From<Option<i64>> for P {
    fn from(v: Option<i64>) -> Self {
        v.map(P::I).unwrap_or(P::N)
    }
}

/// `p![a, b, c]` → `&[P]`
#[macro_export]
macro_rules! p {
    () => { &[] as &[$crate::store::P] };
    ($($x:expr),+ $(,)?) => { &[$($crate::store::P::from($x)),+][..] };
}

/// A column value read back.
#[derive(Debug, Clone, PartialEq)]
pub enum V {
    Null,
    I(i64),
    F(f64),
    T(String),
    B(Vec<u8>),
}

impl V {
    pub fn into_p(self) -> P {
        match self {
            V::Null => P::N,
            V::I(i) => P::I(i),
            V::F(f) => P::F(f),
            V::T(t) => P::T(t),
            V::B(b) => P::B(b),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Row(pub Vec<V>);

impl Row {
    fn at(&self, i: usize) -> Result<&V> {
        self.0.get(i).ok_or_else(|| anyhow!("column {i} out of range"))
    }
    pub fn os(&self, i: usize) -> Result<Option<String>> {
        Ok(match self.at(i)? {
            V::Null => None,
            V::T(t) => Some(t.clone()),
            V::I(n) => Some(n.to_string()),
            V::F(f) => Some(f.to_string()),
            V::B(b) => Some(String::from_utf8_lossy(b).into_owned()),
        })
    }
    pub fn s(&self, i: usize) -> Result<String> {
        self.os(i)?.ok_or_else(|| anyhow!("column {i} is NULL"))
    }
    pub fn oi(&self, i: usize) -> Result<Option<i64>> {
        Ok(match self.at(i)? {
            V::Null => None,
            V::I(n) => Some(*n),
            V::F(f) => Some(*f as i64),
            V::T(t) => Some(t.trim().parse().map_err(|_| anyhow!("column {i}: '{t}' is not an integer"))?),
            V::B(_) => bail!("column {i} is binary"),
        })
    }
    pub fn i(&self, i: usize) -> Result<i64> {
        Ok(self.oi(i)?.unwrap_or(0))
    }
    pub fn of(&self, i: usize) -> Result<Option<f64>> {
        Ok(match self.at(i)? {
            V::Null => None,
            V::I(n) => Some(*n as f64),
            V::F(f) => Some(*f),
            V::T(t) => t.trim().parse().ok(),
            V::B(_) => None,
        })
    }
    pub fn b(&self, i: usize) -> Result<bool> {
        Ok(self.i(i)? != 0)
    }
    pub fn blob(&self, i: usize) -> Result<Vec<u8>> {
        Ok(match self.at(i)? {
            V::B(b) => b.clone(),
            V::T(t) => t.as_bytes().to_vec(),
            V::Null => vec![],
            other => bail!("column {i}: expected bytes, got {other:?}"),
        })
    }
}

/// One connection (or transaction) to run statements on.
pub trait Conn {
    fn exec(&mut self, sql: &str, p: &[P]) -> Result<u64>;
    fn rows(&mut self, sql: &str, p: &[P]) -> Result<Vec<Row>>;
    fn is_pg(&self) -> bool;
    fn row(&mut self, sql: &str, p: &[P]) -> Result<Option<Row>> {
        Ok(self.rows(sql, p)?.into_iter().next())
    }
    /// Runs several statements separated by `;` (no parameters).
    fn batch(&mut self, sql: &str) -> Result<()>;
}

// ------------------------------------------------------------------ SQLite

struct Lite<'a>(&'a rusqlite::Connection);

fn lite_param(p: &P) -> rusqlite::types::Value {
    use rusqlite::types::Value as SV;
    match p {
        P::T(t) => SV::Text(t.clone()),
        P::I(i) => SV::Integer(*i),
        P::F(f) => SV::Real(*f),
        P::B(b) => SV::Blob(b.clone()),
        P::N => SV::Null,
    }
}

impl Conn for Lite<'_> {
    fn exec(&mut self, sql: &str, p: &[P]) -> Result<u64> {
        Ok(self.0.execute(sql, rusqlite::params_from_iter(p.iter().map(lite_param)))? as u64)
    }
    fn rows(&mut self, sql: &str, p: &[P]) -> Result<Vec<Row>> {
        use rusqlite::types::ValueRef;
        let mut st = self.0.prepare_cached(sql)?;
        let n = st.column_count();
        let mut rows = st.query(rusqlite::params_from_iter(p.iter().map(lite_param)))?;
        let mut out = vec![];
        while let Some(r) = rows.next()? {
            let mut vals = Vec::with_capacity(n);
            for i in 0..n {
                vals.push(match r.get_ref(i)? {
                    ValueRef::Null => V::Null,
                    ValueRef::Integer(x) => V::I(x),
                    ValueRef::Real(x) => V::F(x),
                    ValueRef::Text(t) => V::T(String::from_utf8_lossy(t).into_owned()),
                    ValueRef::Blob(b) => V::B(b.to_vec()),
                });
            }
            out.push(Row(vals));
        }
        Ok(out)
    }
    fn is_pg(&self) -> bool {
        false
    }
    fn batch(&mut self, sql: &str) -> Result<()> {
        Ok(self.0.execute_batch(sql)?)
    }
}

// ------------------------------------------------------------------ PostgreSQL

/// NULL that fits any column type.
#[derive(Debug)]
struct AnyNull;

impl postgres::types::ToSql for AnyNull {
    fn to_sql(&self, _: &postgres::types::Type, _: &mut bytes::BytesMut) -> Result<postgres::types::IsNull, Box<dyn std::error::Error + Sync + Send>> {
        Ok(postgres::types::IsNull::Yes)
    }
    fn accepts(_: &postgres::types::Type) -> bool {
        true
    }
    postgres::types::to_sql_checked!();
}

/// `?12` → `$12` (our SQL never has `?` inside string literals).
pub fn pg_sql(sql: &str) -> String {
    let mut out = String::with_capacity(sql.len());
    let mut chars = sql.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '?' && chars.peek().is_some_and(|d| d.is_ascii_digit()) {
            out.push('$');
        } else {
            out.push(c);
        }
    }
    out
}

fn pg_params(p: &[P]) -> Vec<Box<dyn postgres::types::ToSql + Sync>> {
    p.iter()
        .map(|x| -> Box<dyn postgres::types::ToSql + Sync> {
            match x {
                P::T(t) => Box::new(t.clone()),
                P::I(i) => Box::new(*i),
                P::F(f) => Box::new(*f),
                P::B(b) => Box::new(b.clone()),
                P::N => Box::new(AnyNull),
            }
        })
        .collect()
}

fn pg_value(r: &postgres::Row, i: usize) -> Result<V> {
    use postgres::types::Type;
    let ty = r.columns()[i].type_().clone();
    macro_rules! get {
        ($t:ty, $f:expr) => {
            match r.try_get::<_, Option<$t>>(i)? {
                Some(v) => $f(v),
                None => V::Null,
            }
        };
    }
    Ok(match ty {
        Type::BOOL => get!(bool, |v: bool| V::I(v as i64)),
        Type::INT2 => get!(i16, |v: i16| V::I(v as i64)),
        Type::INT4 => get!(i32, |v: i32| V::I(v as i64)),
        Type::INT8 => get!(i64, V::I),
        Type::OID => get!(u32, |v: u32| V::I(v as i64)),
        Type::FLOAT4 => get!(f32, |v: f32| V::F(v as f64)),
        Type::FLOAT8 => get!(f64, V::F),
        Type::NUMERIC => get!(rust_decimal::Decimal, |v: rust_decimal::Decimal| {
            use rust_decimal::prelude::ToPrimitive;
            if v.fract().is_zero() {
                v.to_i64().map(V::I).unwrap_or_else(|| V::F(v.to_f64().unwrap_or(0.0)))
            } else {
                V::F(v.to_f64().unwrap_or(0.0))
            }
        }),
        Type::BYTEA => get!(Vec<u8>, V::B),
        _ => get!(String, V::T),
    })
}

fn pg_err(e: postgres::Error) -> anyhow::Error {
    match e.as_db_error() {
        Some(d) => anyhow!("PostgreSQL: {}", d.message()),
        None => anyhow!("PostgreSQL: {e}"),
    }
}

struct Pg<'a, C: postgres::GenericClient>(&'a mut C);

impl<C: postgres::GenericClient> Conn for Pg<'_, C> {
    fn exec(&mut self, sql: &str, p: &[P]) -> Result<u64> {
        let params = pg_params(p);
        let refs: Vec<&(dyn postgres::types::ToSql + Sync)> = params.iter().map(|b| b.as_ref()).collect();
        self.0.execute(pg_sql(sql).as_str(), &refs).map_err(pg_err)
    }
    fn rows(&mut self, sql: &str, p: &[P]) -> Result<Vec<Row>> {
        let params = pg_params(p);
        let refs: Vec<&(dyn postgres::types::ToSql + Sync)> = params.iter().map(|b| b.as_ref()).collect();
        let rows = self.0.query(pg_sql(sql).as_str(), &refs).map_err(pg_err)?;
        rows.iter().map(|r| Ok(Row((0..r.len()).map(|i| pg_value(r, i)).collect::<Result<_>>()?))).collect()
    }
    fn is_pg(&self) -> bool {
        true
    }
    fn batch(&mut self, sql: &str) -> Result<()> {
        self.0.batch_execute(sql).map_err(pg_err)
    }
}

// ------------------------------------------------------------------ backend

pub enum Backend {
    Sqlite(Mutex<rusqlite::Connection>),
    Postgres { url: String, client: Mutex<PgSlot> },
}

#[derive(Default)]
pub struct PgSlot {
    client: Option<postgres::Client>,
    last_used: Option<std::time::Instant>,
}

/// Connects to PostgreSQL. TLS follows the URL's `sslmode` (default `prefer` is
/// treated as `require`; `disable` turns it off). `N8R_DATABASE_CA_FILE` adds a private CA.
pub fn pg_connect(url: &str) -> Result<postgres::Client> {
    use std::str::FromStr;
    let mut cfg = postgres::Config::from_str(url).context("N8R_DATABASE_URL is not a valid PostgreSQL URL")?;
    cfg.application_name("n8r").connect_timeout(std::time::Duration::from_secs(20));
    if cfg.get_ssl_mode() == postgres::config::SslMode::Disable {
        return cfg.connect(postgres::NoTls).map_err(pg_err);
    }
    cfg.ssl_mode(postgres::config::SslMode::Require);
    let mut tls = (*crate::messaging::tls_config()?).clone();
    if let Ok(path) = std::env::var("N8R_DATABASE_CA_FILE") {
        if !path.trim().is_empty() {
            use tokio_rustls::rustls;
            let pem = std::fs::read(path.trim()).with_context(|| format!("reading {path}"))?;
            let mut roots = rustls::RootCertStore::empty();
            for c in rustls_pemfile_certs(&pem)? {
                roots.add(c)?;
            }
            for c in rustls_native_certs::load_native_certs().certs {
                let _ = roots.add(c);
            }
            tls = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()?
                .with_root_certificates(roots)
                .with_no_client_auth();
        }
    }
    cfg.connect(tokio_postgres_rustls::MakeRustlsConnect::new(tls)).map_err(pg_err)
}

fn rustls_pemfile_certs(pem: &[u8]) -> Result<Vec<tokio_rustls::rustls::pki_types::CertificateDer<'static>>> {
    use tokio_rustls::rustls::pki_types::{pem::PemObject, CertificateDer};
    let certs: Vec<_> = CertificateDer::pem_slice_iter(pem).collect::<std::result::Result<_, _>>().map_err(|e| anyhow!("bad CA file: {e:?}"))?;
    if certs.is_empty() {
        bail!("the CA file has no certificates");
    }
    Ok(certs)
}

/// The sync PostgreSQL client blocks; inside the multi-threaded runtime let tokio
/// move other tasks off this thread first.
fn blocking<T>(f: impl FnOnce() -> T) -> T {
    match tokio::runtime::Handle::try_current() {
        Ok(h) if h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => tokio::task::block_in_place(f),
        _ => f(),
    }
}

impl Drop for Backend {
    /// The sync client shuts its connection down with a blocking call, which isn't
    /// allowed on an async worker thread as-is.
    fn drop(&mut self) {
        if let Backend::Postgres { client, .. } = self {
            let c = client.get_mut().unwrap_or_else(|p| p.into_inner()).client.take();
            blocking(move || drop(c));
        }
    }
}

impl Backend {
    pub fn is_pg(&self) -> bool {
        matches!(self, Backend::Postgres { .. })
    }

    fn pg_client<'a>(url: &str, slot: &'a mut PgSlot) -> Result<&'a mut postgres::Client> {
        // After a quiet spell, check the connection is still there (database restarts,
        // idle timeouts in firewalls) instead of failing the next request.
        let idle = slot.last_used.is_none_or(|t| t.elapsed() > std::time::Duration::from_secs(20));
        let dead = match slot.client.as_mut() {
            None => true,
            Some(c) => c.is_closed() || (idle && c.is_valid(std::time::Duration::from_secs(5)).is_err()),
        };
        if dead {
            if slot.client.is_some() {
                tracing::warn!("database connection lost; reconnecting");
            }
            drop(slot.client.take()); // (already inside `blocking`)
            slot.client = Some(pg_connect(url)?);
        }
        slot.last_used = Some(std::time::Instant::now());
        Ok(slot.client.as_mut().unwrap())
    }

    /// Runs `f` on the connection (autocommit).
    pub fn run<T>(&self, f: impl FnOnce(&mut dyn Conn) -> Result<T>) -> Result<T> {
        match self {
            Backend::Sqlite(m) => {
                let c = m.lock().unwrap_or_else(|p| p.into_inner());
                f(&mut Lite(&c))
            }
            Backend::Postgres { url, client } => blocking(|| {
                let mut slot = client.lock().unwrap_or_else(|p| p.into_inner());
                let c = Self::pg_client(url, &mut slot)?;
                f(&mut Pg(c))
            }),
        }
    }

    /// Runs `f` in a transaction: committed when it returns Ok, rolled back otherwise.
    pub fn tx<T>(&self, f: impl FnOnce(&mut dyn Conn) -> Result<T>) -> Result<T> {
        match self {
            Backend::Sqlite(m) => {
                let mut c = m.lock().unwrap_or_else(|p| p.into_inner());
                let t = c.transaction()?;
                let out = f(&mut Lite(&t))?;
                t.commit()?;
                Ok(out)
            }
            Backend::Postgres { url, client } => blocking(|| {
                let mut slot = client.lock().unwrap_or_else(|p| p.into_inner());
                let c = Self::pg_client(url, &mut slot)?;
                let mut t = c.transaction().map_err(pg_err)?;
                let out = f(&mut Pg(&mut t))?;
                t.commit().map_err(pg_err)?;
                Ok(out)
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placeholders() {
        assert_eq!(pg_sql("SELECT a FROM t WHERE x=?1 AND (?2 IS NULL OR y<?2) LIMIT ?10"), "SELECT a FROM t WHERE x=$1 AND ($2 IS NULL OR y<$2) LIMIT $10");
        assert_eq!(pg_sql("SELECT '?' , ?"), "SELECT '?' , ?");
    }

    #[test]
    fn row_accessors() {
        let r = Row(vec![V::I(3), V::Null, V::T("7".into()), V::F(2.5)]);
        assert_eq!(r.i(0).unwrap(), 3);
        assert!(r.b(0).unwrap());
        assert_eq!(r.os(1).unwrap(), None);
        assert_eq!(r.i(2).unwrap(), 7);
        assert_eq!(r.of(3).unwrap(), Some(2.5));
        assert!(r.s(1).is_err());
    }
}
