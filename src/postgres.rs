//! PostgreSQL node: select / insert / update / upsert / delete rows without
//! writing SQL, plus raw parameterised queries. Table and column names are
//! checked against the database's catalog and always quoted; values are always
//! sent as bind parameters, never spliced into the SQL text.

use anyhow::{anyhow, bail, Result};
use serde_json::{json, Value};

use crate::data::{pg_client, pg_err, pg_exec};
use crate::outbound::Policy;
use crate::AppState;

pub const MAX_ROWS: usize = 10_000;

#[derive(Debug, Clone)]
pub struct Column {
    pub name: String,
    pub primary_key: bool,
}

/// `"name"` with embedded quotes doubled.
pub fn ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

pub fn qualified(schema: &str, table: &str) -> String {
    format!("{}.{}", ident(schema), ident(table))
}

/// Connects after checking the outbound policy (PHI workflows only reach approved hosts).
pub async fn connect(state: &AppState, cred: &Value, phi: bool) -> Result<tokio_postgres::Client> {
    let host = cred["host"].as_str().unwrap_or("").trim().to_string();
    if host.is_empty() {
        bail!("the PostgreSQL credential has no host");
    }
    Policy::load(state).check_host(&host, phi)?;
    tokio::time::timeout(std::time::Duration::from_secs(30), pg_client(cred))
        .await
        .map_err(|_| anyhow!("PostgreSQL: connection timed out"))?
}

/// Tables and views the credential's user can see, with their columns (for the editor's pickers).
pub async fn describe_schema(client: &tokio_postgres::Client) -> Result<Value> {
    let rows = client
        .query(
            "SELECT c.table_schema, c.table_name, c.column_name, c.data_type, c.is_nullable = 'YES', c.column_default IS NOT NULL,
                    EXISTS (SELECT 1 FROM information_schema.table_constraints tc
                            JOIN information_schema.key_column_usage k ON k.constraint_name = tc.constraint_name
                                 AND k.table_schema = tc.table_schema AND k.table_name = tc.table_name
                            WHERE tc.constraint_type = 'PRIMARY KEY' AND tc.table_schema = c.table_schema
                              AND tc.table_name = c.table_name AND k.column_name = c.column_name)
             FROM information_schema.columns c
             WHERE c.table_schema NOT IN ('pg_catalog', 'information_schema') AND c.table_schema NOT LIKE 'pg_toast%'
             ORDER BY c.table_schema, c.table_name, c.ordinal_position",
            &[],
        )
        .await
        .map_err(|e| anyhow!("PostgreSQL: {}", pg_err(&e)))?;
    let mut tables: Vec<Value> = vec![];
    for r in rows {
        let (schema, table): (String, String) = (r.get(0), r.get(1));
        let col = json!({ "name": r.get::<_, String>(2), "type": r.get::<_, String>(3), "nullable": r.get::<_, bool>(4),
                          "hasDefault": r.get::<_, bool>(5), "primaryKey": r.get::<_, bool>(6) });
        match tables.last_mut() {
            Some(t) if t["schema"] == schema.as_str() && t["name"] == table.as_str() => t["columns"].as_array_mut().unwrap().push(col),
            _ => tables.push(json!({ "schema": schema, "name": table, "columns": [col] })),
        }
    }
    if tables.len() > 2000 {
        tables.truncate(2000);
    }
    Ok(json!({ "tables": tables }))
}

pub async fn table_columns(client: &tokio_postgres::Client, schema: &str, table: &str) -> Result<Vec<Column>> {
    let rows = client
        .query(
            "SELECT c.column_name,
                    EXISTS (SELECT 1 FROM information_schema.table_constraints tc
                            JOIN information_schema.key_column_usage k ON k.constraint_name = tc.constraint_name
                                 AND k.table_schema = tc.table_schema AND k.table_name = tc.table_name
                            WHERE tc.constraint_type = 'PRIMARY KEY' AND tc.table_schema = c.table_schema
                              AND tc.table_name = c.table_name AND k.column_name = c.column_name)
             FROM information_schema.columns c WHERE c.table_schema = $1 AND c.table_name = $2 ORDER BY c.ordinal_position",
            &[&schema, &table],
        )
        .await
        .map_err(|e| anyhow!("PostgreSQL: {}", pg_err(&e)))?;
    if rows.is_empty() {
        bail!("table {schema}.{table} doesn't exist, or this credential's user can't see it");
    }
    Ok(rows
        .iter()
        .map(|r| Column { name: r.get(0), primary_key: r.get(1) })
        .collect())
}

// ------------------------------------------------------------------ statement building

#[derive(Debug, Clone)]
pub struct Condition {
    pub column: String,
    pub op: String,
    pub value: Value,
}

pub const OPERATORS: &[&str] = &["=", "!=", "<", "<=", ">", ">=", "LIKE", "ILIKE", "IN", "NOT IN", "IS NULL", "IS NOT NULL"];

/// Builds `WHERE …`, appending bind values to `params`.
pub fn where_clause(conds: &[Condition], any: bool, cols: &[Column], params: &mut Vec<Value>) -> Result<String> {
    if conds.is_empty() {
        return Ok(String::new());
    }
    let mut parts = vec![];
    for c in conds {
        let col = find_col(cols, &c.column)?;
        let id = ident(&col.name);
        let op = c.op.trim().to_uppercase();
        let op = if op.is_empty() { "=".to_string() } else { op };
        match op.as_str() {
            "IS NULL" | "IS NOT NULL" => parts.push(format!("{id} {op}")),
            "IN" | "NOT IN" => {
                let list: Vec<Value> = match &c.value {
                    Value::Array(a) => a.clone(),
                    Value::String(s) => match serde_json::from_str::<Value>(s) {
                        Ok(Value::Array(a)) => a,
                        _ => s.split(',').map(|x| Value::String(x.trim().to_string())).filter(|v| v != "").collect(),
                    },
                    Value::Null => vec![],
                    other => vec![other.clone()],
                };
                if list.is_empty() {
                    // IN () is always false, NOT IN () always true
                    parts.push(if op == "IN" { "FALSE".into() } else { "TRUE".into() });
                    continue;
                }
                let mut ph = vec![];
                for v in list {
                    params.push(v);
                    ph.push(format!("${}", params.len()));
                }
                parts.push(format!("{id} {op} ({})", ph.join(", ")));
            }
            "=" | "!=" | "<" | "<=" | ">" | ">=" | "LIKE" | "ILIKE" => {
                params.push(c.value.clone());
                parts.push(format!("{id} {} ${}", if op == "!=" { "<>" } else { op.as_str() }, params.len()));
            }
            other => bail!("unknown operator '{other}' (use one of {})", OPERATORS.join(", ")),
        }
    }
    Ok(format!(" WHERE {}", parts.join(if any { " OR " } else { " AND " })))
}

fn find_col<'a>(cols: &'a [Column], name: &str) -> Result<&'a Column> {
    let name = name.trim();
    cols.iter()
        .find(|c| c.name == name)
        .or_else(|| cols.iter().find(|c| c.name.eq_ignore_ascii_case(name)))
        .ok_or_else(|| anyhow!("column '{name}' doesn't exist (columns: {})", cols.iter().map(|c| c.name.as_str()).collect::<Vec<_>>().join(", ")))
}

/// `col [ASC|DESC], …` → validated ORDER BY.
pub fn order_by(spec: &str, cols: &[Column]) -> Result<String> {
    let mut parts = vec![];
    for piece in spec.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let (name, dir) = match piece.rsplit_once(char::is_whitespace) {
            Some((n, d)) if d.eq_ignore_ascii_case("asc") || d.eq_ignore_ascii_case("desc") => (n.trim(), d.to_uppercase()),
            _ => (piece, "ASC".to_string()),
        };
        parts.push(format!("{} {dir}", ident(&find_col(cols, name)?.name)));
    }
    Ok(if parts.is_empty() { String::new() } else { format!(" ORDER BY {}", parts.join(", ")) })
}

/// Column → value pairs for one item. `auto`: every item field whose name is a
/// column. Otherwise the explicit mapping (already resolved).
pub fn row_values(item: &Value, mapping: Option<&[(String, Value)]>, cols: &[Column]) -> Result<Vec<(String, Value)>> {
    let mut out: Vec<(String, Value)> = vec![];
    match mapping {
        Some(m) => {
            for (k, v) in m {
                let c = find_col(cols, k)?;
                out.push((c.name.clone(), v.clone()));
            }
        }
        None => {
            if let Value::Object(o) = item {
                for c in cols {
                    if let Some(v) = o.get(&c.name) {
                        out.push((c.name.clone(), v.clone()));
                    }
                }
            }
        }
    }
    if out.is_empty() {
        bail!("no values to write — none of the item's fields match a column of the table (columns: {})", cols.iter().map(|c| c.name.as_str()).collect::<Vec<_>>().join(", "));
    }
    Ok(out)
}

fn returning(ret: bool) -> &'static str {
    if ret { " RETURNING *" } else { "" }
}

pub fn insert_sql(table: &str, vals: &[(String, Value)], on_conflict_nothing: bool, ret: bool) -> (String, Vec<Value>) {
    let cols: Vec<String> = vals.iter().map(|(k, _)| ident(k)).collect();
    let ph: Vec<String> = (1..=vals.len()).map(|i| format!("${i}")).collect();
    let conflict = if on_conflict_nothing { " ON CONFLICT DO NOTHING" } else { "" };
    (
        format!("INSERT INTO {table} ({}) VALUES ({}){conflict}{}", cols.join(", "), ph.join(", "), returning(ret)),
        vals.iter().map(|(_, v)| v.clone()).collect(),
    )
}

/// UPDATE … SET (non-key values) WHERE key columns = their values.
pub fn update_sql(table: &str, vals: &[(String, Value)], keys: &[String], ret: bool) -> Result<(String, Vec<Value>)> {
    let (k, set): (Vec<_>, Vec<_>) = vals.iter().partition(|(c, _)| keys.iter().any(|x| x == c));
    if k.len() != keys.len() {
        let missing: Vec<&String> = keys.iter().filter(|x| !k.iter().any(|(c, _)| c == *x)).collect();
        bail!("the item has no value for the match column(s) {missing:?}");
    }
    if set.is_empty() {
        bail!("nothing to update besides the match column(s)");
    }
    let mut params = vec![];
    let mut sets = vec![];
    for (c, v) in &set {
        params.push(v.clone());
        sets.push(format!("{} = ${}", ident(c), params.len()));
    }
    let mut wh = vec![];
    for (c, v) in &k {
        if v.is_null() {
            wh.push(format!("{} IS NULL", ident(c)));
        } else {
            params.push(v.clone());
            wh.push(format!("{} = ${}", ident(c), params.len()));
        }
    }
    Ok((format!("UPDATE {table} SET {} WHERE {}{}", sets.join(", "), wh.join(" AND "), returning(ret)), params))
}

/// INSERT … ON CONFLICT (keys) DO UPDATE SET the other columns. The keys need a unique index.
pub fn upsert_sql(table: &str, vals: &[(String, Value)], keys: &[String], ret: bool) -> Result<(String, Vec<Value>)> {
    for k in keys {
        if !vals.iter().any(|(c, _)| c == k) {
            bail!("the item has no value for the match column '{k}'");
        }
    }
    let (mut sql, params) = insert_sql(table, vals, false, false);
    let updates: Vec<String> = vals.iter().filter(|(c, _)| !keys.contains(c)).map(|(c, _)| format!("{0} = EXCLUDED.{0}", ident(c))).collect();
    let target = keys.iter().map(|k| ident(k)).collect::<Vec<_>>().join(", ");
    if updates.is_empty() {
        sql.push_str(&format!(" ON CONFLICT ({target}) DO NOTHING"));
    } else {
        sql.push_str(&format!(" ON CONFLICT ({target}) DO UPDATE SET {}", updates.join(", ")));
    }
    sql.push_str(returning(ret));
    Ok((sql, params))
}

// ------------------------------------------------------------------ execution

pub struct Request {
    pub operation: String,
    pub schema: String,
    pub table: String,
    /// Per item: conditions (select/update/delete) already resolved.
    pub conditions: Vec<Vec<Condition>>,
    pub any: bool,
    pub order: String,
    pub limit: usize,
    /// Per item: explicit column mapping (None = auto-map item fields).
    pub mappings: Vec<Option<Vec<(String, Value)>>>,
    pub items: Vec<Value>,
    pub match_columns: Vec<String>,
    pub returning: bool,
    pub ignore_conflicts: bool,
    pub allow_all_rows: bool,
    pub single_transaction: bool,
    /// executeQuery
    pub query: String,
    pub query_params: Vec<Vec<Value>>,
    pub query_returns_rows: bool,
}

pub async fn run(state: &AppState, cred: &Value, phi: bool, req: Request) -> Result<Vec<Value>> {
    let client = connect(state, cred, phi).await?;
    let tx = req.single_transaction && req.operation != "select";
    if tx {
        client.batch_execute("BEGIN").await.map_err(|e| anyhow!("PostgreSQL: {}", pg_err(&e)))?;
    }
    let res = run_inner(&client, &req).await;
    if tx {
        let end = if res.is_ok() { "COMMIT" } else { "ROLLBACK" };
        if let Err(e) = client.batch_execute(end).await {
            if res.is_ok() {
                bail!("PostgreSQL: {}", pg_err(&e));
            }
        }
    }
    res.map_err(|e| if tx { anyhow!("{e:#} — nothing was written (the transaction was rolled back)") } else { e })
}

async fn run_inner(client: &tokio_postgres::Client, req: &Request) -> Result<Vec<Value>> {
    if req.operation == "executeQuery" {
        if req.query.trim().is_empty() {
            bail!("the SQL is empty");
        }
        let mut out = vec![];
        for params in &req.query_params {
            out.extend(pg_exec(client, &req.query, params, req.query_returns_rows, MAX_ROWS).await?);
        }
        return Ok(out);
    }
    if req.table.trim().is_empty() {
        bail!("choose a table");
    }
    let schema = if req.schema.trim().is_empty() { "public" } else { req.schema.trim() };
    let name = cols_table_name(client, schema, req.table.trim()).await?;
    let cols = table_columns(client, schema, &name).await?;
    let table = qualified(schema, &name);
    let mut keys: Vec<String> = req
        .match_columns
        .iter()
        .map(|k| find_col(&cols, k).map(|c| c.name.clone()))
        .collect::<Result<_>>()?;
    if keys.is_empty() {
        // default to the primary key
        keys = cols.iter().filter(|c| c.primary_key).map(|c| c.name.clone()).collect();
    }
    let mut out = vec![];
    for (i, item) in req.items.iter().enumerate() {
        let conds = req.conditions.get(i).cloned().unwrap_or_default();
        match req.operation.as_str() {
            "select" => {
                let mut params = vec![];
                let wh = where_clause(&conds, req.any, &cols, &mut params)?;
                let limit = if req.limit == 0 { MAX_ROWS } else { req.limit.min(MAX_ROWS) };
                let sql = format!("SELECT * FROM {table}{wh}{} LIMIT {limit}", order_by(&req.order, &cols)?);
                out.extend(pg_exec(client, &sql, &params, true, limit).await?);
            }
            "delete" => {
                if conds.is_empty() && !req.allow_all_rows {
                    bail!("refusing to delete every row: add a condition, or turn on 'Allow changing all rows'");
                }
                let mut params = vec![];
                let wh = where_clause(&conds, req.any, &cols, &mut params)?;
                let sql = format!("DELETE FROM {table}{wh}{}", returning(req.returning));
                out.extend(pg_exec(client, &sql, &params, req.returning, MAX_ROWS).await?);
            }
            "insert" | "update" | "upsert" => {
                let mapping = req.mappings.get(i).cloned().flatten();
                let vals = row_values(item, mapping.as_deref(), &cols)?;
                let (sql, params) = match req.operation.as_str() {
                    "insert" => insert_sql(&table, &vals, req.ignore_conflicts, req.returning),
                    "update" => {
                        if keys.is_empty() {
                            bail!("choose the column(s) that identify the row to update (the table has no primary key)");
                        }
                        update_sql(&table, &vals, &keys, req.returning)?
                    }
                    _ => {
                        if keys.is_empty() {
                            bail!("choose the column(s) to match on (the table has no primary key; they need a unique index)");
                        }
                        upsert_sql(&table, &vals, &keys, req.returning)?
                    }
                };
                let rows = pg_exec(client, &sql, &params, req.returning, MAX_ROWS).await.map_err(|e| anyhow!("item {i}: {e:#}"))?;
                out.extend(rows);
            }
            other => bail!("unknown operation '{other}'"),
        }
    }
    Ok(out)
}

/// The table's exact name (matching case-insensitively when the user typed it differently).
async fn cols_table_name(client: &tokio_postgres::Client, schema: &str, table: &str) -> Result<String> {
    let r = client
        .query_opt(
            "SELECT table_name FROM information_schema.tables WHERE table_schema = $1 AND (table_name = $2 OR lower(table_name) = lower($2))
             ORDER BY table_name = $2 DESC LIMIT 1",
            &[&schema, &table],
        )
        .await
        .map_err(|e| anyhow!("PostgreSQL: {}", pg_err(&e)))?;
    r.map(|r| r.get::<_, String>(0)).ok_or_else(|| anyhow!("table {schema}.{table} doesn't exist"))
}

/// Turns the editor's `conditions` rows into conditions (values already resolved).
pub fn parse_conditions(v: &Value) -> Vec<Condition> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter(|r| !r["column"].as_str().unwrap_or("").trim().is_empty())
                .map(|r| Condition {
                    column: r["column"].as_str().unwrap_or("").to_string(),
                    op: r["op"].as_str().unwrap_or("=").to_string(),
                    value: r["value"].clone(),
                })
                .collect()
        })
        .unwrap_or_default()
}

pub fn parse_mapping(v: &Value) -> Vec<(String, Value)> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter(|r| !r["name"].as_str().unwrap_or("").trim().is_empty())
                .map(|r| (r["name"].as_str().unwrap_or("").trim().to_string(), r["value"].clone()))
                .collect()
        })
        .unwrap_or_default()
}

pub fn split_list(s: &str) -> Vec<String> {
    s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect()
}

// ------------------------------------------------------------------ Postgres Trigger

/// Configuration of one Postgres Trigger node.
#[derive(Debug, Clone, PartialEq)]
pub struct TriggerConfig {
    pub cred_id: String,
    /// rowChanges | channel | poll
    pub mode: String,
    pub schema: String,
    pub table: String,
    pub events: Vec<&'static str>,
    pub channel: String,
    pub cursor: String,
    pub poll_secs: u64,
    pub first_run: String,
    pub batch: usize,
    pub remove_on_deactivate: bool,
}

impl TriggerConfig {
    pub fn from_params(p: &serde_json::Map<String, Value>) -> Self {
        let g = |k: &str, d: &str| p.get(k).map(crate::expr::value_to_string).filter(|s| !s.trim().is_empty()).unwrap_or_else(|| d.to_string()).trim().to_string();
        let num = |k: &str, d: f64| p.get(k).and_then(|v| v.as_f64().or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))).unwrap_or(d);
        let events = match g("events", "all").as_str() {
            "insert" => vec!["INSERT"],
            "update" => vec!["UPDATE"],
            "delete" => vec!["DELETE"],
            "insert+update" => vec!["INSERT", "UPDATE"],
            _ => vec!["INSERT", "UPDATE", "DELETE"],
        };
        TriggerConfig {
            cred_id: g("credentialId", ""),
            mode: g("mode", "rowChanges"),
            schema: g("schema", "public"),
            table: g("table", ""),
            events,
            channel: g("channel", ""),
            cursor: g("cursorColumn", ""),
            poll_secs: num("pollSeconds", 60.0).clamp(10.0, 86_400.0) as u64,
            first_run: g("firstRun", "newOnly"),
            batch: num("batchSize", 100.0).clamp(1.0, 1000.0) as usize,
            remove_on_deactivate: !matches!(p.get("removeOnDeactivate"), Some(Value::Bool(false))),
        }
    }
}

/// Channel / function / trigger name n8r uses for one node: stable and short (Postgres names max 63 bytes).
pub fn object_name(wf_id: &str, node_id: &str) -> String {
    use sha2::Digest;
    let h = sha2::Sha256::digest(format!("{wf_id}:{node_id}").as_bytes());
    format!("n8r_{}", &hex::encode(h)[..16])
}

fn lit(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// SQL that creates the notify function and the row trigger on the table.
pub fn trigger_ddl(schema: &str, table: &str, name: &str, events: &[&str], pk: &[String]) -> String {
    let keys = if pk.is_empty() { "NULL".to_string() } else { format!("ARRAY[{}]::text[]", pk.iter().map(|k| lit(k)).collect::<Vec<_>>().join(", ")) };
    let func = qualified(schema, name);
    format!(
        r#"CREATE OR REPLACE FUNCTION {func}() RETURNS trigger LANGUAGE plpgsql AS $n8r$
DECLARE
  payload text;
  r jsonb;
  keys text[] := {keys};
BEGIN
  payload := json_build_object('op', TG_OP, 'schema', TG_TABLE_SCHEMA, 'table', TG_TABLE_NAME,
    'new', CASE WHEN TG_OP <> 'DELETE' THEN row_to_json(NEW) END,
    'old', CASE WHEN TG_OP <> 'INSERT' THEN row_to_json(OLD) END)::text;
  IF octet_length(payload) > 7900 THEN
    -- NOTIFY payloads are limited to 8000 bytes: send the key only
    r := CASE WHEN TG_OP = 'DELETE' THEN to_jsonb(OLD) ELSE to_jsonb(NEW) END;
    payload := json_build_object('op', TG_OP, 'schema', TG_TABLE_SCHEMA, 'table', TG_TABLE_NAME, 'truncated', true,
      'key', (SELECT jsonb_object_agg(k, r -> k) FROM unnest(keys) AS k))::text;
  END IF;
  PERFORM pg_notify({chan}, payload);
  RETURN NULL;
END
$n8r$;
DROP TRIGGER IF EXISTS {trig} ON {tbl};
CREATE TRIGGER {trig} AFTER {ev} ON {tbl} FOR EACH ROW EXECUTE FUNCTION {func}();"#,
        chan = lit(name),
        trig = ident(name),
        tbl = qualified(schema, table),
        ev = events.join(" OR "),
    )
}

pub fn drop_ddl(schema: &str, table: &str, name: &str) -> String {
    format!("DROP TRIGGER IF EXISTS {} ON {}; DROP FUNCTION IF EXISTS {}();", ident(name), qualified(schema, table), qualified(schema, name))
}

/// Settings key that remembers an installed trigger (so it can be removed later).
fn installed_key(wf_id: &str, node_id: &str) -> String {
    format!("pgtrigger:installed:{wf_id}:{node_id}")
}

/// Installs the row trigger. Returns the channel to LISTEN on.
async fn install(state: &AppState, client: &tokio_postgres::Client, wf_id: &str, node_id: &str, cfg: &TriggerConfig) -> Result<String> {
    if cfg.table.is_empty() {
        bail!("choose a table");
    }
    let table = cols_table_name(client, &cfg.schema, &cfg.table).await?;
    let cols = table_columns(client, &cfg.schema, &table).await?;
    let pk: Vec<String> = cols.iter().filter(|c| c.primary_key).map(|c| c.name.clone()).collect();
    let name = object_name(wf_id, node_id);
    client
        .batch_execute(&trigger_ddl(&cfg.schema, &table, &name, &cfg.events, &pk))
        .await
        .map_err(|e| anyhow!("could not create the trigger on {}.{table} (the user needs to own the table): {}", cfg.schema, pg_err(&e)))?;
    state.db.set_setting(
        &installed_key(wf_id, node_id),
        &json!({ "credentialId": cfg.cred_id, "schema": cfg.schema, "table": table, "name": name, "remove": cfg.remove_on_deactivate }).to_string(),
    )?;
    Ok(name)
}

/// Removes triggers n8r installed for nodes of `wf_id` that are no longer listening
/// (`keep` = node ids still active with an identical table).
pub async fn cleanup(state: std::sync::Arc<AppState>, wf_id: String, keep: Vec<(String, String, String)>) {
    let prefix = format!("pgtrigger:installed:{wf_id}:");
    let Ok(rows) = state.db.settings_with_prefix(&prefix) else { return };
    for (key, val) in rows {
        let node_id = key[prefix.len()..].to_string();
        let v: Value = serde_json::from_str(&val).unwrap_or_default();
        let (schema, table) = (v["schema"].as_str().unwrap_or("").to_string(), v["table"].as_str().unwrap_or("").to_string());
        if keep.iter().any(|(n, s, t)| *n == node_id && *s == schema && t.eq_ignore_ascii_case(&table)) {
            continue;
        }
        // only forget the record if a newly started listener hasn't replaced it meanwhile
        let forget = |st: &AppState| {
            if st.db.get_setting(&key).ok().flatten().as_deref() == Some(val.as_str()) {
                let _ = st.db.delete_setting(&key);
            }
        };
        if v["remove"] == false {
            forget(&state);
            continue;
        }
        let res = async {
            let (_, cred) = state.load_credential_quiet(v["credentialId"].as_str().unwrap_or(""))?;
            let client = connect(&state, &cred, false).await?;
            client.batch_execute(&drop_ddl(&schema, &table, v["name"].as_str().unwrap_or(""))).await.map_err(|e| anyhow!("{}", pg_err(&e)))?;
            anyhow::Ok(())
        }
        .await;
        match res {
            Ok(()) => {
                tracing::info!("removed n8r trigger from {schema}.{table} (workflow {wf_id})");
                forget(&state);
            }
            Err(e) => {
                let msg = format!("could not remove the n8r trigger from {schema}.{table}: {e:#}");
                tracing::warn!("{msg}");
                state.audit("postgres-trigger", "trigger.error", &wf_id, &msg, None);
            }
        }
    }
}

fn notification_item(cfg: &TriggerConfig, n: &tokio_postgres::Notification) -> Value {
    let parsed: Option<Value> = serde_json::from_str(n.payload()).ok();
    if cfg.mode == "rowChanges" {
        parsed.unwrap_or_else(|| json!({ "payload": n.payload() }))
    } else {
        json!({ "channel": n.channel(), "payload": parsed.unwrap_or_else(|| Value::String(n.payload().to_string())), "pid": n.process_id() })
    }
}

/// Runs one Postgres Trigger node while its workflow is active: LISTEN (reconnecting
/// with back-off) or poll. Errors are logged and audited once per distinct message.
pub async fn run_trigger(state: std::sync::Arc<AppState>, wf_id: String, node_id: String, cfg: TriggerConfig) {
    let mut last_error = String::new();
    let mut backoff = 5u64;
    loop {
        let started = std::time::Instant::now();
        let res = if cfg.mode == "poll" { poll_loop(&state, &wf_id, &node_id, &cfg).await } else { listen_once(&state, &wf_id, &node_id, &cfg).await };
        match res {
            Ok(()) => return, // workflow no longer active
            Err(e) => {
                let msg = format!("{e:#}");
                if msg != last_error {
                    tracing::warn!("postgres trigger of workflow {wf_id}: {msg}");
                    state.audit("postgres-trigger", "trigger.error", &wf_id, &msg, None);
                    last_error = msg;
                }
            }
        }
        if started.elapsed() > std::time::Duration::from_secs(120) {
            backoff = 5; // it had been working: retry quickly
        }
        tokio::time::sleep(std::time::Duration::from_secs(backoff)).await;
        backoff = (backoff * 2).min(300);
    }
}

fn active_workflow(state: &AppState, wf_id: &str) -> Result<Option<crate::models::Workflow>> {
    Ok(state.db.get_workflow(wf_id)?.filter(|w| w.active))
}

async fn listen_once(state: &AppState, wf_id: &str, node_id: &str, cfg: &TriggerConfig) -> Result<()> {
    let Some(wf) = active_workflow(state, wf_id)? else { return Ok(()) };
    let (_, cred) = state.load_credential_quiet(&cfg.cred_id)?;
    let host = cred["host"].as_str().unwrap_or("").trim().to_string();
    Policy::load(state).check_host(&host, wf.settings.contains_phi)?;
    let (client, mut rx) = tokio::time::timeout(std::time::Duration::from_secs(30), crate::data::pg_listener(&cred))
        .await
        .map_err(|_| anyhow!("PostgreSQL: connection timed out"))??;
    let channel = if cfg.mode == "rowChanges" {
        install(state, &client, wf_id, node_id, cfg).await?
    } else {
        if cfg.channel.is_empty() {
            bail!("enter the channel name to listen on");
        }
        cfg.channel.clone()
    };
    client.batch_execute(&format!("LISTEN {}", ident(&channel))).await.map_err(|e| anyhow!("LISTEN failed: {}", pg_err(&e)))?;
    tracing::info!("postgres trigger of workflow {wf_id} listening on channel {channel}");
    // keep-alive: notices a dead connection even when nothing happens
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(120));
    tick.tick().await;
    loop {
        tokio::select! {
            msg = rx.recv() => {
                let Some(n) = msg else { bail!("the connection to PostgreSQL was lost; reconnecting") };
                let Some(wf) = active_workflow(state, wf_id)? else { return Ok(()) };
                crate::jobs::enqueue(state, &wf, "postgres", Some(node_id), Some(&vec![notification_item(cfg, &n)]), "postgres-trigger")?;
            }
            _ = tick.tick() => {
                if active_workflow(state, wf_id)?.is_none() {
                    return Ok(());
                }
                client.simple_query("SELECT 1").await.map_err(|e| anyhow!("the connection to PostgreSQL was lost ({e}); reconnecting"))?;
            }
        }
    }
}

fn cursor_key(wf_id: &str, node_id: &str) -> String {
    format!("pgtrigger:cursor:{wf_id}:{node_id}")
}

async fn poll_loop(state: &AppState, wf_id: &str, node_id: &str, cfg: &TriggerConfig) -> Result<()> {
    let Some(wf) = active_workflow(state, wf_id)? else { return Ok(()) };
    let (_, cred) = state.load_credential_quiet(&cfg.cred_id)?;
    let client = connect(state, &cred, wf.settings.contains_phi).await?;
    // errors (e.g. a dropped connection) return to run_trigger, which reconnects
    loop {
        let Some(wf) = active_workflow(state, wf_id)? else { return Ok(()) };
        let rows = poll_once(state, &client, wf_id, node_id, cfg).await?;
        if !rows.is_empty() {
            crate::jobs::enqueue(state, &wf, "postgres", Some(node_id), Some(&rows), "postgres-trigger")?;
            if rows.len() == cfg.batch {
                continue; // more waiting: fetch the next batch straight away
            }
        }
        tokio::time::sleep(std::time::Duration::from_secs(cfg.poll_secs)).await;
    }
}

/// New rows since the stored cursor (ascending by the cursor column). Advances the cursor.
pub async fn poll_once(state: &AppState, client: &tokio_postgres::Client, wf_id: &str, node_id: &str, cfg: &TriggerConfig) -> Result<Vec<Value>> {
    if cfg.table.is_empty() || cfg.cursor.is_empty() {
        bail!("choose a table and the column that grows with each new row (e.g. id or updated_at)");
    }
    let table = cols_table_name(client, &cfg.schema, &cfg.table).await?;
    let cols = table_columns(client, &cfg.schema, &table).await?;
    let col = find_col(&cols, &cfg.cursor)?.name.clone();
    let qt = qualified(&cfg.schema, &table);
    let key = cursor_key(wf_id, node_id);
    let saved: Value = state.db.get_setting(&key)?.and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
    // the cursor belongs to one table+column; reset it when those change
    let same = saved["table"] == format!("{}.{table}", cfg.schema) && saved["column"] == col.as_str();
    let cursor = if same { saved["value"].clone() } else { Value::Null };
    let rows = if cursor.is_null() {
        if cfg.first_run == "newOnly" {
            let max = pg_exec(client, &format!("SELECT max({}) AS m FROM {qt}", ident(&col)), &[], true, 1).await?;
            let m = max.first().map(|r| r["m"].clone()).unwrap_or(Value::Null);
            state.db.set_setting(&key, &json!({ "table": format!("{}.{table}", cfg.schema), "column": col, "value": m }).to_string())?;
            if !m.is_null() {
                return Ok(vec![]);
            }
        }
        pg_exec(client, &format!("SELECT * FROM {qt} WHERE {0} IS NOT NULL ORDER BY {0} LIMIT {1}", ident(&col), cfg.batch), &[], true, cfg.batch).await?
    } else {
        pg_exec(client, &format!("SELECT * FROM {qt} WHERE {0} > $1 ORDER BY {0} LIMIT {1}", ident(&col), cfg.batch), &[cursor], true, cfg.batch).await?
    };
    if let Some(last) = rows.last() {
        state.db.set_setting(&key, &json!({ "table": format!("{}.{table}", cfg.schema), "column": col, "value": last[&col] }).to_string())?;
    }
    Ok(rows)
}

/// Test run from the editor: shows what an event will look like without changing anything.
pub async fn sample(state: &AppState, cred: &Value, phi: bool, cfg: &TriggerConfig) -> Result<Vec<Value>> {
    let client = connect(state, cred, phi).await?;
    if cfg.mode == "channel" {
        return Ok(vec![json!({ "channel": cfg.channel, "payload": { "example": true }, "pid": 0 })]);
    }
    let table = cols_table_name(&client, &cfg.schema, &cfg.table).await?;
    let cols = table_columns(&client, &cfg.schema, &table).await?;
    let qt = qualified(&cfg.schema, &table);
    if cfg.mode == "poll" {
        let col = find_col(&cols, &cfg.cursor)?.name.clone();
        return pg_exec(&client, &format!("SELECT * FROM {qt} WHERE {0} IS NOT NULL ORDER BY {0} DESC LIMIT 5", ident(&col)), &[], true, 5).await;
    }
    let row = pg_exec(&client, &format!("SELECT * FROM {qt} LIMIT 1"), &[], true, 1).await?.pop().unwrap_or(json!({}));
    Ok(vec![json!({ "op": cfg.events[0], "schema": cfg.schema, "table": table,
                    "new": if cfg.events[0] == "DELETE" { Value::Null } else { row.clone() },
                    "old": if cfg.events[0] == "INSERT" { Value::Null } else { row } })])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cols() -> Vec<Column> {
        ["id", "mrn", "Name", "status"]
            .iter()
            .map(|n| Column { name: n.to_string(), primary_key: *n == "id" })
            .collect()
    }

    #[test]
    fn identifiers_are_quoted() {
        assert_eq!(ident(r#"we"ird"#), r#""we""ird""#);
        assert_eq!(qualified("public", "patients"), r#""public"."patients""#);
    }

    #[test]
    fn where_and_order_are_validated() {
        let mut p = vec![];
        let w = where_clause(
            &[
                Condition { column: "mrn".into(), op: "=".into(), value: json!("123") },
                Condition { column: "status".into(), op: "in".into(), value: json!("a, b") },
                Condition { column: "name".into(), op: "is null".into(), value: Value::Null },
            ],
            false,
            &cols(),
            &mut p,
        )
        .unwrap();
        assert_eq!(w, r#" WHERE "mrn" = $1 AND "status" IN ($2, $3) AND "Name" IS NULL"#);
        assert_eq!(p, vec![json!("123"), json!("a"), json!("b")]);
        let mut p = vec![];
        assert!(where_clause(&[Condition { column: "mrn; DROP TABLE x".into(), op: "=".into(), value: json!(1) }], false, &cols(), &mut p).is_err());
        assert!(where_clause(&[Condition { column: "mrn".into(), op: "= 1 OR 1".into(), value: json!(1) }], false, &cols(), &mut p).is_err());
        assert_eq!(order_by("mrn desc, id", &cols()).unwrap(), r#" ORDER BY "mrn" DESC, "id" ASC"#);
        assert!(order_by("1; DROP", &cols()).is_err());
    }

    #[test]
    fn write_statements() {
        let vals = row_values(&json!({"id": 7, "mrn": "A1", "status": "x", "ignored": true}), None, &cols()).unwrap();
        assert_eq!(vals.len(), 3);
        let (sql, p) = insert_sql(r#""public"."t""#, &vals, true, true);
        assert_eq!(sql, r#"INSERT INTO "public"."t" ("id", "mrn", "status") VALUES ($1, $2, $3) ON CONFLICT DO NOTHING RETURNING *"#);
        assert_eq!(p.len(), 3);
        let (sql, p) = update_sql("t", &vals, &["id".into()], false).unwrap();
        assert_eq!(sql, r#"UPDATE t SET "mrn" = $1, "status" = $2 WHERE "id" = $3"#);
        assert_eq!(p, vec![json!("A1"), json!("x"), json!(7)]);
        let (sql, _) = upsert_sql("t", &vals, &["mrn".into()], false).unwrap();
        assert_eq!(sql, r#"INSERT INTO t ("id", "mrn", "status") VALUES ($1, $2, $3) ON CONFLICT ("mrn") DO UPDATE SET "id" = EXCLUDED."id", "status" = EXCLUDED."status""#);
        assert!(update_sql("t", &vals, &["Name".into()], false).is_err(), "match column missing from item");
        assert!(row_values(&json!({"nope": 1}), None, &cols()).is_err());
        assert!(row_values(&json!({}), Some(&[("bad col".into(), json!(1))]), &cols()).is_err());
    }

    #[test]
    fn trigger_names_and_ddl() {
        let n = object_name("wf1", "node1");
        assert!(n.starts_with("n8r_") && n.len() == 20);
        assert_eq!(n, object_name("wf1", "node1"));
        assert_ne!(n, object_name("wf1", "node2"));
        let ddl = trigger_ddl("public", "pat'ients", &n, &["INSERT", "UPDATE"], &["id".into()]);
        assert!(ddl.contains(r#"AFTER INSERT OR UPDATE ON "public"."pat'ients""#));
        assert!(ddl.contains("ARRAY['id']::text[]"));
        assert!(ddl.contains(&format!("pg_notify('{n}', payload)")));
        let cfg = TriggerConfig::from_params(json!({"mode": "poll", "events": "insert", "pollSeconds": "1", "removeOnDeactivate": false}).as_object().unwrap());
        assert_eq!((cfg.poll_secs, cfg.events.clone(), cfg.remove_on_deactivate, cfg.schema.as_str()), (10, vec!["INSERT"], false, "public"));
    }
}
