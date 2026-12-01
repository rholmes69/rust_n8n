//! n8n-style `{{ expression }}` resolution.
//!
//! Supported inside `{{ }}`:
//!   * fast-path property access: `$json.a.b[0]`, `$json["key with space"]`,
//!     `$node["Node Name"].json.field`, `$now`, `$today`, `$itemIndex`,
//!     `$execution.id`, `$workflow.id`, `$workflow.name`, `$vars.KEY`
//!   * anything else is evaluated as a sandboxed Rhai expression with the same
//!     variables (without the leading `$`), e.g. `{{ $json.count * 2 }}` or
//!     `{{ "Hello " + $json.name }}`.

use std::collections::HashMap;
use std::sync::OnceLock;

use anyhow::{anyhow, Result};
use serde_json::{Map, Value};

use crate::models::Items;

pub struct ExprCtx<'a> {
    pub item: &'a Value,
    pub item_index: usize,
    /// Output (first output port) of every node already executed, keyed by node name.
    pub node_outputs: &'a HashMap<String, Items>,
    pub execution_id: &'a str,
    pub workflow_id: &'a str,
    pub workflow_name: &'a str,
    /// `$vars` — instance variables (see the Variables page / N8R_VAR_*).
    pub vars: &'a Map<String, Value>,
}

/// Recursively resolve every string inside `v`.
pub fn resolve_value(v: &Value, ctx: &ExprCtx) -> Result<Value> {
    Ok(match v {
        Value::String(s) => resolve_str(s, ctx)?,
        Value::Array(a) => Value::Array(a.iter().map(|x| resolve_value(x, ctx)).collect::<Result<_>>()?),
        Value::Object(o) => {
            let mut m = Map::new();
            for (k, x) in o {
                m.insert(k.clone(), resolve_value(x, ctx)?);
            }
            Value::Object(m)
        }
        other => other.clone(),
    })
}

pub fn resolve_str(s: &str, ctx: &ExprCtx) -> Result<Value> {
    if !s.contains("{{") {
        return Ok(Value::String(s.to_string()));
    }
    let trimmed = s.trim();
    // A string that is exactly one expression keeps the expression's JSON type.
    if trimmed.starts_with("{{") && trimmed.ends_with("}}") && trimmed[2..].find("{{").is_none() {
        let inner = &trimmed[2..trimmed.len() - 2];
        if !inner.contains("}}") {
            return eval(inner.trim(), ctx);
        }
    }
    let mut out = String::new();
    let mut rest = s;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let end = after.find("}}").ok_or_else(|| anyhow!("unterminated '{{{{' in expression"))?;
        let val = eval(after[..end].trim(), ctx)?;
        out.push_str(&value_to_string(&val));
        rest = &after[end + 2..];
    }
    out.push_str(rest);
    Ok(Value::String(out))
}

/// Like `resolve_str` but always produces text, passing every substituted value
/// through `escape` (e.g. LDAP filter escaping) so data can't change the syntax.
pub fn resolve_str_escaped(s: &str, ctx: &ExprCtx, escape: fn(&str) -> String) -> Result<String> {
    let mut out = String::new();
    let mut rest = s;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let end = after.find("}}").ok_or_else(|| anyhow!("unterminated '{{{{' in expression"))?;
        out.push_str(&escape(&value_to_string(&eval(after[..end].trim(), ctx)?)));
        rest = &after[end + 2..];
    }
    out.push_str(rest);
    Ok(out)
}

pub fn value_to_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn eval(expr: &str, ctx: &ExprCtx) -> Result<Value> {
    if let Some(v) = fast_path(expr, ctx) {
        return Ok(v);
    }
    eval_rhai(expr, ctx)
}

// ---------------------------------------------------------------- fast path

fn root_value(name: &str, ctx: &ExprCtx) -> Option<Value> {
    Some(match name {
        "json" => ctx.item.clone(),
        "now" => Value::String(chrono::Utc::now().to_rfc3339()),
        "today" => Value::String(chrono::Utc::now().format("%Y-%m-%d").to_string()),
        "itemIndex" => Value::from(ctx.item_index),
        "execution" => serde_json::json!({ "id": ctx.execution_id }),
        "workflow" => serde_json::json!({ "id": ctx.workflow_id, "name": ctx.workflow_name }),
        "node" => node_map(ctx),
        "vars" => Value::Object(ctx.vars.clone()),
        _ => return None,
    })
}

fn node_map(ctx: &ExprCtx) -> Value {
    let mut m = Map::new();
    for (name, items) in ctx.node_outputs {
        m.insert(
            name.clone(),
            serde_json::json!({
                "json": items.first().cloned().unwrap_or(Value::Object(Map::new())),
                "all": items,
            }),
        );
    }
    Value::Object(m)
}

/// Parses `$root(.ident | ["str"] | [num])*`. Returns None if the expression is
/// anything more complex, so the caller can fall back to Rhai.
fn fast_path(expr: &str, ctx: &ExprCtx) -> Option<Value> {
    let b = expr.as_bytes();
    if b.first() != Some(&b'$') {
        return None;
    }
    let mut i = 1;
    while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
        i += 1;
    }
    let mut cur = root_value(&expr[1..i], ctx)?;
    while i < b.len() {
        match b[i] {
            b'.' => {
                let s = i + 1;
                i = s;
                while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                    i += 1;
                }
                if i == s {
                    return None;
                }
                cur = cur.get(&expr[s..i]).cloned().unwrap_or(Value::Null);
            }
            b'[' => {
                let close = expr[i..].find(']')? + i;
                let key = expr[i + 1..close].trim();
                if (key.starts_with('"') && key.ends_with('"') || key.starts_with('\'') && key.ends_with('\'')) && key.len() >= 2 {
                    cur = cur.get(&key[1..key.len() - 1]).cloned().unwrap_or(Value::Null);
                } else if let Ok(n) = key.parse::<usize>() {
                    cur = cur.get(n).cloned().unwrap_or(Value::Null);
                } else {
                    return None;
                }
                i = close + 1;
            }
            _ => return None,
        }
    }
    Some(cur)
}

// ---------------------------------------------------------------- rhai

pub fn sandboxed_engine() -> rhai::Engine {
    let mut e = rhai::Engine::new();
    e.set_max_operations(200_000);
    e.set_max_call_levels(32);
    e.set_max_expr_depths(64, 32);
    e.set_max_string_size(1_000_000);
    e.set_max_array_size(100_000);
    e.set_max_map_size(100_000);
    // No file/module access is registered: Rhai has no I/O by default.
    e.set_module_resolver(rhai::module_resolvers::DummyModuleResolver::new());
    e
}

fn engine() -> &'static rhai::Engine {
    static ENGINE: OnceLock<rhai::Engine> = OnceLock::new();
    ENGINE.get_or_init(sandboxed_engine)
}

fn eval_rhai(expr: &str, ctx: &ExprCtx) -> Result<Value> {
    let re = {
        static RE: OnceLock<regex::Regex> = OnceLock::new();
        RE.get_or_init(|| regex::Regex::new(r"\$(json|node|now|today|itemIndex|execution|workflow|vars)\b").unwrap())
    };
    let src = re.replace_all(expr, "$1").to_string();
    let mut scope = rhai::Scope::new();
    for name in ["json", "now", "today", "itemIndex", "execution", "workflow", "node", "vars"] {
        if src.contains(name) {
            let v = root_value(name, ctx).unwrap_or(Value::Null);
            scope.push_dynamic(name, rhai::serde::to_dynamic(&v).map_err(|e| anyhow!("{e}"))?);
        }
    }
    let result: rhai::Dynamic = engine()
        .eval_expression_with_scope(&mut scope, &src)
        .map_err(|e| anyhow!("expression error in '{{{{ {expr} }}}}': {e}"))?;
    if result.is_unit() {
        return Ok(Value::Null);
    }
    rhai::serde::from_dynamic::<Value>(&result).map_err(|e| anyhow!("{e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn with_ctx<F: FnOnce(&ExprCtx)>(item: Value, f: F) {
        let mut outs = HashMap::new();
        outs.insert("HTTP Request".to_string(), vec![json!({"status": 200, "body": {"ok": true}})]);
        let vars: Map<String, Value> = serde_json::from_value(json!({"API_BASE": "https://x.test"})).unwrap();
        let ctx = ExprCtx { item: &item, item_index: 3, node_outputs: &outs, execution_id: "e1", workflow_id: "w1", workflow_name: "Test", vars: &vars };
        f(&ctx);
    }

    #[test]
    fn fast_paths() {
        with_ctx(json!({"a": {"b": [10, 20]}, "name": "Ann", "x y": 1}), |c| {
            assert_eq!(resolve_str("{{ $json.a.b[1] }}", c).unwrap(), json!(20));
            assert_eq!(resolve_str("{{$json[\"x y\"]}}", c).unwrap(), json!(1));
            assert_eq!(resolve_str("Hi {{ $json.name }}!", c).unwrap(), json!("Hi Ann!"));
            assert_eq!(resolve_str("{{ $node[\"HTTP Request\"].json.status }}", c).unwrap(), json!(200));
            assert_eq!(resolve_str("{{ $itemIndex }}", c).unwrap(), json!(3));
            assert_eq!(resolve_str("{{ $json.missing }}", c).unwrap(), Value::Null);
            assert_eq!(resolve_str("no expr", c).unwrap(), json!("no expr"));
            assert_eq!(resolve_str("{{ $vars.API_BASE }}/items", c).unwrap(), json!("https://x.test/items"));
            assert_eq!(resolve_str("{{ $vars.API_BASE + \"/v2\" }}", c).unwrap(), json!("https://x.test/v2"));
        });
    }

    #[test]
    fn rhai_fallback() {
        with_ctx(json!({"count": 4, "name": "Bo"}), |c| {
            assert_eq!(resolve_str("{{ $json.count * 2 }}", c).unwrap(), json!(8));
            assert_eq!(resolve_str("{{ \"Hello \" + $json.name }}", c).unwrap(), json!("Hello Bo"));
            assert_eq!(resolve_str("{{ $json.count > 3 }}", c).unwrap(), json!(true));
        });
    }

    #[test]
    fn rhai_is_bounded() {
        with_ctx(json!({}), |c| {
            assert!(resolve_str("{{ loop {} }}", c).is_err());
        });
    }
}
