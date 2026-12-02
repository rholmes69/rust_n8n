//! Import of n8n workflow exports (the JSON from n8n's "Download", `n8n export:workflow`,
//! the public API, or nodes copied to the clipboard). Common nodes are translated to
//! their n8r equivalents with their settings; anything that can't be translated becomes
//! a clearly marked placeholder that stops the workflow until it's replaced, so nothing
//! silently behaves differently. Every compromise is listed in the import report.

use std::collections::HashMap;

use anyhow::{anyhow, bail, Result};
use serde_json::{json, Map, Value};

use crate::models::{Connection, Node, NodeSettings, Workflow, WorkflowSettings};

/// One converted workflow plus what the user needs to look at.
#[derive(Debug)]
pub struct Converted {
    pub workflow: Workflow,
    /// The workflow's id in n8n (to link Execute Workflow nodes imported together).
    pub n8n_id: Option<String>,
    pub warnings: Vec<String>,
    /// Nodes that became placeholders.
    pub unsupported: Vec<String>,
}

/// A credential the importer can match by name.
pub struct CredRef {
    pub id: String,
    pub name: String,
    pub ctype: String,
}

/// Is this JSON an n8n export (or n8n clipboard content)?
pub fn looks_like_n8n(v: &Value) -> bool {
    let one = |w: &Value| {
        w["connections"].is_object()
            || w["nodes"].as_array().is_some_and(|n| n.iter().any(|x| x["type"].as_str().is_some_and(|t| t.starts_with("n8n-nodes-") || t.starts_with("@n8n/"))))
    };
    match v {
        Value::Array(a) => a.first().is_some_and(one),
        Value::Object(o) if o.get("data").is_some_and(|d| d.is_array()) => o["data"].as_array().and_then(|a| a.first()).is_some_and(one),
        other => one(other),
    }
}

/// The workflows inside an export: one object, an array, or `{data: [...]}`.
pub fn workflows_in(v: &Value) -> Vec<Value> {
    match v {
        Value::Array(a) => a.clone(),
        Value::Object(o) if o.get("data").is_some_and(|d| d.is_array()) => o["data"].as_array().cloned().unwrap_or_default(),
        other => vec![other.clone()],
    }
}

// ------------------------------------------------------------------ expressions

/// n8n parameter value → n8r: strips the `=` expression marker and rewrites the
/// common accessors. Returns the value and, if the expression uses JavaScript n8r
/// can't evaluate, a note.
pub fn expr(v: &Value) -> (Value, Option<String>) {
    match v {
        Value::String(s) => {
            let (s2, note) = expr_str(s);
            (Value::String(s2), note)
        }
        Value::Array(a) => {
            let mut note = None;
            let out = a
                .iter()
                .map(|x| {
                    let (y, n) = expr(x);
                    note = note.take().or(n);
                    y
                })
                .collect();
            (Value::Array(out), note)
        }
        Value::Object(o) => {
            // resource locator {__rl, value, mode} → its value
            if o.get("__rl").is_some() {
                return expr(o.get("value").unwrap_or(&Value::Null));
            }
            let mut note = None;
            let mut m = Map::new();
            for (k, x) in o {
                let (y, n) = expr(x);
                note = note.take().or(n);
                m.insert(k.clone(), y);
            }
            (Value::Object(m), note)
        }
        other => (other.clone(), None),
    }
}

pub fn expr_str(s: &str) -> (String, Option<String>) {
    let Some(body) = s.strip_prefix('=') else { return (s.to_string(), None) };
    let mut out = body.to_string();
    // $('Node').item.json / .first().json / .last().json → $node["Node"].json
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let re = RE.get_or_init(|| regex::Regex::new(r#"\$\((?:'([^']+)'|"([^"]+)")\)\.(?:item|first\(\)|last\(\)|all\(\)\[0\])\.json"#).unwrap());
    out = re.replace_all(&out, |c: &regex::Captures| format!("$node[\"{}\"].json", c.get(1).or(c.get(2)).map(|m| m.as_str()).unwrap_or("").replace('"', "\\\""))).into_owned();
    for (from, to) in [("$input.item.json", "$json"), ("$input.first().json", "$json"), ("$item(0).$node", "$node"), ("$node[\"", "$node[\""), ("$execution.id", "$execution.id")] {
        out = out.replace(from, to);
    }
    // anything still JavaScript-looking needs a human look
    let inner: Vec<&str> = out.split("{{").skip(1).filter_map(|p| p.split("}}").next()).collect();
    let js = inner.iter().any(|e| {
        e.contains("$(") || e.contains("=>") || e.contains("?.") || e.contains("$input") || e.contains("$items") || e.contains("DateTime") || e.contains("$jmespath") || {
            // method calls other than ones Rhai shares
            static M: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
            let re = M.get_or_init(|| regex::Regex::new(r"\.([A-Za-z_]+)\(").unwrap());
            re.captures_iter(e).any(|c| !matches!(&c[1], "len" | "contains" | "to_upper" | "to_lower" | "trim"))
        }
    });
    let note = js.then(|| format!("expression may use JavaScript that n8r doesn't run: {}", out.chars().take(120).collect::<String>()));
    (out, note)
}

// ------------------------------------------------------------------ helpers

fn s<'a>(p: &'a Value, k: &str) -> &'a str {
    p.get(k).and_then(|v| v.as_str()).unwrap_or("")
}

fn path<'a>(v: &'a Value, keys: &[&str]) -> &'a Value {
    let mut cur = v;
    for k in keys {
        cur = cur.get(*k).unwrap_or(&Value::Null);
    }
    cur
}

fn num(v: &Value) -> Option<f64> {
    v.as_f64().or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))
}

/// `[{name, value}]` lists in n8n's various shapes → n8r fields (expressions translated).
fn pairs(v: &Value, notes: &mut Vec<String>) -> Value {
    let list = v.as_array().cloned().unwrap_or_default();
    Value::Array(
        list.iter()
            .filter(|p| !s(p, "name").is_empty())
            .map(|p| {
                let (val, n) = expr(p.get("value").unwrap_or(&Value::Null));
                notes.extend(n);
                json!({ "name": s(p, "name"), "value": crate::expr::value_to_string(&val) })
            })
            .collect(),
    )
}

/// n8n condition operator → n8r compare op.
fn op_name(t: &str, op: &str) -> Option<&'static str> {
    Some(match (t, op) {
        (_, "equals") | (_, "equal") => "equals",
        (_, "notEquals") | (_, "notEqual") => "notEquals",
        (_, "contains") => "contains",
        (_, "notContains") => "notContains",
        (_, "startsWith") => "startsWith",
        (_, "endsWith") => "endsWith",
        (_, "gt") | (_, "larger") | (_, "after") => "gt",
        (_, "gte") | (_, "largerEqual") | (_, "afterOrEquals") => "gte",
        (_, "lt") | (_, "smaller") | (_, "before") => "lt",
        (_, "lte") | (_, "smallerEqual") | (_, "beforeOrEquals") => "lte",
        (_, "empty") | (_, "isEmpty") | (_, "notExists") => "isEmpty",
        (_, "notEmpty") | (_, "isNotEmpty") | (_, "exists") => "isNotEmpty",
        (_, "regex") => "regex",
        ("boolean", "true") => "isTrue",
        ("boolean", "false") => "isFalse",
        _ => return None,
    })
}

/// A condition as (left, op, right) with expressions translated.
struct Cond {
    left: String,
    op: &'static str,
    right: String,
}

/// IF v2+/Filter conditions or IF v1 conditions. Returns (conditions, combine with AND?).
fn conditions(p: &Value, notes: &mut Vec<String>) -> Result<(Vec<Cond>, bool)> {
    let mut out = vec![];
    let and;
    if let Some(list) = path(p, &["conditions", "conditions"]).as_array() {
        and = s(&p["conditions"], "combinator") != "or";
        for c in list {
            let t = s(&c["operator"], "type");
            let opn = s(&c["operator"], "operation");
            let op = op_name(t, opn).ok_or_else(|| anyhow!("condition operator '{t} {opn}' has no n8r equivalent"))?;
            let (l, n1) = expr(&c["leftValue"]);
            let (r, n2) = expr(&c["rightValue"]);
            notes.extend(n1);
            notes.extend(n2);
            out.push(Cond { left: crate::expr::value_to_string(&l), op, right: crate::expr::value_to_string(&r) });
        }
    } else {
        and = s(p, "combineOperation") != "any";
        for t in ["string", "number", "boolean", "dateTime"] {
            for c in path(p, &["conditions", t]).as_array().cloned().unwrap_or_default() {
                let opn = if s(&c, "operation").is_empty() { "equal" } else { s(&c, "operation") };
                let op = op_name(t, opn).ok_or_else(|| anyhow!("condition operator '{t} {opn}' has no n8r equivalent"))?;
                let (l, n1) = expr(&c["value1"]);
                let (r, n2) = expr(c.get("value2").unwrap_or(&Value::Null));
                notes.extend(n1);
                notes.extend(n2);
                let (op, right) = if t == "boolean" && op == "equals" {
                    (if r.as_bool() == Some(false) || crate::expr::value_to_string(&r) == "false" { "isFalse" } else { "isTrue" }, String::new())
                } else {
                    (op, crate::expr::value_to_string(&r))
                };
                out.push(Cond { left: crate::expr::value_to_string(&l), op, right });
            }
        }
    }
    Ok((out, and))
}

/// Several simple comparisons → one boolean expression for an n8r If (isTrue).
fn combined_expression(conds: &[Cond], and: bool) -> Option<String> {
    let operand = |x: &str| -> Option<String> {
        let t = x.trim();
        if let Some(inner) = t.strip_prefix("{{").and_then(|r| r.strip_suffix("}}")) {
            if inner.contains("{{") {
                return None;
            }
            return Some(format!("({})", inner.trim()));
        }
        if t.contains("{{") {
            return None;
        }
        if t.parse::<f64>().is_ok() {
            return Some(t.to_string());
        }
        Some(format!("\"{}\"", t.replace('\\', "\\\\").replace('"', "\\\"")))
    };
    let mut parts = vec![];
    for c in conds {
        let sym = match c.op {
            "equals" => "==",
            "notEquals" => "!=",
            "gt" => ">",
            "gte" => ">=",
            "lt" => "<",
            "lte" => "<=",
            _ => return None,
        };
        parts.push(format!("{} {sym} {}", operand(&c.left)?, operand(&c.right)?));
    }
    Some(format!("{{{{ {} }}}}", parts.join(if and { " && " } else { " || " })))
}

fn schedule_cron(p: &Value, notes: &mut Vec<String>) -> Result<String> {
    // Schedule Trigger (rule.interval) or the old Cron node (triggerTimes.item)
    if let Some(list) = path(p, &["rule", "interval"]).as_array() {
        if list.len() > 1 {
            notes.push("only the first of several schedule rules was imported — add more Schedule Triggers for the others".into());
        }
        let r = list.first().cloned().unwrap_or(json!({}));
        let n = |k: &str, d: i64| num(&r[k]).map(|v| v as i64).unwrap_or(d);
        let field = if s(&r, "field").is_empty() { "days" } else { s(&r, "field") };
        return Ok(match field {
            "cronExpression" => s(&r, "expression").to_string(),
            "seconds" => format!("*/{} * * * * *", n("secondsInterval", 30)),
            "minutes" => format!("0 */{} * * * *", n("minutesInterval", 5)),
            "hours" => format!("0 {} */{} * * *", n("triggerAtMinute", 0), n("hoursInterval", 1)),
            "days" => format!("0 {} {} */{} * *", n("triggerAtMinute", 0), n("triggerAtHour", 0), n("daysInterval", 1)),
            "weeks" => {
                let days: Vec<String> = r["triggerAtDay"].as_array().map(|a| a.iter().filter_map(num).map(|d| (d as i64).to_string()).collect()).unwrap_or_default();
                if n("weeksInterval", 1) > 1 {
                    notes.push("'every N weeks' was imported as every week".into());
                }
                format!("0 {} {} * * {}", n("triggerAtMinute", 0), n("triggerAtHour", 0), if days.is_empty() { "0".into() } else { days.join(",") })
            }
            "months" => format!("0 {} {} {} */{} *", n("triggerAtMinute", 0), n("triggerAtHour", 0), n("triggerAtDayOfMonth", 1), n("monthsInterval", 1)),
            other => bail!("schedule interval '{other}' isn't supported"),
        });
    }
    let item = path(p, &["triggerTimes", "item"]).as_array().and_then(|a| a.first()).cloned().unwrap_or(json!({ "mode": "everyDay" }));
    let n = |k: &str, d: i64| num(&item[k]).map(|v| v as i64).unwrap_or(d);
    Ok(match s(&item, "mode") {
        "everyMinute" => "0 * * * * *".into(),
        "everyHour" => format!("0 {} * * * *", n("minute", 0)),
        "everyDay" | "" => format!("0 {} {} * * *", n("minute", 0), n("hour", 14)),
        "everyWeek" => format!("0 {} {} * * {}", n("minute", 0), n("hour", 14), n("weekday", 1)),
        "everyMonth" => format!("0 {} {} {} * *", n("minute", 0), n("hour", 14), n("dayOfMonth", 1)),
        "everyX" => match s(&item, "unit") {
            "minutes" => format!("0 */{} * * * *", n("value", 2)),
            _ => format!("0 0 */{} * * *", n("value", 2)),
        },
        "custom" => s(&item, "cronExpression").to_string(),
        other => bail!("cron mode '{other}' isn't supported"),
    })
}

// ------------------------------------------------------------------ node translation

/// Result of translating one n8n node.
struct Mapped {
    node_type: String,
    params: Map<String, Value>,
    /// n8n output index → n8r output index (None = drop that connection).
    outputs: fn(usize) -> Option<usize>,
}

fn same(i: usize) -> Option<usize> {
    Some(i)
}
fn first_only(i: usize) -> Option<usize> {
    (i == 0).then_some(0)
}

fn map_node(n: &Value, notes: &mut Vec<String>, cred: &mut Option<(String, String)>) -> Result<Mapped> {
    let full = s(n, "type");
    let t = full.rsplit('.').next().unwrap_or(full);
    let p = n.get("parameters").cloned().unwrap_or(json!({}));
    let ver = num(&n["typeVersion"]).unwrap_or(1.0);
    let mut m = Map::new();
    let mut set = |k: &str, v: Value| {
        m.insert(k.to_string(), v);
    };
    let expr_notes = std::cell::RefCell::new(Vec::<String>::new());
    let x = |v: &Value| -> Value {
        let (y, note) = expr(v);
        if let Some(nn) = note {
            expr_notes.borrow_mut().push(nn);
        }
        y
    };
    let public = json!("public");
    // credential: (n8n credential type, name)
    if let Some((ct, c)) = n["credentials"].as_object().and_then(|o| o.iter().next()) {
        *cred = Some((ct.clone(), c["name"].as_str().unwrap_or("").to_string()));
    }
    let typ = match t {
        "manualTrigger" => "manualTrigger",
        "start" => "manualTrigger",
        "webhook" => {
            set("path", json!(s(&p, "path").trim_matches('/')));
            let m_ = s(&p, "httpMethod");
            set("httpMethod", json!(if m_.is_empty() { "GET" } else { m_ }));
            let auth = s(&p, "authentication");
            if auth.is_empty() || auth == "none" {
                set("authentication", json!("none"));
                notes.push("the webhook had no authentication in n8n either — consider adding a Header Auth credential".into());
            } else {
                set("authentication", json!("headerAuth"));
                if auth != "headerAuth" {
                    notes.push(format!("n8n used {auth} authentication; n8r webhooks use Header Auth — choose a Header Auth credential"));
                }
            }
            let rm = s(&p, "responseMode");
            set("responseMode", json!(if rm == "onReceived" { "onReceived" } else { "lastNode" }));
            if rm == "responseNode" {
                notes.push("'Respond to Webhook' isn't separate in n8r: the webhook answers with the last node's output".into());
            }
            "webhook"
        }
        "scheduleTrigger" | "cron" => {
            set("cron", json!(schedule_cron(&p, notes)?));
            "schedule"
        }
        "httpRequest" => {
            let method = if ver >= 3.0 { s(&p, "method") } else { s(&p, "requestMethod") };
            set("method", json!(if method.is_empty() { "GET" } else { method }));
            set("url", x(&p["url"]));
            if ver >= 3.0 {
                if p["sendHeaders"] == true {
                    set("headers", pairs(path(&p, &["headerParameters", "parameters"]), notes));
                }
                if p["sendQuery"] == true {
                    set("query", pairs(path(&p, &["queryParameters", "parameters"]), notes));
                }
                if p["sendBody"] == true {
                    match s(&p, "contentType") {
                        "form-urlencoded" | "multipart-form-data" => {
                            let fields = pairs(path(&p, &["bodyParameters", "parameters"]), notes);
                            let obj: Map<String, Value> = fields.as_array().unwrap().iter().map(|f| (f["name"].as_str().unwrap().to_string(), f["value"].clone())).collect();
                            set("bodyType", json!("form"));
                            set("body", json!(serde_json::to_string_pretty(&obj)?));
                            if s(&p, "contentType") == "multipart-form-data" {
                                notes.push("multipart body was imported as a URL-encoded form".into());
                            }
                        }
                        "raw" => {
                            set("bodyType", json!("raw"));
                            set("body", x(&p["body"]));
                        }
                        "binaryData" => {
                            set("bodyType", json!("file"));
                            set("bodyFileField", json!("file"));
                            notes.push(format!("sends a file: n8n's binary property '{}' is the item field 'file' in n8r — check the field", if s(&p, "inputDataFieldName").is_empty() { "data" } else { s(&p, "inputDataFieldName") }));
                        }
                        _ => {
                            set("bodyType", json!("json"));
                            if s(&p, "specifyBody") == "json" {
                                set("body", x(&p["jsonBody"]));
                            } else {
                                let fields = pairs(path(&p, &["bodyParameters", "parameters"]), notes);
                                let obj: Map<String, Value> = fields.as_array().unwrap().iter().map(|f| (f["name"].as_str().unwrap().to_string(), f["value"].clone())).collect();
                                set("body", json!(serde_json::to_string_pretty(&obj)?));
                            }
                        }
                    }
                }
                if let Some(ms) = num(path(&p, &["options", "timeout"])) {
                    set("timeout", json!((ms / 1000.0).ceil().max(1.0)));
                }
                match s(path(&p, &["options", "response", "response"]), "responseFormat") {
                    "file" => set("responseFormat", json!("file")),
                    "text" => set("responseFormat", json!("text")),
                    "json" => set("responseFormat", json!("json")),
                    _ => {}
                }
                if path(&p, &["options", "response", "response", "fullResponse"]) == &json!(true) {
                    set("fullResponse", json!(true));
                }
            } else {
                set("headers", pairs(path(&p, &["headerParametersUi", "parameter"]), notes));
                set("query", pairs(path(&p, &["queryParametersUi", "parameter"]), notes));
                if s(&p, "responseFormat") == "file" {
                    set("responseFormat", json!("file"));
                }
                if p["jsonParameters"] == true && !s(&p, "bodyParametersJson").is_empty() {
                    set("bodyType", json!("json"));
                    set("body", x(&p["bodyParametersJson"]));
                } else if let Some(bp) = path(&p, &["bodyParametersUi", "parameter"]).as_array().filter(|a| !a.is_empty()) {
                    let fields = pairs(&json!(bp), notes);
                    let obj: Map<String, Value> = fields.as_array().unwrap().iter().map(|f| (f["name"].as_str().unwrap().to_string(), f["value"].clone())).collect();
                    set("bodyType", json!("json"));
                    set("body", json!(serde_json::to_string_pretty(&obj)?));
                }
            }
            if !s(&p, "authentication").is_empty() && s(&p, "authentication") != "none" {
                notes.push("the request used an n8n credential — pick an n8r credential (secrets aren't exported by n8n)".into());
            }
            "httpRequest"
        }
        "set" => {
            let mut fields = vec![];
            if let Some(a) = path(&p, &["assignments", "assignments"]).as_array() {
                for f in a {
                    let (v, nn) = expr(&f["value"]);
                    notes.extend(nn);
                    fields.push(json!({ "name": s(f, "name"), "value": crate::expr::value_to_string(&v) }));
                }
            } else if let Some(a) = path(&p, &["fields", "values"]).as_array() {
                for f in a {
                    let v = ["stringValue", "numberValue", "booleanValue", "arrayValue", "objectValue"].iter().find_map(|k| f.get(*k)).cloned().unwrap_or(Value::Null);
                    let (v, nn) = expr(&v);
                    notes.extend(nn);
                    fields.push(json!({ "name": s(f, "name"), "value": crate::expr::value_to_string(&v) }));
                }
            } else if p["values"].is_object() {
                for t in ["string", "number", "boolean"] {
                    for f in path(&p, &["values", t]).as_array().cloned().unwrap_or_default() {
                        let (v, nn) = expr(&f["value"]);
                        notes.extend(nn);
                        fields.push(json!({ "name": s(&f, "name"), "value": crate::expr::value_to_string(&v) }));
                    }
                }
            }
            if s(&p, "mode") == "raw" {
                bail!("Edit Fields in JSON mode can't be imported (rebuild it with fields)");
            }
            set("fields", json!(fields));
            let keep_only = if ver >= 3.0 {
                p["includeOtherFields"] != true && s(&p, "include") != "all" || s(&p, "include") == "none"
            } else {
                p["keepOnlySet"] == true
            };
            set("keepOnlySet", json!(keep_only));
            "set"
        }
        "if" | "filter" => {
            let (conds, and) = conditions(&p, notes)?;
            match conds.as_slice() {
                [] => bail!("the condition is empty"),
                [c] => {
                    set("value1", json!(c.left));
                    set("operation", json!(c.op));
                    set("value2", json!(c.right));
                }
                many => {
                    let e = combined_expression(many, and).ok_or_else(|| anyhow!("{} conditions with text operators can't be combined into one n8r If — split it into several If nodes", many.len()))?;
                    set("value1", json!(e));
                    set("operation", json!("isTrue"));
                    set("value2", json!(""));
                    notes.push(format!("{} conditions were combined into one expression: {e}", many.len()));
                }
            }
            if t == "filter" {
                notes.push("Filter became an If: items that don't match leave on the 'false' output (unconnected)".into());
            }
            "if"
        }
        "switch" => {
            if s(&p, "mode") == "expression" {
                bail!("Switch in expression mode can't be imported");
            }
            let rules = path(&p, &["rules", "values"]).as_array().or_else(|| path(&p, &["rules", "rules"]).as_array()).cloned().unwrap_or_default();
            let mut value = None;
            let mut op = None;
            let mut out_rules = vec![];
            for (i, r) in rules.iter().enumerate() {
                let (conds, _) = if r["conditions"].is_object() { conditions(r, notes)? } else {
                    // Switch v1/v2: rules.rules[{operation, value2, output}], value1 at node level
                    let (l, _) = expr(&p["value1"]);
                    let (rv, _) = expr(&r["value2"]);
                    (vec![Cond { left: crate::expr::value_to_string(&l), op: op_name("string", s(r, "operation")).unwrap_or("equals"), right: crate::expr::value_to_string(&rv) }], true)
                };
                let [c] = conds.as_slice() else { bail!("switch rule {} has several conditions — not supported", i + 1) };
                if value.as_ref().is_some_and(|v| *v != c.left) || op.is_some_and(|o| o != c.op) {
                    bail!("switch rules test different values or operators — n8r's Switch compares one value with one operator");
                }
                value = Some(c.left.clone());
                op = Some(c.op);
                let name = if r["renameOutput"] == true && !s(r, "outputKey").is_empty() { s(r, "outputKey").to_string() } else { format!("{}", c.right) };
                out_rules.push(json!({ "name": name, "value": c.right }));
            }
            set("value", json!(value.unwrap_or_default()));
            set("operation", json!(op.unwrap_or("equals")));
            set("rules", json!(out_rules));
            let fb = s(path(&p, &["options"]), "fallbackOutput");
            set("fallback", json!(fb == "extra" || fb.is_empty() && ver < 3.0));
            set("sendToAll", json!(path(&p, &["options", "allMatchingOutputs"]) == &json!(true)));
            "switch"
        }
        "merge" => {
            let mode = s(&p, "mode");
            let by = s(&p, "combineBy");
            let m_ = match (mode, by) {
                ("" | "append", _) => "append",
                ("combine", "combineByPosition") | ("mergeByIndex", _) | ("combineByPosition", _) => "combineByPosition",
                _ => bail!("Merge mode '{mode}{}' can't be imported (n8r merges by appending or by position)", if by.is_empty() { String::new() } else { format!(" / {by}") }),
            };
            set("mode", json!(m_));
            "merge"
        }
        "wait" => {
            let resume = s(&p, "resume");
            match resume {
                "specificTime" => set("until", x(&p["dateTime"])),
                "" | "timeInterval" => {
                    let amount = num(&p["amount"]).unwrap_or(1.0);
                    let mult = match s(&p, "unit") {
                        "minutes" => 60.0,
                        "hours" => 3600.0,
                        "days" => 86400.0,
                        _ => 1.0,
                    };
                    set("seconds", json!(amount * mult));
                }
                other => bail!("Wait 'resume on {other}' isn't supported"),
            }
            "wait"
        }
        "splitInBatches" => {
            set("batchSize", json!(num(&p["batchSize"]).unwrap_or(10.0)));
            if ver < 3.0 {
                notes.push("Loop Over Items v1/v2: n8r's loop has 'done' and 'loop' outputs — reconnect the loop-back and remove any noItemsLeft check".into());
            }
            "splitInBatches"
        }
        "executeWorkflow" => {
            let (id, _) = expr(&p["workflowId"]);
            let name = path(&p, &["workflowId", "cachedResultName"]).as_str().unwrap_or("");
            set("workflowId", json!(format!("n8n:{}|{name}", crate::expr::value_to_string(&id))));
            set("mode", json!(if s(&p, "mode") == "each" { "each" } else { "once" }));
            "executeWorkflow"
        }
        "executeWorkflowTrigger" => "workflowTrigger",
        "errorTrigger" => "errorTrigger",
        "noOp" => "noOp",
        "respondToWebhook" => {
            notes.push("Respond to Webhook became a pass-through: n8r webhooks answer with the last node's output".into());
            "noOp"
        }
        "emailSend" => {
            set("to", x(&p["toEmail"]));
            set("cc", x(&p["ccEmail"]));
            set("bcc", x(&p["bccEmail"]));
            set("subject", x(&p["subject"]));
            let fmt = s(&p, "emailFormat");
            let html = fmt == "html" || fmt == "both" || (fmt.is_empty() && !s(&p, "html").is_empty());
            set("format", json!(if html { "html" } else { "text" }));
            set("body", x(if html { &p["html"] } else { &p["text"] }));
            if !path(&p, &["options", "replyTo"]).is_null() {
                set("replyTo", x(path(&p, &["options", "replyTo"])));
            }
            if !s(&p, "attachments").is_empty() || !path(&p, &["options", "attachments"]).is_null() {
                notes.push("attachments aren't sent by n8r's Send Email yet".into());
            }
            "sendEmail"
        }
        "emailReadImap" => {
            set("mailbox", json!(if s(&p, "mailbox").is_empty() { "INBOX" } else { s(&p, "mailbox") }));
            set("markRead", json!(s(&p, "postProcessAction") != "nothing"));
            "emailTrigger"
        }
        "slack" => {
            if !matches!(s(&p, "operation"), "" | "post") {
                bail!("Slack operation '{}' isn't supported (n8r posts messages)", s(&p, "operation"));
            }
            set("channel", x(if p["channelId"].is_null() { &p["channel"] } else { &p["channelId"] }));
            set("text", x(&p["text"]));
            "slack"
        }
        "microsoftTeams" => {
            set("text", x(if p["message"].is_null() { &p["text"] } else { &p["message"] }));
            notes.push("n8r posts to Teams through an incoming-webhook / Workflows URL — create a Teams webhook credential".into());
            "teams"
        }
        "postgres" => return map_postgres(&p, ver, notes),
        "postgresTrigger" => {
            if s(&p, "triggerMode") == "listenTrigger" {
                set("mode", json!("channel"));
                set("channel", x(&p["channelName"]));
            } else {
                set("mode", json!("rowChanges"));
                set("schema", x(if p["schema"].is_null() { &public } else { &p["schema"] }));
                set("table", x(&p["tableName"]));
                set("events", json!(match s(&p, "firesOn") { "UPDATE" => "update", "DELETE" => "delete", _ => "insert" }));
            }
            "postgresTrigger"
        }
        "mySql" | "microsoftSql" => {
            if s(&p, "operation") != "executeQuery" {
                bail!("{t} operation '{}' isn't supported — use Execute query", s(&p, "operation"));
            }
            set("operation", json!("select"));
            set("query", x(&p["query"]));
            notes.push("check the SQL: n8r never puts expressions into SQL text — move values into Parameters (? for MySQL, @P1 for SQL Server)".into());
            "sql"
        }
        "ftp" => {
            if s(&p, "protocol") != "sftp" {
                bail!("plain FTP isn't supported (n8r supports SFTP)");
            }
            let op = s(&p, "operation");
            set("operation", json!(match op { "" | "download" => "download", "upload" => "upload", "list" => "list", "rename" => "rename", "delete" => "delete", other => bail!("SFTP operation '{other}' isn't supported") }));
            set("path", x(if op == "rename" { &p["oldPath"] } else { &p["path"] }));
            if op == "rename" {
                set("newPath", x(&p["newPath"]));
            }
            if op == "upload" {
                set("encoding", json!("base64"));
                set("content", json!("{{ $json.file.data }}"));
                notes.push("uploads the item's 'file' field (n8n used the binary property)".into());
            }
            "sftp"
        }
        "readWriteFile" => {
            if s(&p, "operation") == "write" {
                set("operation", json!("write"));
                set("path", x(&p["fileName"]));
                set("fileField", json!("file"));
            } else {
                set("operation", json!("read"));
                set("path", x(&p["fileSelector"]));
            }
            notes.push("files must be inside N8R_FILE_DIRS; n8n's binary property 'data' is the item field 'file' in n8r".into());
            "localFiles"
        }
        "extractFromFile" | "spreadsheetFile" if t == "extractFromFile" || s(&p, "operation") != "toFile" => {
            set("fileField", json!("file"));
            let op = s(&p, "operation");
            if matches!(op, "csv" | "xlsx" | "xls" | "ods" | "" | "fromFile") {
                set("outputMode", json!("rows"));
            }
            notes.push("reads the item field 'file' (n8n binary property 'data') — set File field to where your file is, e.g. attachments.0".into());
            "extractDocument"
        }
        "convertToFile" | "spreadsheetFile" => {
            let op = if t == "spreadsheetFile" { s(&p, "fileFormat") } else { s(&p, "operation") };
            let fmt = match op {
                "csv" => "csv",
                "toJson" | "json" => "json",
                "toText" | "text" => "text",
                _ => "xlsx",
            };
            set("format", json!(fmt));
            let name = path(&p, &["options", "fileName"]);
            if !name.is_null() {
                set("fileName", x(name));
            }
            "convertToFile"
        }
        "stickyNote" => bail!("sticky note"),
        "code" | "function" | "functionItem" => {
            let js = [s(&p, "jsCode"), s(&p, "functionCode"), s(&p, "pythonCode")].into_iter().find(|c| !c.is_empty()).unwrap_or("");
            let lang = if !s(&p, "pythonCode").is_empty() { "Python" } else { "JavaScript" };
            let commented: String = js.lines().map(|l| format!("// {l}\n")).collect();
            set("code", json!(format!("// Imported from n8n: this {lang} code must be rewritten in Rhai (the Copilot can help).\n// Original code:\n{commented}throw \"'{}' still has n8n {lang} code — rewrite it in Rhai\";", s(n, "name").replace('"', "'"))));
            notes.push(format!("{lang} code must be rewritten in Rhai — the original is kept as comments; until then the node stops the workflow"));
            "code"
        }
        _ if full.starts_with("@n8n/n8n-nodes-langchain.") => return map_langchain(t, &p, notes),
        "openAi" => {
            set("operation", json!("prompt"));
            set("instructions", json!("Answer the request in the text."));
            set("text", x(if p["prompt"].is_null() { &p["text"] } else { &p["prompt"] }));
            notes.push("OpenAI became n8r's AI node (model from Settings → AI Copilot, PHI rules apply); the answer is $json.ai".into());
            "ai"
        }
        _ => bail!("no n8r equivalent for {full}"),
    };
    notes.extend(expr_notes.into_inner());
    let outputs: fn(usize) -> Option<usize> = match typ {
        "if" | "switch" | "splitInBatches" => same,
        _ => first_only,
    };
    Ok(Mapped { node_type: typ.into(), params: m, outputs })
}

fn map_postgres(p: &Value, ver: f64, notes: &mut Vec<String>) -> Result<Mapped> {
    let mut m = Map::new();
    let x = |v: &Value, notes: &mut Vec<String>| {
        let (y, n) = expr(v);
        notes.extend(n);
        y
    };
    let op = s(p, "operation");
    let op = if op.is_empty() { "insert" } else { op };
    match op {
        "executeQuery" => {
            m.insert("operation".into(), json!("executeQuery"));
            m.insert("query".into(), x(&p["query"], notes));
            let repl = path(p, &["options", "queryReplacement"]);
            let list: Vec<Value> = match repl {
                Value::String(r) if !r.trim().is_empty() => split_top_level(r.strip_prefix('=').unwrap_or(r)).into_iter().map(|v| json!({ "name": "", "value": expr_str(&format!("={}", v.trim())).0 })).collect(),
                Value::Array(a) => a.iter().map(|v| json!({ "name": "", "value": crate::expr::value_to_string(&x(v, notes)) })).collect(),
                _ => vec![],
            };
            if !list.is_empty() {
                m.insert("params".into(), json!(list));
            }
            let q = crate::expr::value_to_string(&m["query"]);
            if q.contains("{{") {
                notes.push("the SQL contains expressions — n8r never puts values into SQL text: use $1, $2… and Parameters".into());
            }
        }
        "select" | "insert" | "update" | "upsert" | "deleteTable" | "delete" => {
            m.insert("operation".into(), json!(match op { "deleteTable" | "delete" => "delete", o => o }));
            let public = json!("public");
            m.insert("schema".into(), x(if p["schema"].is_null() { &public } else { &p["schema"] }, notes));
            m.insert("table".into(), x(&p["table"], notes));
            if op == "deleteTable" && s(p, "deleteCommand") != "delete" && !s(p, "deleteCommand").is_empty() {
                bail!("PostgreSQL '{}' (truncate/drop) isn't imported on purpose", s(p, "deleteCommand"));
            }
            let conds: Vec<Value> = path(p, &["where", "values"])
                .as_array()
                .cloned()
                .unwrap_or_default()
                .iter()
                .map(|w| {
                    let opn = match s(w, "condition") {
                        "" | "equal" => "=",
                        "!=" => "!=",
                        "LIKE" => "LIKE",
                        ">" => ">",
                        "<" => "<",
                        ">=" => ">=",
                        "<=" => "<=",
                        "IS NULL" => "IS NULL",
                        "IS NOT NULL" => "IS NOT NULL",
                        other => other,
                    };
                    json!({ "column": s(w, "column"), "op": opn, "value": crate::expr::value_to_string(&expr(&w["value"]).0) })
                })
                .collect();
            if !conds.is_empty() {
                m.insert("conditions".into(), json!(conds));
                m.insert("combine".into(), json!(if s(p, "combineConditions") == "OR" { "OR" } else { "AND" }));
            }
            if op == "select" {
                m.insert("limit".into(), json!(if p["returnAll"] == true { 0.0 } else { num(&p["limit"]).unwrap_or(50.0) }));
                let sort: Vec<String> = path(p, &["sort", "values"]).as_array().cloned().unwrap_or_default().iter().map(|s_| format!("{} {}", s(s_, "column"), if s(s_, "direction").is_empty() { "ASC" } else { s(s_, "direction") })).collect();
                if !sort.is_empty() {
                    m.insert("sort".into(), json!(sort.join(", ")));
                }
            }
            if matches!(op, "insert" | "update" | "upsert") {
                let cols = &p["columns"];
                if ver >= 2.0 && s(cols, "mappingMode") == "defineBelow" {
                    let vals: Vec<Value> = cols["value"].as_object().map(|o| o.iter().map(|(k, v)| json!({ "name": k, "value": crate::expr::value_to_string(&expr(v).0) })).collect()).unwrap_or_default();
                    m.insert("columnMode".into(), json!("manual"));
                    m.insert("columns".into(), json!(vals));
                } else {
                    m.insert("columnMode".into(), json!("auto"));
                    if ver < 2.0 && cols.is_string() {
                        notes.push(format!("n8n v1 wrote only columns '{}' — n8r writes every item field that matches a column", s(p, "columns")));
                    }
                }
                let keys: Vec<String> = cols["matchingColumns"].as_array().map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect()).unwrap_or_default();
                let keys = if keys.is_empty() && !s(p, "updateKey").is_empty() { vec![s(p, "updateKey").to_string()] } else { keys };
                if !keys.is_empty() {
                    m.insert("matchColumns".into(), json!(keys.join(", ")));
                }
            }
        }
        other => bail!("PostgreSQL operation '{other}' isn't supported"),
    }
    Ok(Mapped { node_type: "postgres".into(), params: m, outputs: first_only })
}

/// Splits `a, {{ f(x, y) }}, b` at commas outside `{{ }}`.
fn split_top_level(s: &str) -> Vec<String> {
    let mut out = vec![];
    let mut depth = 0i32;
    let mut cur = String::new();
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '{' && chars.get(i + 1) == Some(&'{') {
            depth += 1;
            cur.push_str("{{");
            i += 2;
            continue;
        }
        if chars[i] == '}' && chars.get(i + 1) == Some(&'}') {
            depth -= 1;
            cur.push_str("}}");
            i += 2;
            continue;
        }
        if chars[i] == ',' && depth == 0 {
            out.push(std::mem::take(&mut cur));
        } else {
            cur.push(chars[i]);
        }
        i += 1;
    }
    if !cur.trim().is_empty() {
        out.push(cur);
    }
    out.into_iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()
}

fn map_langchain(t: &str, p: &Value, notes: &mut Vec<String>) -> Result<Mapped> {
    let mut m = Map::new();
    let x = |v: &Value, notes: &mut Vec<String>| {
        let (y, n) = expr(v);
        notes.extend(n);
        y
    };
    let prompt = |p: &Value, notes: &mut Vec<String>| -> Value {
        if s(p, "promptType") == "define" || !p["text"].is_null() {
            x(&p["text"], notes)
        } else {
            json!("{{ $json.chatInput }}")
        }
    };
    let typ = match t {
        "agent" => {
            m.insert("prompt".into(), prompt(p, notes));
            m.insert("system".into(), x(path(p, &["options", "systemMessage"]), notes));
            if let Some(steps) = num(path(p, &["options", "maxIterations"])) {
                m.insert("maxSteps".into(), json!(steps.min(20.0)));
            }
            m.insert("outputField".into(), json!("agent"));
            notes.push("the agent's answer is $json.agent.output in n8r (n8n: $json.output)".into());
            "aiAgent"
        }
        "chainLlm" | "openAi" => {
            m.insert("operation".into(), json!("prompt"));
            m.insert("instructions".into(), json!("Answer the request in the text."));
            m.insert("text".into(), prompt(p, notes));
            notes.push("became n8r's AI node; the answer is $json.ai (n8n: $json.text)".into());
            "ai"
        }
        "chainSummarization" => {
            m.insert("operation".into(), json!("summarize"));
            m.insert("text".into(), json!("{{ $json.text }}"));
            "ai"
        }
        "textClassifier" => {
            m.insert("operation".into(), json!("classify"));
            m.insert("text".into(), x(&p["inputText"], notes));
            let cats: Vec<String> = path(p, &["categories", "categories"]).as_array().cloned().unwrap_or_default().iter().map(|c| s(c, "category").to_string()).collect();
            m.insert("categories".into(), json!(cats.join(", ")));
            notes.push("n8n's classifier had one output per category; n8r puts the category in $json.ai.category — route with a Switch".into());
            "ai"
        }
        "informationExtractor" => {
            m.insert("operation".into(), json!("extract"));
            m.insert("text".into(), x(&p["text"], notes));
            let fields: Vec<Value> = path(p, &["attributes", "attributes"]).as_array().cloned().unwrap_or_default().iter().map(|a| json!({ "name": s(a, "name"), "value": s(a, "description") })).collect();
            m.insert("fields".into(), json!(fields));
            "ai"
        }
        "chatTrigger" => {
            m.insert("path".into(), json!("chat"));
            m.insert("httpMethod".into(), json!("POST"));
            m.insert("authentication".into(), json!("headerAuth"));
            notes.push("Chat Trigger became a webhook at /webhook/chat expecting {\"chatInput\": …} — choose a Header Auth credential".into());
            "webhook"
        }
        other => bail!("no n8r equivalent for the AI node {other}"),
    };
    Ok(Mapped { node_type: typ.into(), params: m, outputs: first_only })
}

/// n8n credential type → n8r credential type.
fn cred_type(n8n: &str) -> Option<&'static str> {
    Some(match n8n {
        "httpHeaderAuth" => "httpHeaderAuth",
        "smtp" => "smtp",
        "imap" => "imap",
        "postgres" => "postgres",
        "mySql" => "mysql",
        "microsoftSql" => "mssql",
        "slackApi" | "slackOAuth2Api" => "slackBot",
        "sftp" => "sftp",
        _ => return None,
    })
}

/// LangChain sub-nodes (models, memory, tools) fold into their agent.
fn is_sub_node(t: &str) -> bool {
    let t = t.rsplit('.').next().unwrap_or(t);
    t.starts_with("lm") && t.chars().nth(2).is_some_and(|c| c.is_uppercase())
        || t.starts_with("memory")
        || t.starts_with("tool")
        || t.starts_with("outputParser")
        || t.starts_with("embeddings")
        || t.starts_with("vectorStore")
        || t.starts_with("textSplitter")
        || t.starts_with("documentDefaultDataLoader")
        || t.ends_with("Tool")
}

/// Converts one n8n workflow.
pub fn convert(src: &Value, creds: &[CredRef]) -> Result<Converted> {
    let nodes = src["nodes"].as_array().ok_or_else(|| anyhow!("this isn't an n8n workflow (no nodes)"))?;
    let mut warnings: Vec<String> = vec![];
    let mut unsupported = vec![];
    let mut out_nodes: Vec<Node> = vec![];
    let mut by_name: HashMap<String, (String, fn(usize) -> Option<usize>)> = HashMap::new();
    let mut seen_ids = std::collections::HashSet::new();
    let mut stickies = 0;
    let mut sub_nodes: Vec<&Value> = vec![];
    for n in nodes {
        let name = s(n, "name").to_string();
        let full = s(n, "type");
        if full.ends_with(".stickyNote") {
            stickies += 1;
            continue;
        }
        if is_sub_node(full) {
            sub_nodes.push(n);
            continue;
        }
        let mut notes = vec![];
        let mut cred = None;
        let mut id = s(n, "id").to_string();
        if id.is_empty() || !seen_ids.insert(id.clone()) {
            id = uuid::Uuid::new_v4().to_string();
        }
        // n8r nodes are wider than n8n's: spread the layout out a little
        let position = n["position"].as_array().map(|p| [num(&p[0]).unwrap_or(0.0) * 1.3, num(&p[1]).unwrap_or(0.0) * 1.2]).unwrap_or([0.0, 0.0]);
        let (node_type, params, outputs, mut settings) = match map_node(n, &mut notes, &mut cred) {
            Ok(m) => (m.node_type, m.params, m.outputs, NodeSettings::default()),
            Err(e) => {
                let reason = format!("{e:#}");
                unsupported.push(format!("'{name}' ({full}): {reason}"));
                let original = serde_json::to_string_pretty(&n["parameters"]).unwrap_or_default();
                let commented: String = original.lines().take(60).map(|l| format!("// {l}\n")).collect();
                let mut p = Map::new();
                p.insert(
                    "code".into(),
                    json!(format!(
                        "// Imported from n8n: {full} has no n8r equivalent ({reason}).\n// Replace this node. Original parameters:\n{commented}throw \"'{}' is a placeholder for the n8n node {full} — replace it\";",
                        name.replace('"', "'")
                    )),
                );
                let mut st = NodeSettings::default();
                st.notes = format!("⚠ Placeholder for n8n node {full}: {reason}");
                (String::from("code"), p, first_only as fn(usize) -> Option<usize>, st)
            }
        };
        // credentials: match an existing n8r credential by name and type
        let mut params = params;
        if let Some((ct, cname)) = cred {
            match cred_type(&ct) {
                Some(want) => match creds.iter().find(|c| c.name.eq_ignore_ascii_case(&cname) && (c.ctype == want || want == "slackBot" && c.ctype.starts_with("slack"))) {
                    Some(c) => {
                        let key = if node_type == "aiAgent" { "sqlCredentialId" } else { "credentialId" };
                        params.insert(key.into(), json!(c.id));
                    }
                    None => notes.push(format!("create a {want} credential (e.g. named '{cname}') and select it — n8n exports don't include secrets")),
                },
                None if node_type != "code" => notes.push(format!("n8n credential '{cname}' ({ct}) has no n8r equivalent — choose a suitable credential")),
                None => {}
            }
        }
        if settings.notes.is_empty() && node_type == "code" && (full.ends_with(".code") || full.ends_with(".function") || full.ends_with(".functionItem")) {
            settings.notes = "⚠ n8n code to rewrite in Rhai (original kept as comments)".into();
        }
        if n["disabled"] == true {
            notes.push("was disabled in n8n".into());
        }
        if n["retryOnFail"] == true {
            settings.retry_on_fail = true;
            settings.max_tries = num(&n["maxTries"]).unwrap_or(3.0) as u32;
            settings.wait_between_tries = num(&n["waitBetweenTries"]).unwrap_or(1000.0) as u64;
        }
        if matches!(s(n, "onError"), "continueRegularOutput" | "continueErrorOutput") || n["continueOnFail"] == true {
            settings.on_error = "continue".into();
            if s(n, "onError") == "continueErrorOutput" {
                notes.push("n8n's separate error output became 'continue': failed items carry an `error` field on the normal output".into());
            }
        }
        if !s(n, "notes").is_empty() && settings.notes.is_empty() {
            settings.notes = s(n, "notes").to_string();
        }
        notes.sort();
        notes.dedup();
        for nn in notes {
            warnings.push(format!("'{name}': {nn}"));
        }
        by_name.insert(name.clone(), (id.clone(), outputs));
        out_nodes.push(Node { id, name, node_type, position, parameters: params, disabled: n["disabled"] == true, settings });
    }

    // fold LangChain sub-nodes into their agent / chain
    let conns = src["connections"].as_object().cloned().unwrap_or_default();
    for sub in sub_nodes {
        let sname = s(sub, "name");
        let st = s(sub, "type").rsplit('.').next().unwrap_or("");
        let targets: Vec<String> = conns
            .get(sname)
            .and_then(|c| c.as_object())
            .map(|o| o.iter().filter(|(k, _)| k.starts_with("ai_")).flat_map(|(_, v)| v.as_array().cloned().unwrap_or_default()).flat_map(|a| a.as_array().cloned().unwrap_or_default()).filter_map(|e| e["node"].as_str().map(String::from)).collect())
            .unwrap_or_default();
        let sp = &sub["parameters"];
        for target in targets {
            let Some(node) = out_nodes.iter_mut().find(|n| n.name == target) else { continue };
            let model = s(sp, "model");
            let model = if model.is_empty() { sp["model"]["value"].as_str().unwrap_or("") } else { model };
            if st == "lmChatOllama" || st == "lmOllama" {
                if !model.is_empty() {
                    node.parameters.insert("localModel".into(), json!(model));
                }
            } else if st.starts_with("lmChat") || st.starts_with("lm") {
                if !model.is_empty() {
                    node.parameters.insert("cloudModel".into(), json!(model));
                }
                warnings.push(format!("'{}': model '{model}' from {st} — n8r uses the AI settings (cloud models only where PHI protection allows)", node.name));
            } else if st.starts_with("memory") && node.node_type == "aiAgent" {
                node.parameters.insert("memory".into(), json!("session"));
                let key = if s(sp, "sessionIdType") == "customKey" { crate::expr::value_to_string(&expr(&sp["sessionKey"]).0) } else { "{{ $json.sessionId }}".into() };
                node.parameters.insert("sessionKey".into(), json!(key));
            } else if st == "toolWorkflow" && node.node_type == "aiAgent" {
                let (id, _) = expr(&sp["workflowId"]);
                let wname = path(sp, &["workflowId", "cachedResultName"]).as_str().unwrap_or("");
                let mut tools = node.parameters.get("tools").and_then(|t| t.as_array()).cloned().unwrap_or_default();
                tools.push(json!({ "workflowId": format!("n8n:{}|{wname}", crate::expr::value_to_string(&id)), "name": s(sp, "name"), "description": s(sp, "description") }));
                node.parameters.insert("tools".into(), json!(tools));
            } else if (st == "toolHttpRequest" || st == "httpRequestTool") && node.node_type == "aiAgent" {
                node.parameters.insert("httpGet".into(), json!(true));
                warnings.push(format!("'{}': the HTTP tool became n8r's web GET tool (GET only, outbound policy applies)", node.name));
            } else if st.starts_with("postgres") && node.node_type == "aiAgent" {
                if let Some(c) = sub["credentials"].as_object().and_then(|o| o.values().next()).and_then(|c| c["name"].as_str()).and_then(|cn| creds.iter().find(|c| c.ctype == "postgres" && c.name.eq_ignore_ascii_case(cn))) {
                    node.parameters.insert("sqlCredentialId".into(), json!(c.id));
                } else {
                    warnings.push(format!("'{}': choose a PostgreSQL credential for the read-only SQL tool", node.name));
                }
            } else {
                warnings.push(format!("'{}': sub-node '{sname}' ({st}) was dropped — n8r has no equivalent", node.name));
            }
        }
    }

    // connections: {"Source": {"main": [[{node, type, index}], …]}}
    let mut connections = vec![];
    let mut dropped = 0;
    for (src_name, outs) in &conns {
        let Some((src_id, map_out)) = by_name.get(src_name).cloned() else { continue };
        for (kind, list) in outs.as_object().cloned().unwrap_or_default() {
            if kind != "main" {
                continue;
            }
            for (out_idx, targets) in list.as_array().cloned().unwrap_or_default().iter().enumerate() {
                for t in targets.as_array().cloned().unwrap_or_default() {
                    let Some((tgt_id, _)) = by_name.get(s(&t, "node")) else { continue };
                    match map_out(out_idx) {
                        Some(o) => connections.push(Connection { source: src_id.clone(), source_output: o, target: tgt_id.clone(), target_input: num(&t["index"]).unwrap_or(0.0) as usize }),
                        None => dropped += 1,
                    }
                }
            }
        }
    }
    if dropped > 0 {
        warnings.push(format!("{dropped} connection(s) from extra outputs of placeholder nodes were dropped"));
    }
    // agent answers moved from $json.output to $json.agent.output: fix direct followers
    let agents: Vec<String> = out_nodes.iter().filter(|n| n.node_type == "aiAgent").map(|n| n.id.clone()).collect();
    let followers: Vec<String> = connections.iter().filter(|c| agents.contains(&c.source)).map(|c| c.target.clone()).collect();
    for n in out_nodes.iter_mut().filter(|n| followers.contains(&n.id)) {
        let txt = serde_json::to_string(&n.parameters)?.replace("$json.output", "$json.agent.output");
        n.parameters = serde_json::from_str(&txt)?;
    }
    if stickies > 0 {
        warnings.push(format!("{stickies} sticky note(s) were skipped"));
    }
    if src["pinData"].as_object().is_some_and(|p| !p.is_empty()) {
        warnings.push("pinned data wasn't imported".into());
    }
    if src["active"] == true {
        warnings.push("the workflow was active in n8n — it's imported inactive: check it, then activate".into());
    }
    let mut settings = WorkflowSettings::default();
    if let Some(ew) = path(src, &["settings", "errorWorkflow"]).as_str().filter(|e| !e.is_empty()) {
        settings.error_workflow = format!("n8n:{ew}|");
    }
    let name = s(src, "name");
    let workflow = Workflow {
        id: String::new(),
        name: if name.trim().is_empty() { "Imported from n8n".into() } else { name.to_string() },
        active: false,
        nodes: out_nodes,
        connections,
        settings,
        created_at: String::new(),
        updated_at: String::new(),
    };
    Ok(Converted { workflow, n8n_id: src["id"].as_str().map(String::from).or_else(|| src["id"].as_i64().map(|i| i.to_string())), warnings, unsupported })
}

/// Resolves `n8n:<id>|<name>` workflow references (Execute Workflow, agent tools, error
/// workflow) against workflows imported in the same batch, then existing ones by name.
/// Returns warnings for those that couldn't be linked.
pub fn link_workflows(wf: &mut Workflow, imported: &HashMap<String, String>, existing: &[(String, String)]) -> Vec<String> {
    let mut warnings = vec![];
    let mut resolve = |r: &str, what: &str| -> String {
        let body = r.trim_start_matches("n8n:");
        let (id, name) = body.split_once('|').unwrap_or((body, ""));
        if let Some(new) = imported.get(id) {
            return new.clone();
        }
        if let Some((nid, _)) = existing.iter().find(|(_, n)| !name.is_empty() && n.eq_ignore_ascii_case(name)) {
            return nid.clone();
        }
        warnings.push(format!("{what}: workflow '{}' wasn't found — import it too (in the same file) or choose it", if name.is_empty() { id } else { name }));
        String::new()
    };
    for n in wf.nodes.iter_mut() {
        if let Some(r) = n.parameters.get("workflowId").and_then(|v| v.as_str()).filter(|r| r.starts_with("n8n:")).map(String::from) {
            let what = format!("'{}'", n.name);
            n.parameters.insert("workflowId".into(), json!(resolve(&r, &what)));
        }
        if let Some(tools) = n.parameters.get_mut("tools").and_then(|t| t.as_array_mut()) {
            for t in tools.iter_mut() {
                if let Some(r) = t["workflowId"].as_str().filter(|r| r.starts_with("n8n:")).map(String::from) {
                    let what = format!("'{}' tool {}", n.name, t["name"]);
                    t["workflowId"] = json!(resolve(&r, &what));
                }
            }
        }
    }
    if wf.settings.error_workflow.starts_with("n8n:") {
        let r = wf.settings.error_workflow.clone();
        wf.settings.error_workflow = resolve(&r, "error workflow");
    }
    warnings
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Value {
        json!({
          "id": "w1", "name": "Ticket triage", "active": true,
          "nodes": [
            {"id": "a", "name": "Webhook", "type": "n8n-nodes-base.webhook", "typeVersion": 2, "position": [0, 0],
             "parameters": {"path": "/tickets", "httpMethod": "POST", "responseMode": "responseNode"}},
            {"id": "b", "name": "Urgent?", "type": "n8n-nodes-base.if", "typeVersion": 2, "position": [200, 0],
             "parameters": {"conditions": {"combinator": "and", "conditions": [
                {"leftValue": "={{ $json.body.priority }}", "rightValue": "high", "operator": {"type": "string", "operation": "equals"}}]}}},
            {"id": "c", "name": "Fields", "type": "n8n-nodes-base.set", "typeVersion": 3.4, "position": [400, 0],
             "parameters": {"assignments": {"assignments": [{"name": "who", "value": "={{ $('Webhook').item.json.body.from }}", "type": "string"}]}, "options": {}}},
            {"id": "d", "name": "Call API", "type": "n8n-nodes-base.httpRequest", "typeVersion": 4.2, "position": [600, 0],
             "parameters": {"method": "POST", "url": "=https://x.example/{{ $json.who }}", "sendBody": true, "specifyBody": "json", "jsonBody": "={ \"a\": 1 }",
                            "options": {"timeout": 15000}}, "retryOnFail": true, "maxTries": 4},
            {"id": "e", "name": "JS", "type": "n8n-nodes-base.code", "typeVersion": 2, "position": [600, 200], "parameters": {"jsCode": "return items;"}},
            {"id": "f", "name": "Thing", "type": "n8n-nodes-base.googleSheets", "typeVersion": 4, "position": [800, 0], "parameters": {"operation": "append"}},
            {"id": "g", "name": "Note", "type": "n8n-nodes-base.stickyNote", "position": [0, 0], "parameters": {}},
            {"id": "h", "name": "Every day", "type": "n8n-nodes-base.scheduleTrigger", "typeVersion": 1.2, "position": [0, 300],
             "parameters": {"rule": {"interval": [{"field": "days", "triggerAtHour": 7, "triggerAtMinute": 30}]}}}
          ],
          "connections": {
            "Webhook": {"main": [[{"node": "Urgent?", "type": "main", "index": 0}]]},
            "Urgent?": {"main": [[{"node": "Fields", "type": "main", "index": 0}], [{"node": "JS", "type": "main", "index": 0}]]},
            "Fields": {"main": [[{"node": "Call API", "type": "main", "index": 0}]]},
            "Call API": {"main": [[{"node": "Thing", "type": "main", "index": 0}]]}
          }
        })
    }

    #[test]
    fn converts_common_nodes() {
        assert!(looks_like_n8n(&sample()));
        assert!(!looks_like_n8n(&json!({"name": "x", "nodes": [{"type": "set"}], "connections": []})));
        let c = convert(&sample(), &[]).unwrap();
        let wf = &c.workflow;
        assert!(wf.validate().is_ok(), "{:?}", wf.validate());
        let node = |n: &str| wf.nodes.iter().find(|x| x.name == n).unwrap();
        assert_eq!(node("Webhook").parameters["path"], "tickets");
        assert_eq!(node("Webhook").parameters["authentication"], "none");
        assert_eq!(node("Urgent?").parameters["value1"], "{{ $json.body.priority }}");
        assert_eq!(node("Fields").parameters["fields"][0]["value"], "{{ $node[\"Webhook\"].json.body.from }}");
        assert_eq!(node("Fields").parameters["keepOnlySet"], true);
        assert_eq!(node("Call API").parameters["timeout"], 15.0);
        assert_eq!(node("Call API").parameters["url"], "https://x.example/{{ $json.who }}");
        assert!(node("Call API").settings.retry_on_fail && node("Call API").settings.max_tries == 4);
        assert_eq!(node("JS").node_type, "code");
        assert!(node("JS").parameters["code"].as_str().unwrap().contains("// return items;"));
        assert_eq!(node("Thing").node_type, "code", "unsupported → placeholder");
        assert!(node("Thing").settings.notes.contains("googleSheets"));
        assert_eq!(node("Every day").parameters["cron"], "0 30 7 */1 * *");
        assert!(!wf.nodes.iter().any(|n| n.name == "Note"));
        assert!(!wf.active);
        // If's false branch keeps its output index
        let jsn = node("JS").id.clone();
        assert!(wf.connections.iter().any(|c| c.target == jsn && c.source_output == 1));
        assert_eq!(c.unsupported.len(), 1);
        assert!(c.warnings.iter().any(|w| w.contains("Respond to Webhook") || w.contains("last node")));
        assert!(c.warnings.iter().any(|w| w.contains("active in n8n")));
    }

    #[test]
    fn expressions_and_conditions() {
        assert_eq!(expr_str("plain").0, "plain");
        assert_eq!(expr_str("={{ $input.item.json.a }}").0, "{{ $json.a }}");
        assert_eq!(expr_str("={{ $('My Node').first().json.id }}").0, "{{ $node[\"My Node\"].json.id }}");
        assert!(expr_str("={{ $json.name.toUpperCase() }}").1.is_some(), "JavaScript is flagged");
        assert!(expr_str("={{ $json.a }}").1.is_none());
        let conds = vec![
            Cond { left: "{{ $json.a }}".into(), op: "equals", right: "x".into() },
            Cond { left: "{{ $json.n }}".into(), op: "gt", right: "5".into() },
        ];
        assert_eq!(combined_expression(&conds, true).unwrap(), "{{ ($json.a) == \"x\" && ($json.n) > 5 }}");
        assert!(combined_expression(&[Cond { left: "a".into(), op: "contains", right: "b".into() }], true).is_none());
        // the combined expression really evaluates in n8r
        let e = combined_expression(&conds, true).unwrap();
        let outputs = HashMap::new();
        let vars = Map::new();
        for (item, want) in [(json!({"a": "x", "n": 9}), true), (json!({"a": "x", "n": 2}), false), (json!({"a": "y", "n": 9}), false)] {
            let ctx = crate::expr::ExprCtx { item: &item, item_index: 0, node_outputs: &outputs, execution_id: "e", workflow_id: "w", workflow_name: "n", vars: &vars };
            assert_eq!(crate::expr::resolve_str(&e, &ctx).unwrap(), json!(want), "{item}");
        }
        assert_eq!(split_top_level("={{ $json.a }}, {{ f(1, 2) }}, 3".trim_start_matches('=')), vec!["{{ $json.a }}", "{{ f(1, 2) }}", "3"]);
    }

    #[test]
    fn agent_with_sub_nodes_and_linking() {
        let src = json!({
          "name": "Agent",
          "nodes": [
            {"id": "t", "name": "Chat", "type": "@n8n/n8n-nodes-langchain.chatTrigger", "position": [0, 0], "parameters": {}},
            {"id": "a", "name": "AI Agent", "type": "@n8n/n8n-nodes-langchain.agent", "position": [200, 0], "parameters": {"options": {"systemMessage": "Be brief"}}},
            {"id": "m", "name": "Ollama Chat Model", "type": "@n8n/n8n-nodes-langchain.lmChatOllama", "position": [200, 200], "parameters": {"model": "llama3.1:8b"}},
            {"id": "w", "name": "Lookup", "type": "@n8n/n8n-nodes-langchain.toolWorkflow", "position": [300, 200],
             "parameters": {"name": "lookup", "description": "Finds a ticket", "workflowId": {"__rl": true, "value": "abc", "cachedResultName": "Find ticket"}}},
            {"id": "s", "name": "Reply", "type": "n8n-nodes-base.set", "typeVersion": 3.4, "position": [400, 0],
             "parameters": {"assignments": {"assignments": [{"name": "reply", "value": "={{ $json.output }}"}]}}}
          ],
          "connections": {
            "Chat": {"main": [[{"node": "AI Agent", "type": "main", "index": 0}]]},
            "AI Agent": {"main": [[{"node": "Reply", "type": "main", "index": 0}]]},
            "Ollama Chat Model": {"ai_languageModel": [[{"node": "AI Agent", "type": "ai_languageModel", "index": 0}]]},
            "Lookup": {"ai_tool": [[{"node": "AI Agent", "type": "ai_tool", "index": 0}]]}
          }
        });
        let mut c = convert(&src, &[]).unwrap();
        let agent = c.workflow.nodes.iter().find(|n| n.name == "AI Agent").unwrap();
        assert_eq!(agent.node_type, "aiAgent");
        assert_eq!(agent.parameters["localModel"], "llama3.1:8b");
        assert_eq!(agent.parameters["prompt"], "{{ $json.chatInput }}");
        assert_eq!(c.workflow.nodes.len(), 3, "sub-nodes fold into the agent");
        let reply = c.workflow.nodes.iter().find(|n| n.name == "Reply").unwrap();
        assert_eq!(reply.parameters["fields"][0]["value"], "{{ $json.agent.output }}");
        let w = link_workflows(&mut c.workflow, &HashMap::new(), &[("wf-9".into(), "find ticket".into())]);
        assert!(w.is_empty(), "{w:?}");
        let agent = c.workflow.nodes.iter().find(|n| n.name == "AI Agent").unwrap();
        assert_eq!(agent.parameters["tools"][0]["workflowId"], "wf-9");
    }
}
