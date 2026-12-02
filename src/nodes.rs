//! Built-in node types: their UI descriptions and their execution logic.

use std::collections::HashMap;
use std::sync::OnceLock;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Map, Value};

use crate::expr::{self, ExprCtx};
use crate::models::{Items, Node, Workflow};
use crate::AppState;

// ------------------------------------------------------------------ descriptions

pub fn descriptions() -> &'static Vec<Value> {
    static D: OnceLock<Vec<Value>> = OnceLock::new();
    D.get_or_init(|| {
        vec![
            json!({
                "type": "manualTrigger", "displayName": "Manual Trigger", "group": "trigger", "color": "#ff6d5a",
                "description": "Starts the workflow when you click 'Execute workflow'.",
                "inputs": 0, "outputs": ["main"],
                "parameters": [
                    {"name": "testData", "label": "Test data (JSON object or array)", "kind": "json", "default": "[{}]"}
                ]
            }),
            json!({
                "type": "webhook", "displayName": "Webhook", "group": "trigger", "color": "#885577",
                "description": "Starts the workflow when an HTTP request hits /webhook/<path>. Workflow must be active.",
                "inputs": 0, "outputs": ["main"],
                "parameters": [
                    {"name": "path", "label": "Path", "kind": "string", "default": "", "placeholder": "my-hook"},
                    {"name": "httpMethod", "label": "HTTP method", "kind": "options", "default": "POST", "options": ["GET","POST","PUT","PATCH","DELETE","ANY"]},
                    {"name": "authentication", "label": "Authentication", "kind": "options", "default": "headerAuth", "options": ["headerAuth","none"],
                     "help": "headerAuth requires the request to carry the header defined in the selected Header Auth credential."},
                    {"name": "credentialId", "label": "Header Auth credential", "kind": "credential", "credentialType": "httpHeaderAuth", "default": ""},
                    {"name": "responseMode", "label": "Respond", "kind": "options", "default": "lastNode", "options": ["lastNode","onReceived"]}
                ]
            }),
            json!({
                "type": "schedule", "displayName": "Schedule Trigger", "group": "trigger", "color": "#31c49f",
                "description": "Runs the workflow on a cron schedule (server local time). Workflow must be active.",
                "inputs": 0, "outputs": ["main"],
                "parameters": [
                    {"name": "cron", "label": "Cron expression", "kind": "string", "default": "0 */15 * * * *",
                     "help": "6 fields: sec min hour day-of-month month day-of-week. 5-field expressions are accepted (seconds = 0). Day of week: MON–SUN, or 0–7 with 0 and 7 = Sunday."}
                ]
            }),
            json!({
                "type": "httpRequest", "displayName": "HTTP Request", "group": "action", "color": "#2200dd",
                "description": "Makes an HTTP request for each incoming item.",
                "inputs": 1, "outputs": ["main"],
                "parameters": [
                    {"name": "method", "label": "Method", "kind": "options", "default": "GET", "options": ["GET","POST","PUT","PATCH","DELETE","HEAD"]},
                    {"name": "url", "label": "URL", "kind": "string", "default": "", "placeholder": "https://api.example.com/items/{{ $json.id }}"},
                    {"name": "credentialId", "label": "Credential (optional)", "kind": "credential", "default": ""},
                    {"name": "headers", "label": "Headers", "kind": "fields", "default": []},
                    {"name": "query", "label": "Query parameters", "kind": "fields", "default": []},
                    {"name": "bodyType", "label": "Body type", "kind": "options", "default": "none", "options": ["none","json","form","raw","file"]},
                    {"name": "body", "label": "Body", "kind": "json", "default": "", "help": "For json: a JSON document (expressions allowed). For form: JSON object of fields."},
                    {"name": "bodyFileField", "label": "Send the file in field", "kind": "string", "default": "file", "showFor": {"bodyType": ["file"]},
                     "help": "Uploads that file as the raw request body with its content type (e.g. attachments.0)."},
                    {"name": "responseFormat", "label": "Response", "kind": "options", "default": "auto", "options": ["auto","json","text","file"],
                     "help": "auto: JSON/text as data, anything else (PDF, images, Office files) as a file in $json.file."},
                    {"name": "fullResponse", "label": "Include status & headers", "kind": "boolean", "default": false},
                    {"name": "timeout", "label": "Timeout (seconds)", "kind": "number", "default": 30},
                    {"name": "continueOnFail", "label": "Continue on fail", "kind": "boolean", "default": false}
                ]
            }),
            json!({
                "type": "set", "displayName": "Edit Fields (Set)", "group": "action", "color": "#0000ff",
                "description": "Sets or overwrites fields on every item. Dotted names create nested objects.",
                "inputs": 1, "outputs": ["main"],
                "parameters": [
                    {"name": "fields", "label": "Fields", "kind": "fields", "default": []},
                    {"name": "keepOnlySet", "label": "Keep only set fields", "kind": "boolean", "default": false}
                ]
            }),
            json!({
                "type": "if", "displayName": "If", "group": "action", "color": "#408000",
                "description": "Routes each item to 'true' or 'false' depending on a condition.",
                "inputs": 1, "outputs": ["true", "false"],
                "parameters": [
                    {"name": "value1", "label": "Value 1", "kind": "string", "default": "", "placeholder": "{{ $json.status }}"},
                    {"name": "operation", "label": "Operation", "kind": "options", "default": "equals",
                     "options": ["equals","notEquals","contains","notContains","startsWith","endsWith","gt","gte","lt","lte","isEmpty","isNotEmpty","regex","isTrue","isFalse"]},
                    {"name": "value2", "label": "Value 2", "kind": "string", "default": ""}
                ]
            }),
            json!({
                "type": "code", "displayName": "Code (Rhai)", "group": "action", "color": "#ff9922",
                "description": "Runs a sandboxed Rhai script once over all items. `items` is an array of maps; return an array (or a single map).",
                "inputs": 1, "outputs": ["main"],
                "parameters": [
                    {"name": "code", "label": "Script", "kind": "code",
                     "default": "// `items` is an array of maps (one per incoming item).\n// Modify by index, then return the array.\nfor i in 0..items.len() {\n    items[i].processed = true;\n}\nitems"}
                ]
            }),
            json!({
                "type": "merge", "displayName": "Merge", "group": "action", "color": "#00bbcc",
                "description": "Combines the items of two inputs.",
                "inputs": 2, "outputs": ["main"],
                "parameters": [
                    {"name": "mode", "label": "Mode", "kind": "options", "default": "append", "options": ["append","combineByPosition"]}
                ]
            }),
            json!({
                "type": "wait", "displayName": "Wait", "group": "action", "color": "#804050",
                "description": "Pauses for a number of seconds, or until a time. In production runs, waits over a minute are saved to the queue and survive restarts (days are fine).",
                "inputs": 1, "outputs": ["main"],
                "parameters": [
                    {"name": "seconds", "label": "Seconds", "kind": "number", "default": 1},
                    {"name": "until", "label": "…or until (RFC 3339 time, overrides seconds)", "kind": "string", "default": "", "placeholder": "{{ $json.appointmentTime }}"}
                ]
            }),
            json!({
                "type": "workflowTrigger", "displayName": "When Called by Another Workflow", "group": "trigger", "color": "#ff6d5a",
                "description": "Starts this workflow when an Execute Workflow node calls it; outputs the items it was given.",
                "inputs": 0, "outputs": ["main"], "parameters": []
            }),
            json!({
                "type": "errorTrigger", "displayName": "Error Trigger", "group": "trigger", "color": "#cc2222",
                "description": "Starts this workflow when another workflow that names it as its error workflow fails. Item: {execution: {id, error, lastNode, mode}, workflow: {id, name}}.",
                "inputs": 0, "outputs": ["main"], "parameters": []
            }),
            json!({
                "type": "switch", "displayName": "Switch", "group": "action", "color": "#506000",
                "description": "Routes each item to the output of the first rule whose value matches (or every matching rule).",
                "inputs": 1, "outputs": ["fallback"], "dynamicOutputs": true,
                "parameters": [
                    {"name": "value", "label": "Value to test", "kind": "string", "default": "", "placeholder": "{{ $json.status }}"},
                    {"name": "operation", "label": "Operation", "kind": "options", "default": "equals",
                     "options": ["equals","notEquals","contains","notContains","startsWith","endsWith","gt","gte","lt","lte","regex"]},
                    {"name": "rules", "label": "Rules (name = output, value = compare to)", "kind": "fields", "default": [],
                     "help": "Each rule adds an output named after it. Values may use expressions."},
                    {"name": "sendToAll", "label": "Send to every matching rule", "kind": "boolean", "default": false},
                    {"name": "fallback", "label": "Fallback output for unmatched items", "kind": "boolean", "default": true}
                ]
            }),
            json!({
                "type": "splitInBatches", "displayName": "Loop Over Items", "group": "action", "color": "#007755",
                "description": "Sends items through the 'loop' output in batches. Connect the end of the loop back to this node; when every batch is done, all results leave through 'done'.",
                "inputs": 1, "outputs": ["done", "loop"],
                "parameters": [
                    {"name": "batchSize", "label": "Batch size", "kind": "number", "default": 10}
                ]
            }),
            json!({
                "type": "executeWorkflow", "displayName": "Execute Workflow", "group": "action", "color": "#ff6d5a",
                "description": "Runs another workflow (it needs a 'When Called by Another Workflow' trigger) and returns its last node's output.",
                "inputs": 1, "outputs": ["main"],
                "parameters": [
                    {"name": "workflowId", "label": "Workflow", "kind": "workflow", "default": ""},
                    {"name": "mode", "label": "Run", "kind": "options", "default": "once", "options": ["once","each"],
                     "help": "once: one call with all items. each: one call per item."}
                ]
            }),
            json!({
                "type": "emailTrigger", "displayName": "Email Trigger (IMAP)", "group": "trigger", "color": "#0072c6",
                "description": "Starts the workflow for each new email in a mailbox (checked every poll interval while active). Item: {from, to, subject, date, text, attachments}.",
                "inputs": 0, "outputs": ["main"],
                "parameters": [
                    {"name": "credentialId", "label": "IMAP credential", "kind": "credential", "credentialType": "imap", "default": ""},
                    {"name": "mailbox", "label": "Mailbox / folder", "kind": "string", "default": "INBOX"},
                    {"name": "pollSeconds", "label": "Check every (seconds)", "kind": "number", "default": 60, "help": "Minimum 30."},
                    {"name": "markRead", "label": "Mark processed emails as read", "kind": "boolean", "default": true},
                    {"name": "attachmentContents", "label": "Include attachment contents", "kind": "boolean", "default": true,
                     "help": "Each attachment becomes a file {fileName, mimeType, size, data} that Document and Local Files nodes can use (e.g. field attachments.0). Off: names and sizes only. Files over N8R_MAX_FILE_MB (25) are listed with tooLarge."}
                ]
            }),
            json!({
                "type": "postgresTrigger", "displayName": "Postgres Trigger", "group": "trigger", "color": "#336791",
                "description": "Starts the workflow when rows change in PostgreSQL (instant, via LISTEN/NOTIFY) or when new rows appear (polling).",
                "inputs": 0, "outputs": ["main"],
                "parameters": [
                    {"name": "credentialId", "label": "PostgreSQL credential", "kind": "credential", "credentialType": "postgres", "default": ""},
                    {"name": "mode", "label": "Listen for", "kind": "options", "default": "rowChanges", "options": ["rowChanges","channel","poll"],
                     "help": "rowChanges: n8r adds a trigger to the table that notifies it instantly (the credential's user must own the table). channel: LISTEN to a channel your own database code NOTIFYs. poll: check for rows newer than the last one seen (works with read-only access, nothing is installed)."},
                    {"name": "schema", "label": "Schema", "kind": "string", "default": "public", "rerender": true, "showFor": {"mode": ["rowChanges","poll"]}},
                    {"name": "table", "label": "Table", "kind": "pgTable", "default": "", "showFor": {"mode": ["rowChanges","poll"]}},
                    {"name": "events", "label": "Events", "kind": "options", "default": "insert", "options": ["insert","update","delete","insert+update","all"], "showFor": {"mode": ["rowChanges"]},
                     "help": "Item: {op, schema, table, new, old}. Rows bigger than ~8 KB arrive as {op, table, truncated: true, key} — look the row up by its key."},
                    {"name": "removeOnDeactivate", "label": "Remove the database trigger when the workflow is deactivated", "kind": "boolean", "default": true, "showFor": {"mode": ["rowChanges"]}},
                    {"name": "channel", "label": "Channel", "kind": "string", "default": "", "placeholder": "orders_changed", "showFor": {"mode": ["channel"]},
                     "help": "Item: {channel, payload (parsed JSON when it is JSON), pid}."},
                    {"name": "cursorColumn", "label": "Column that increases with each new row", "kind": "pgColumns", "default": "", "placeholder": "id or updated_at", "showFor": {"mode": ["poll"]},
                     "help": "Rows with a value above the last one seen start the workflow (one execution per batch, rows in ascending order)."},
                    {"name": "pollSeconds", "label": "Check every (seconds)", "kind": "number", "default": 60, "showFor": {"mode": ["poll"]}, "help": "Minimum 10."},
                    {"name": "batchSize", "label": "Max rows per execution", "kind": "number", "default": 100, "showFor": {"mode": ["poll"]}},
                    {"name": "firstRun", "label": "When first activated", "kind": "options", "default": "newOnly", "options": ["newOnly","existingRows"], "showFor": {"mode": ["poll"]},
                     "help": "newOnly: start from the current newest row. existingRows: process the rows already in the table too."}
                ]
            }),
            json!({
                "type": "sendEmail", "displayName": "Send Email", "group": "action", "color": "#0072c6",
                "description": "Sends an email through SMTP for each incoming item.",
                "inputs": 1, "outputs": ["main"],
                "parameters": [
                    {"name": "credentialId", "label": "SMTP credential", "kind": "credential", "credentialType": "smtp", "default": ""},
                    {"name": "to", "label": "To", "kind": "string", "default": "", "placeholder": "it@example.org, {{ $json.email }}"},
                    {"name": "cc", "label": "Cc", "kind": "string", "default": ""},
                    {"name": "bcc", "label": "Bcc", "kind": "string", "default": ""},
                    {"name": "replyTo", "label": "Reply-To", "kind": "string", "default": ""},
                    {"name": "subject", "label": "Subject", "kind": "string", "default": ""},
                    {"name": "format", "label": "Format", "kind": "options", "default": "text", "options": ["text","html"]},
                    {"name": "body", "label": "Body", "kind": "text", "default": ""}
                ]
            }),
            json!({
                "type": "teams", "displayName": "Microsoft Teams", "group": "action", "color": "#5059c9",
                "description": "Posts a card to a Teams channel through a Workflows (incoming) webhook.",
                "inputs": 1, "outputs": ["main"],
                "parameters": [
                    {"name": "credentialId", "label": "Teams webhook credential", "kind": "credential", "credentialType": "teamsWebhook", "default": ""},
                    {"name": "title", "label": "Title", "kind": "string", "default": ""},
                    {"name": "text", "label": "Message", "kind": "text", "default": ""},
                    {"name": "facts", "label": "Facts (name → value)", "kind": "fields", "default": []},
                    {"name": "buttonText", "label": "Button text", "kind": "string", "default": ""},
                    {"name": "buttonUrl", "label": "Button URL", "kind": "string", "default": ""}
                ]
            }),
            json!({
                "type": "slack", "displayName": "Slack", "group": "action", "color": "#4a154b",
                "description": "Posts a message to Slack with an incoming webhook or a bot token.",
                "inputs": 1, "outputs": ["main"],
                "parameters": [
                    {"name": "credentialId", "label": "Slack credential (webhook or bot)", "kind": "credential", "default": ""},
                    {"name": "channel", "label": "Channel (bot token only)", "kind": "string", "default": "", "placeholder": "#it-alerts"},
                    {"name": "text", "label": "Message", "kind": "text", "default": "", "help": "Slack formatting: *bold*, _italic_, <https://link|label>."}
                ]
            }),
            json!({
                "type": "sql", "displayName": "SQL Database", "group": "action", "color": "#336791",
                "description": "Runs a parameterised query on PostgreSQL, MySQL/MariaDB or Microsoft SQL Server.",
                "inputs": 1, "outputs": ["main"],
                "parameters": [
                    {"name": "credentialId", "label": "Database credential", "kind": "credential", "credentialTypes": ["postgres","mysql","mssql"], "default": ""},
                    {"name": "operation", "label": "Operation", "kind": "options", "default": "select", "options": ["select","execute"],
                     "help": "select returns rows; execute (INSERT/UPDATE/DELETE…) returns rowsAffected."},
                    {"name": "query", "label": "SQL", "kind": "code", "default": "SELECT * FROM patients WHERE id = $1",
                     "help": "Placeholders: PostgreSQL $1, $2…  ·  MySQL ?  ·  SQL Server @P1, @P2…  The SQL text is used as written (expressions are NOT substituted into it) — pass values as parameters so they can't inject SQL."},
                    {"name": "params", "label": "Parameters (in order)", "kind": "fields", "default": [],
                     "help": "Name is only a label; values may use expressions, e.g. {{ $json.id }}."},
                    {"name": "mode", "label": "Run", "kind": "options", "default": "each", "options": ["each","once"],
                     "help": "each: once per incoming item. once: one run using the first item."},
                    {"name": "maxRows", "label": "Max rows", "kind": "number", "default": 1000}
                ]
            }),
            json!({
                "type": "postgres", "displayName": "PostgreSQL", "group": "action", "color": "#336791",
                "description": "Reads and writes PostgreSQL rows without writing SQL: select, insert, update, upsert, delete — or run your own query.",
                "inputs": 1, "outputs": ["main"],
                "parameters": [
                    {"name": "credentialId", "label": "PostgreSQL credential", "kind": "credential", "credentialType": "postgres", "default": ""},
                    {"name": "operation", "label": "Operation", "kind": "options", "default": "select",
                     "options": ["select","insert","update","upsert","delete","executeQuery"]},
                    {"name": "schema", "label": "Schema", "kind": "string", "default": "public", "rerender": true, "showFor": {"operation": ["select","insert","update","upsert","delete"]}},
                    {"name": "table", "label": "Table", "kind": "pgTable", "default": "", "showFor": {"operation": ["select","insert","update","upsert","delete"]}},
                    {"name": "conditions", "label": "Rows to match", "kind": "conditions", "default": [], "showFor": {"operation": ["select","delete"]},
                     "help": "Column, operator and value (values may use {{ }} expressions). Empty = every row. IN takes a list: a, b, c or a JSON array."},
                    {"name": "combine", "label": "Combine conditions with", "kind": "options", "default": "AND", "options": ["AND","OR"], "showFor": {"operation": ["select","delete"]}},
                    {"name": "sort", "label": "Sort by", "kind": "pgColumns", "default": "", "placeholder": "created_at DESC, id", "showFor": {"operation": ["select"]}},
                    {"name": "limit", "label": "Limit (0 = up to 10,000)", "kind": "number", "default": 100, "showFor": {"operation": ["select"]}},
                    {"name": "columnMode", "label": "Values to write", "kind": "options", "default": "auto", "options": ["auto","manual"], "showFor": {"operation": ["insert","update","upsert"]},
                     "help": "auto: every field of the incoming item whose name matches a column. manual: choose columns and values below."},
                    {"name": "columns", "label": "Columns", "kind": "fields", "columnHints": true, "default": [], "showFor": {"operation": ["insert","update","upsert"], "columnMode": ["manual"]},
                     "help": "Name = column, value = text or {{ expression }}."},
                    {"name": "matchColumns", "label": "Match on column(s)", "kind": "pgColumns", "default": "", "placeholder": "id", "showFor": {"operation": ["update","upsert"]},
                     "help": "Identifies the row; empty = the primary key. Upsert needs a primary key or unique index on these columns."},
                    {"name": "ignoreConflicts", "label": "Skip rows that already exist (ON CONFLICT DO NOTHING)", "kind": "boolean", "default": false, "showFor": {"operation": ["insert"]}},
                    {"name": "allowAllRows", "label": "Allow changing all rows (no conditions)", "kind": "boolean", "default": false, "showFor": {"operation": ["delete"]}},
                    {"name": "returnRows", "label": "Return the written rows", "kind": "boolean", "default": true, "showFor": {"operation": ["insert","update","upsert","delete"]}},
                    {"name": "transaction", "label": "Transaction", "kind": "options", "default": "all", "options": ["all","none"], "showFor": {"operation": ["insert","update","upsert","delete","executeQuery"]},
                     "help": "all: every item in one transaction — if one fails, nothing is written. none: each statement commits on its own."},
                    {"name": "query", "label": "SQL", "kind": "code", "default": "SELECT * FROM patients WHERE mrn = $1", "showFor": {"operation": ["executeQuery"]},
                     "help": "Use $1, $2… for values. The SQL text is used as written (no expressions inside it) so values can't inject SQL."},
                    {"name": "params", "label": "Parameters ($1, $2…)", "kind": "fields", "default": [], "showFor": {"operation": ["executeQuery"]},
                     "help": "Name is only a label; values may use expressions, e.g. {{ $json.mrn }}."},
                    {"name": "returnsRows", "label": "Query returns rows", "kind": "boolean", "default": true, "showFor": {"operation": ["executeQuery"]},
                     "help": "Off for INSERT/UPDATE/DELETE without RETURNING: outputs rowsAffected instead."},
                    {"name": "mode", "label": "Run", "kind": "options", "default": "each", "options": ["each","once"], "showFor": {"operation": ["select","delete","executeQuery"]},
                     "help": "each: once per incoming item. once: one run using the first item."}
                ]
            }),
            json!({
                "type": "localFiles", "displayName": "Local Files", "group": "action", "color": "#a16207",
                "description": "Lists, reads, writes, moves or deletes files in folders on the n8r server or mapped shares that an admin allowed (N8R_FILE_DIRS).",
                "inputs": 1, "outputs": ["main"],
                "parameters": [
                    {"name": "operation", "label": "Operation", "kind": "options", "default": "list", "options": ["list","read","write","move","delete","mkdir"]},
                    {"name": "path", "label": "Path (file or folder)", "kind": "string", "default": "", "placeholder": "D:\\n8r-files\\inbox  or  inbox\\{{ $json.fileName }}",
                     "help": "Absolute, or relative to the first allowed folder. Must be inside N8R_FILE_DIRS."},
                    {"name": "pattern", "label": "File name filter", "kind": "string", "default": "", "placeholder": "*.pdf", "showFor": {"operation": ["list"]}},
                    {"name": "recursive", "label": "Include subfolders", "kind": "boolean", "default": false, "showFor": {"operation": ["list"]}},
                    {"name": "fileField", "label": "Read into / write from field", "kind": "string", "default": "file", "showFor": {"operation": ["read","write"]},
                     "help": "read puts the file here; write takes it from here (a file object, e.g. from an email attachment: attachments.0)."},
                    {"name": "source", "label": "Write", "kind": "options", "default": "file", "options": ["file","text"], "showFor": {"operation": ["write"]}},
                    {"name": "content", "label": "Text to write", "kind": "text", "default": "", "showFor": {"operation": ["write"], "source": ["text"]}},
                    {"name": "overwrite", "label": "Overwrite existing files", "kind": "boolean", "default": false, "showFor": {"operation": ["write","move"]}},
                    {"name": "newPath", "label": "Move to", "kind": "string", "default": "", "placeholder": "done\\{{ $json.name }}", "showFor": {"operation": ["move"]}}
                ]
            }),
            json!({
                "type": "extractDocument", "displayName": "Extract from Document", "group": "action", "color": "#0f766e",
                "description": "Reads PDF, Word, PowerPoint, Excel/CSV, text and image files: text, pages, tables, slides, or one item per spreadsheet row. Scanned pages and photos are read by a vision model.",
                "inputs": 1, "outputs": ["main"],
                "parameters": [
                    {"name": "fileField", "label": "File field", "kind": "string", "default": "file", "placeholder": "attachments.0",
                     "help": "Where the file is: file (HTTP / Local Files / SFTP), attachments.0 (email), files.upload (webhook)."},
                    {"name": "outputMode", "label": "Output", "kind": "options", "default": "auto", "options": ["auto","document","rows"],
                     "help": "auto: spreadsheets and CSV become one item per row; everything else adds the extracted content to the item. document: always one result per file. rows: always rows."},
                    {"name": "sheet", "label": "Sheet (name or number; empty = first, * = all)", "kind": "string", "default": ""},
                    {"name": "headerRow", "label": "First row holds the column names", "kind": "boolean", "default": true},
                    {"name": "ocr", "label": "Read scanned pages / images (OCR)", "kind": "options", "default": "auto", "options": ["auto","always","never"],
                     "help": "auto: only pages without a text layer, and image files. Uses the vision model (Settings → AI Copilot) under the same PHI rules as the AI node."},
                    {"name": "maxOcrPages", "label": "Max pages to OCR", "kind": "number", "default": 20},
                    {"name": "outputField", "label": "Put the result in field", "kind": "string", "default": "document",
                     "help": "PDF {text, pages[{page, text, ocr}], pageCount, metadata} · Word {text, paragraphs, tables} · PowerPoint {text, slides[{slide, text, notes}]} · image {text}."},
                    {"name": "localModel", "label": "Local vision model override (optional)", "kind": "string", "default": "", "placeholder": "qwen2.5vl:7b"},
                    {"name": "cloudModel", "label": "Cloud vision model override (optional)", "kind": "string", "default": ""}
                ]
            }),
            json!({
                "type": "convertToFile", "displayName": "Convert to File", "group": "action", "color": "#0f766e",
                "description": "Turns items into an Excel, CSV, JSON or text file (for email attachments, SFTP, Local Files or HTTP uploads).",
                "inputs": 1, "outputs": ["main"],
                "parameters": [
                    {"name": "format", "label": "Format", "kind": "options", "default": "xlsx", "options": ["xlsx","csv","json","text"]},
                    {"name": "mode", "label": "Files", "kind": "options", "default": "all", "options": ["all","each"],
                     "help": "all: one file with every item as a row. each: one file per item (text: the Text below; others: that item)."},
                    {"name": "fields", "label": "Columns (comma-separated; empty = all fields)", "kind": "string", "default": "", "showFor": {"format": ["xlsx","csv"]}},
                    {"name": "sheetName", "label": "Sheet name", "kind": "string", "default": "Sheet1", "showFor": {"format": ["xlsx"]}},
                    {"name": "delimiter", "label": "Delimiter", "kind": "options", "default": ",", "options": [",",";","tab","|"], "showFor": {"format": ["csv"]}},
                    {"name": "text", "label": "Text", "kind": "text", "default": "{{ $json.text }}", "showFor": {"format": ["text"]}},
                    {"name": "fileName", "label": "File name", "kind": "string", "default": "export.xlsx", "placeholder": "patients-{{ $today }}.xlsx"},
                    {"name": "outputField", "label": "Put the file in field", "kind": "string", "default": "file"}
                ]
            }),
            json!({
                "type": "pdf", "displayName": "PDF", "group": "action", "color": "#b91c1c",
                "description": "PDF page count and metadata, split into page ranges, keep some pages, or merge files into one PDF.",
                "inputs": 1, "outputs": ["main"],
                "parameters": [
                    {"name": "operation", "label": "Operation", "kind": "options", "default": "info", "options": ["info","split","pages","merge"],
                     "help": "split: one file per range (or per page). pages: one file with only those pages. merge: every incoming item's file, in order, into one PDF."},
                    {"name": "fileField", "label": "File field", "kind": "string", "default": "file"},
                    {"name": "ranges", "label": "Pages", "kind": "string", "default": "", "placeholder": "1-3, 5, 8-   (split: empty = every page)", "showFor": {"operation": ["split","pages"]}},
                    {"name": "fileName", "label": "File name (merge / pages)", "kind": "string", "default": "", "placeholder": "merged.pdf", "showFor": {"operation": ["merge","pages"]}},
                    {"name": "outputField", "label": "Put the file in field", "kind": "string", "default": "file", "showFor": {"operation": ["split","pages","merge"]}}
                ]
            }),
            json!({
                "type": "wordTemplate", "displayName": "Word Template", "group": "action", "color": "#1d4ed8",
                "description": "Fills {{placeholders}} in a .docx template (body, headers, footers, tables) with item data and outputs the new document.",
                "inputs": 1, "outputs": ["main"],
                "parameters": [
                    {"name": "templatePath", "label": "Template file (inside N8R_FILE_DIRS)", "kind": "string", "default": "", "placeholder": "templates\\letter.docx",
                     "help": "Or leave empty and give the template in a field below."},
                    {"name": "templateField", "label": "…or template in field", "kind": "string", "default": "template"},
                    {"name": "valueMode", "label": "Values", "kind": "options", "default": "auto", "options": ["auto","manual"],
                     "help": "auto: {{name}} takes $json.name ({{patient.mrn}} for nested fields). manual: the list below (expressions allowed)."},
                    {"name": "values", "label": "Placeholder values", "kind": "fields", "default": [], "showFor": {"valueMode": ["manual"]}},
                    {"name": "fileName", "label": "File name", "kind": "string", "default": "document.docx", "placeholder": "letter-{{ $json.mrn }}.docx"},
                    {"name": "outputField", "label": "Put the file in field", "kind": "string", "default": "file"}
                ]
            }),
            json!({
                "type": "sftp", "displayName": "SFTP", "group": "action", "color": "#2f4f4f",
                "description": "Lists, downloads, uploads, moves or deletes files on an SFTP server.",
                "inputs": 1, "outputs": ["main"],
                "parameters": [
                    {"name": "credentialId", "label": "SFTP credential", "kind": "credential", "credentialType": "sftp", "default": ""},
                    {"name": "operation", "label": "Operation", "kind": "options", "default": "list", "options": ["list","download","upload","rename","delete","mkdir"]},
                    {"name": "path", "label": "Path", "kind": "string", "default": "/", "placeholder": "/outbound/{{ $json.name }}"},
                    {"name": "pattern", "label": "File name filter (list)", "kind": "string", "default": "", "placeholder": "*.csv"},
                    {"name": "newPath", "label": "New path (rename)", "kind": "string", "default": ""},
                    {"name": "content", "label": "Content (upload)", "kind": "text", "default": ""},
                    {"name": "encoding", "label": "Content encoding", "kind": "options", "default": "text", "options": ["text","base64"],
                     "help": "Download: text returns UTF-8 text (binary files come back as base64). Upload: how Content is encoded."}
                ]
            }),
            json!({
                "type": "fhir", "displayName": "FHIR", "group": "action", "color": "#e5002d",
                "description": "Reads, searches, creates, updates or deletes FHIR R4 resources (Epic, Cerner/Oracle Health, Azure FHIR, HAPI…).",
                "inputs": 1, "outputs": ["main"],
                "parameters": [
                    {"name": "credentialId", "label": "FHIR server credential", "kind": "credential", "credentialType": "fhir", "default": ""},
                    {"name": "operation", "label": "Operation", "kind": "options", "default": "search", "options": ["search","read","create","update","delete"]},
                    {"name": "resourceType", "label": "Resource type", "kind": "string", "default": "Patient", "placeholder": "Patient, Observation, Encounter…"},
                    {"name": "id", "label": "Resource id (read/update/delete)", "kind": "string", "default": ""},
                    {"name": "searchParams", "label": "Search parameters", "kind": "fields", "default": [], "help": "e.g. identifier = {{ $json.mrn }}, _count = 50"},
                    {"name": "resource", "label": "Resource JSON (create/update)", "kind": "json", "default": ""},
                    {"name": "maxPages", "label": "Max result pages (search)", "kind": "number", "default": 5}
                ]
            }),
            json!({
                "type": "hl7", "displayName": "HL7 v2", "group": "action", "color": "#b5179e",
                "description": "Parses, builds, acknowledges or sends (MLLP) HL7 v2 messages.",
                "inputs": 1, "outputs": ["main"],
                "parameters": [
                    {"name": "operation", "label": "Operation", "kind": "options", "default": "parse", "options": ["parse","build","ack","send"]},
                    {"name": "message", "label": "Message (parse/ack/send)", "kind": "text", "default": "{{ $json.raw }}"},
                    {"name": "segments", "label": "Segments JSON (build)", "kind": "json", "default": "",
                     "help": "[{\"name\":\"MSH\",\"fields\":[\"N8R\",\"DELTA\",…]}, {\"name\":\"PID\",\"fields\":[…]}] — MSH fields start at MSH-3; a field may be an array of components."},
                    {"name": "ackCode", "label": "ACK code (ack)", "kind": "options", "default": "AA", "options": ["AA","AE","AR"]},
                    {"name": "ackText", "label": "ACK text (ack)", "kind": "string", "default": ""},
                    {"name": "host", "label": "Host (send)", "kind": "string", "default": ""},
                    {"name": "port", "label": "Port (send)", "kind": "number", "default": 2575}
                ]
            }),
            json!({
                "type": "hl7Trigger", "displayName": "HL7 Listener (MLLP)", "group": "trigger", "color": "#b5179e",
                "description": "Listens for HL7 v2 messages over MLLP while the workflow is active; runs once per message and replies with an ACK (AA on success, AE on failure).",
                "inputs": 0, "outputs": ["main"],
                "parameters": [
                    {"name": "port", "label": "Port", "kind": "number", "default": 2575},
                    {"name": "bindAddress", "label": "Listen on", "kind": "string", "default": "127.0.0.1", "help": "0.0.0.0 for all interfaces. MLLP has no encryption or login — keep it on a trusted network/VPN."},
                    {"name": "allowedIps", "label": "Allowed sender IPs (comma-separated, blank = any)", "kind": "string", "default": ""}
                ]
            }),
            json!({
                "type": "entra", "displayName": "Microsoft Entra ID", "group": "action", "color": "#0078d4",
                "description": "Looks up, enables/disables users, revokes sessions and manages group membership through Microsoft Graph.",
                "inputs": 1, "outputs": ["main"],
                "parameters": [
                    {"name": "credentialId", "label": "Entra app credential", "kind": "credential", "credentialType": "entraApp", "default": ""},
                    {"name": "operation", "label": "Operation", "kind": "options", "default": "getUser",
                     "options": ["getUser","findUsers","disableUser","enableUser","revokeSessions","userGroups","addToGroup","removeFromGroup","groupMembers"]},
                    {"name": "user", "label": "User (UPN or id)", "kind": "string", "default": "", "placeholder": "{{ $json.email }}"},
                    {"name": "group", "label": "Group object ID", "kind": "string", "default": ""},
                    {"name": "search", "label": "Search text (findUsers)", "kind": "string", "default": ""}
                ]
            }),
            json!({
                "type": "activeDirectory", "displayName": "Active Directory (LDAP)", "group": "action", "color": "#00a4ef",
                "description": "Finds users, searches, enables/disables accounts and manages group membership in on-premises AD over LDAPS.",
                "inputs": 1, "outputs": ["main"],
                "parameters": [
                    {"name": "credentialId", "label": "LDAP credential", "kind": "credential", "credentialType": "ldap", "default": ""},
                    {"name": "operation", "label": "Operation", "kind": "options", "default": "findUser", "options": ["findUser","search","disableUser","enableUser","addToGroup","removeFromGroup"]},
                    {"name": "user", "label": "User (sAMAccountName, UPN or email)", "kind": "string", "default": ""},
                    {"name": "groupDn", "label": "Group DN (add/remove)", "kind": "string", "default": "", "placeholder": "CN=VPN Users,OU=Groups,DC=delta,DC=local"},
                    {"name": "filter", "label": "LDAP filter (search)", "kind": "string", "default": "(&(objectClass=user)(department={{ $json.department }}))",
                     "help": "Values inserted by expressions are LDAP-escaped automatically."},
                    {"name": "baseDn", "label": "Base DN (blank = credential's)", "kind": "string", "default": ""}
                ]
            }),
            json!({
                "type": "ai", "displayName": "AI", "group": "action", "color": "#8b5cf6",
                "description": "Summarises, classifies, extracts fields from, or runs a prompt over item text with the configured model (local Ollama by default — Settings → AI Copilot).",
                "inputs": 1, "outputs": ["main"],
                "parameters": [
                    {"name": "operation", "label": "Task", "kind": "options", "default": "summarize", "options": ["summarize","classify","extract","prompt"]},
                    {"name": "text", "label": "Text", "kind": "text", "default": "{{ $json.text }}"},
                    {"name": "categories", "label": "Categories (classify, comma-separated)", "kind": "string", "default": "", "placeholder": "Hardware, Software, Access request, Other"},
                    {"name": "fields", "label": "Fields to extract (name → what it is)", "kind": "fields", "default": []},
                    {"name": "instructions", "label": "Instructions / prompt", "kind": "text", "default": ""},
                    {"name": "outputField", "label": "Put the result in field", "kind": "string", "default": "ai"},
                    {"name": "localModel", "label": "Local model override (optional)", "kind": "string", "default": "", "placeholder": "qwen3:14b",
                     "help": "Used instead of the default Ollama model when this node runs locally."},
                    {"name": "cloudModel", "label": "Cloud model override (optional)", "kind": "string", "default": "", "placeholder": "anthropic/claude-sonnet-4.5",
                     "help": "Used instead of the default cloud model when this workflow may use it (PHI protection decides)."}
                ]
            }),
            json!({
                "type": "aiAgent", "displayName": "AI Agent", "group": "action", "color": "#7c3aed",
                "description": "A model that works on each item's prompt by calling tools — your workflows, a read-only database query, web GETs — until it has the answer.",
                "inputs": 1, "outputs": ["main"],
                "parameters": [
                    {"name": "prompt", "label": "Prompt", "kind": "text", "default": "{{ $json.text }}",
                     "help": "The task or question for this item. Expressions work, e.g. Ticket from {{ $json.from }}: {{ $json.text }}"},
                    {"name": "system", "label": "Instructions (role, rules, answer format)", "kind": "text", "default": "",
                     "placeholder": "You are the IT service desk triage agent. Answer in two sentences and end with the ticket priority."},
                    {"name": "tools", "label": "Workflow tools", "kind": "agentTools", "default": [],
                     "help": "Workflows the agent may run. Each needs a 'When Called by Another Workflow' trigger; it receives the model's arguments as its item (at least {query}) and its last node's output goes back to the model. Describe clearly when to use each."},
                    {"name": "sqlCredentialId", "label": "Read-only SQL tool (PostgreSQL credential, optional)", "kind": "credential", "credentialType": "postgres", "default": "",
                     "help": "Lets the agent run SELECT queries (up to 100 rows, 15 s). Runs in a READ ONLY transaction, so it can't change data. Prefer a database user with access to only what the agent needs."},
                    {"name": "httpGet", "label": "Allow web GET requests (outbound policy applies)", "kind": "boolean", "default": false},
                    {"name": "maxSteps", "label": "Max steps", "kind": "number", "default": 6, "help": "Model turns before it must answer (1–20)."},
                    {"name": "memory", "label": "Memory", "kind": "options", "default": "none", "options": ["none","session"],
                     "help": "session: remembers the last 20 messages per session key (stored encrypted)."},
                    {"name": "sessionKey", "label": "Session key", "kind": "string", "default": "{{ $json.sessionId }}", "showFor": {"memory": ["session"]},
                     "help": "e.g. the ticket number or the sender's address."},
                    {"name": "outputField", "label": "Put the result in field", "kind": "string", "default": "agent",
                     "help": "{output, steps[{tool, input, ok, result}], model, cost}"},
                    {"name": "localModel", "label": "Local model override (optional)", "kind": "string", "default": "", "placeholder": "qwen3:14b"},
                    {"name": "cloudModel", "label": "Cloud model override (optional)", "kind": "string", "default": "", "placeholder": "anthropic/claude-sonnet-4.5"}
                ]
            }),
            json!({
                "type": "noOp", "displayName": "No Operation", "group": "action", "color": "#b0b0b0",
                "description": "Passes items through unchanged.",
                "inputs": 1, "outputs": ["main"], "parameters": []
            }),
        ]
    })
}

pub fn describe(node_type: &str) -> Option<&'static Value> {
    descriptions().iter().find(|d| d["type"] == node_type)
}

pub fn is_trigger(node_type: &str) -> bool {
    describe(node_type).map(|d| d["group"] == "trigger").unwrap_or(false)
}

/// Output labels of a concrete node (Switch's outputs depend on its rules).
pub fn node_outputs(node: &Node) -> Vec<String> {
    if node.node_type == "switch" {
        let mut v: Vec<String> = node
            .parameters
            .get("rules")
            .and_then(|r| r.as_array())
            .map(|a| {
                a.iter()
                    .enumerate()
                    .map(|(i, r)| r["name"].as_str().map(str::trim).filter(|n| !n.is_empty()).map(String::from).unwrap_or_else(|| format!("rule {i}")))
                    .collect()
            })
            .unwrap_or_default();
        let fallback = match node.parameters.get("fallback") {
            Some(Value::Bool(b)) => *b,
            Some(Value::String(s)) => s == "true",
            _ => true,
        };
        if fallback || v.is_empty() {
            v.push("fallback".into());
        }
        return v;
    }
    describe(&node.node_type)
        .and_then(|d| d["outputs"].as_array())
        .map(|a| a.iter().filter_map(|o| o.as_str().map(String::from)).collect())
        .unwrap_or_else(|| vec!["main".into()])
}

// ------------------------------------------------------------------ context

pub struct NodeCtx<'a> {
    pub node: &'a Node,
    pub workflow: &'a Workflow,
    pub execution_id: &'a str,
    pub node_outputs: &'a HashMap<String, Items>,
    pub state: &'a AppState,
    /// Per-node memory for the length of one execution (Loop Over Items).
    pub node_state: &'a std::sync::Mutex<HashMap<String, Value>>,
    /// Sub-workflow nesting depth.
    pub depth: usize,
    /// `$vars` for expressions.
    pub vars: &'a Map<String, Value>,
    /// Long waits may pause the execution (it continues from the job queue later).
    pub persist_waits: bool,
}

/// Raised by the Wait node to ask the engine to pause until `until` (RFC 3339).
#[derive(Debug)]
pub struct WaitRequest {
    pub until: String,
}

impl std::fmt::Display for WaitRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "waiting until {}", self.until)
    }
}

impl std::error::Error for WaitRequest {}

/// Waits at least this long are persisted instead of held in memory.
pub const PERSIST_WAIT_SECS: f64 = 65.0;

impl<'a> NodeCtx<'a> {
    /// Raw (unresolved) parameter, falling back to the declared default.
    pub fn raw(&self, name: &str) -> Value {
        if let Some(v) = self.node.parameters.get(name) {
            return v.clone();
        }
        describe(&self.node.node_type)
            .and_then(|d| d["parameters"].as_array())
            .and_then(|ps| ps.iter().find(|p| p["name"] == name))
            .map(|p| p["default"].clone())
            .unwrap_or(Value::Null)
    }

    /// Parameter with `{{ }}` expressions resolved against `item`.
    pub fn expr_ctx<'b>(&'b self, item: &'b Value, idx: usize) -> ExprCtx<'b> {
        ExprCtx {
            item,
            item_index: idx,
            node_outputs: self.node_outputs,
            execution_id: self.execution_id,
            workflow_id: &self.workflow.id,
            workflow_name: &self.workflow.name,
            vars: self.vars,
        }
    }

    pub fn param(&self, name: &str, item: &Value, idx: usize) -> Result<Value> {
        expr::resolve_value(&self.raw(name), &self.expr_ctx(item, idx)).with_context(|| format!("parameter '{name}'"))
    }

    pub fn param_str(&self, name: &str, item: &Value, idx: usize) -> Result<String> {
        Ok(expr::value_to_string(&self.param(name, item, idx)?))
    }

    pub fn param_bool(&self, name: &str) -> bool {
        match self.raw(name) {
            Value::Bool(b) => b,
            Value::String(s) => s == "true",
            _ => false,
        }
    }

    pub fn param_f64(&self, name: &str, item: &Value, idx: usize) -> Result<f64> {
        let v = self.param(name, item, idx)?;
        to_f64(&v).ok_or_else(|| anyhow!("parameter '{name}' must be a number"))
    }
}

fn to_f64(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse().ok(),
        Value::Bool(b) => Some(if *b { 1.0 } else { 0.0 }),
        _ => None,
    }
}

/// Parse a JSON-ish parameter: may already be JSON, or a string containing JSON.
fn parse_json_param(v: Value) -> Result<Value> {
    match v {
        Value::String(s) if s.trim().is_empty() => Ok(Value::Null),
        Value::String(s) => serde_json::from_str(&s).map_err(|e| anyhow!("invalid JSON: {e}")),
        other => Ok(other),
    }
}

fn to_items(v: Value) -> Items {
    match v {
        Value::Array(a) => a.into_iter().map(wrap_item).collect(),
        Value::Null => vec![],
        other => vec![wrap_item(other)],
    }
}

fn wrap_item(v: Value) -> Value {
    if v.is_object() { v } else { json!({ "value": v }) }
}

// ------------------------------------------------------------------ execution

pub async fn execute(ctx: &NodeCtx<'_>, mut inputs: Vec<Items>) -> Result<Vec<Items>> {
    let input = if inputs.is_empty() { vec![] } else { inputs.remove(0) };
    match ctx.node.node_type.as_str() {
        "manualTrigger" => {
            if !input.is_empty() {
                return Ok(vec![input]);
            }
            let data = parse_json_param(ctx.raw("testData"))?;
            let items = to_items(data);
            Ok(vec![if items.is_empty() { vec![json!({})] } else { items }])
        }
        "emailTrigger" => {
            if !input.is_empty() {
                return Ok(vec![input]);
            }
            // Test run: peek at up to 5 unread emails without marking them read.
            let (ctype, cred) = ctx.state.load_credential(&expr::value_to_string(&ctx.raw("credentialId"))).context("IMAP credential")?;
            if ctype != "imap" {
                bail!("choose an IMAP credential");
            }
            let opt = crate::messaging::ImapOptions { mailbox: expr::value_to_string(&ctx.raw("mailbox")), mark_read: false, after_uid: None, max: 5, attachment_contents: ctx.param_bool("attachmentContents") };
            let (items, _, _) = crate::messaging::fetch_new_mail(ctx.state, &cred, &opt, ctx.workflow.settings.contains_phi).await?;
            Ok(vec![items])
        }
        "postgresTrigger" => {
            if !input.is_empty() {
                return Ok(vec![input]);
            }
            // Test run: a sample event built from the table, nothing installed or advanced.
            let (_, cred) = credential_of(ctx, &["postgres"])?;
            let cfg = crate::postgres::TriggerConfig::from_params(&ctx.node.parameters);
            Ok(vec![crate::postgres::sample(ctx.state, &cred, ctx.workflow.settings.contains_phi, &cfg).await?])
        }
        "sendEmail" => exec_send_email(ctx, input).await.map(|i| vec![i]),
        "ai" => exec_ai(ctx, input).await.map(|i| vec![i]),
        "aiAgent" => exec_agent(ctx, input).await.map(|i| vec![i]),
        "sql" => exec_sql(ctx, input).await.map(|i| vec![i]),
        "postgres" => exec_postgres(ctx, input).await.map(|i| vec![i]),
        "sftp" => exec_sftp(ctx, input).await.map(|i| vec![i]),
        "localFiles" => exec_local_files(ctx, input).await.map(|i| vec![i]),
        "extractDocument" => exec_extract_document(ctx, input).await.map(|i| vec![i]),
        "convertToFile" => exec_convert_to_file(ctx, input).await.map(|i| vec![i]),
        "pdf" => exec_pdf(ctx, input).await.map(|i| vec![i]),
        "wordTemplate" => exec_word_template(ctx, input).await.map(|i| vec![i]),
        "teams" => exec_teams(ctx, input).await.map(|i| vec![i]),
        "slack" => exec_slack(ctx, input).await.map(|i| vec![i]),
        "fhir" => exec_fhir(ctx, input).await.map(|i| vec![i]),
        "hl7" => exec_hl7(ctx, input).await.map(|i| vec![i]),
        "entra" | "activeDirectory" => exec_directory(ctx, input).await.map(|i| vec![i]),
        "hl7Trigger" => Ok(vec![if input.is_empty() {
            vec![crate::healthcare::parse_hl7("MSH|^~\\&|TEST|TEST|N8R|N8R|20260101000000||ADT^A01|TEST0001|P|2.5\rPID|1||TEST123^^^TEST^MR||TEST^PATIENT||19700101|U")?]
        } else {
            input
        }]),
        "webhook" | "workflowTrigger" | "errorTrigger" => Ok(vec![if input.is_empty() { vec![json!({})] } else { input }]),
        "switch" => exec_switch(ctx, input),
        "splitInBatches" => exec_split(ctx, input),
        "executeWorkflow" => exec_subworkflow(ctx, input).await.map(|i| vec![i]),
        "schedule" => Ok(vec![if input.is_empty() {
            vec![json!({ "timestamp": chrono::Local::now().to_rfc3339() })]
        } else {
            input
        }]),
        "noOp" => Ok(vec![input]),
        "wait" => {
            let first = input.first().cloned().unwrap_or(json!({}));
            let until = ctx.param_str("until", &first, 0)?;
            let secs = if !until.trim().is_empty() {
                let t = chrono::DateTime::parse_from_rfc3339(until.trim()).map_err(|e| anyhow!("'until' must be an RFC 3339 time like 2026-12-01T17:00:00-06:00: {e}"))?;
                (t.with_timezone(&chrono::Utc) - chrono::Utc::now()).num_milliseconds().max(0) as f64 / 1000.0
            } else {
                ctx.param_f64("seconds", &first, 0)?.max(0.0)
            };
            if secs >= PERSIST_WAIT_SECS && ctx.persist_waits {
                let at = chrono::Utc::now() + chrono::Duration::milliseconds((secs * 1000.0) as i64);
                return Err(anyhow::Error::new(WaitRequest { until: at.to_rfc3339() }));
            }
            if secs > 3600.0 {
                bail!("waits over an hour need a production run (webhook, schedule…) so they can be saved; test runs wait at most 1 hour");
            }
            tokio::time::sleep(Duration::from_secs_f64(secs)).await;
            Ok(vec![input])
        }
        "set" => exec_set(ctx, input).map(|i| vec![i]),
        "if" => exec_if(ctx, input),
        "merge" => {
            let second = if inputs.is_empty() { vec![] } else { inputs.remove(0) };
            exec_merge(ctx, input, second).map(|i| vec![i])
        }
        "code" => exec_code(ctx, input).await.map(|i| vec![i]),
        "httpRequest" => exec_http(ctx, input).await.map(|i| vec![i]),
        other => bail!("node type '{other}' is not executable"),
    }
}

fn set_path(target: &mut Value, path: &str, val: Value) {
    let mut cur = target;
    let parts: Vec<&str> = path.split('.').collect();
    for (i, p) in parts.iter().enumerate() {
        if !cur.is_object() {
            *cur = Value::Object(Map::new());
        }
        let obj = cur.as_object_mut().unwrap();
        if i == parts.len() - 1 {
            obj.insert(p.to_string(), val);
            return;
        }
        cur = obj.entry(p.to_string()).or_insert_with(|| Value::Object(Map::new()));
    }
}

fn exec_set(ctx: &NodeCtx, input: Items) -> Result<Items> {
    let keep_only = ctx.param_bool("keepOnlySet");
    let fields = ctx.raw("fields");
    let fields = fields.as_array().cloned().unwrap_or_default();
    let mut out = Vec::with_capacity(input.len());
    for (idx, item) in input.iter().enumerate() {
        let mut new_item = if keep_only { json!({}) } else { item.clone() };
        for f in &fields {
            let name = f["name"].as_str().unwrap_or("").trim();
            if name.is_empty() {
                continue;
            }
            let val = expr::resolve_value(&f["value"], &ctx.expr_ctx(item, idx)).with_context(|| format!("field '{name}'"))?;
            set_path(&mut new_item, name, val);
        }
        out.push(new_item);
    }
    Ok(out)
}

fn loose_eq(a: &Value, b: &Value) -> bool {
    if a == b {
        return true;
    }
    if let (Some(x), Some(y)) = (to_f64(a), to_f64(b)) {
        if !(a.is_boolean() || b.is_boolean()) {
            return x == y;
        }
    }
    expr::value_to_string(a) == expr::value_to_string(b)
}

fn is_empty(v: &Value) -> bool {
    match v {
        Value::Null => true,
        Value::String(s) => s.is_empty(),
        Value::Array(a) => a.is_empty(),
        Value::Object(o) => o.is_empty(),
        _ => false,
    }
}

pub fn compare(op: &str, a: &Value, b: &Value) -> Result<bool> {
    let sa = expr::value_to_string(a);
    let sb = expr::value_to_string(b);
    let num = || -> Result<(f64, f64)> {
        Ok((
            to_f64(a).ok_or_else(|| anyhow!("'{sa}' is not a number"))?,
            to_f64(b).ok_or_else(|| anyhow!("'{sb}' is not a number"))?,
        ))
    };
    Ok(match op {
        "equals" => loose_eq(a, b),
        "notEquals" => !loose_eq(a, b),
        "contains" => match a {
            Value::Array(arr) => arr.iter().any(|x| loose_eq(x, b)),
            _ => sa.contains(&sb),
        },
        "notContains" => !compare("contains", a, b)?,
        "startsWith" => sa.starts_with(&sb),
        "endsWith" => sa.ends_with(&sb),
        "gt" => { let (x, y) = num()?; x > y }
        "gte" => { let (x, y) = num()?; x >= y }
        "lt" => { let (x, y) = num()?; x < y }
        "lte" => { let (x, y) = num()?; x <= y }
        "isEmpty" => is_empty(a),
        "isNotEmpty" => !is_empty(a),
        "regex" => regex::Regex::new(&sb).map_err(|e| anyhow!("bad regex: {e}"))?.is_match(&sa),
        "isTrue" => matches!(a, Value::Bool(true)) || sa == "true",
        "isFalse" => matches!(a, Value::Bool(false)) || sa == "false",
        other => bail!("unknown operation '{other}'"),
    })
}

fn exec_if(ctx: &NodeCtx, input: Items) -> Result<Vec<Items>> {
    let op = expr::value_to_string(&ctx.raw("operation"));
    let (mut t, mut f) = (vec![], vec![]);
    for (idx, item) in input.into_iter().enumerate() {
        let a = ctx.param("value1", &item, idx)?;
        let b = ctx.param("value2", &item, idx)?;
        if compare(&op, &a, &b)? { t.push(item) } else { f.push(item) }
    }
    Ok(vec![t, f])
}

fn exec_switch(ctx: &NodeCtx, input: Items) -> Result<Vec<Items>> {
    let op = expr::value_to_string(&ctx.raw("operation"));
    let rules = ctx.raw("rules").as_array().cloned().unwrap_or_default();
    let n_out = node_outputs(ctx.node).len();
    let has_fallback = n_out > rules.len();
    let to_all = ctx.param_bool("sendToAll");
    let mut outs = vec![vec![]; n_out];
    for (idx, item) in input.into_iter().enumerate() {
        let v = ctx.param("value", &item, idx)?;
        let ectx = ctx.expr_ctx(&item, idx);
        let mut matched = false;
        for (j, r) in rules.iter().enumerate() {
            let rv = expr::resolve_value(&r["value"], &ectx).with_context(|| format!("rule {j}"))?;
            if compare(&op, &v, &rv)? {
                outs[j].push(ectx.item.clone());
                matched = true;
                if !to_all {
                    break;
                }
            }
        }
        if !matched && has_fallback {
            outs[n_out - 1].push(item.clone());
        }
    }
    Ok(outs)
}

/// Loop Over Items: first call queues the items and emits the first batch on
/// "loop"; each call coming back round the loop collects results and emits the
/// next batch, until everything leaves on "done".
fn exec_split(ctx: &NodeCtx, input: Items) -> Result<Vec<Items>> {
    let size = ctx.param_f64("batchSize", &json!({}), 0)?.max(1.0) as usize;
    let mut st = ctx.node_state.lock().unwrap_or_else(|p| p.into_inner());
    let entry = st.entry(ctx.node.id.clone()).or_insert_with(|| json!({ "active": false }));
    if entry["active"] != json!(true) {
        *entry = json!({ "active": true, "queue": input, "done": [] });
    } else {
        entry["done"].as_array_mut().unwrap().extend(input);
    }
    let queue = entry["queue"].as_array_mut().unwrap();
    if queue.is_empty() {
        let done = entry["done"].as_array().cloned().unwrap_or_default();
        *entry = json!({ "active": false });
        return Ok(vec![done, vec![]]);
    }
    let batch: Items = queue.drain(..size.min(queue.len())).collect();
    Ok(vec![vec![], batch])
}

pub const MAX_SUBWORKFLOW_DEPTH: usize = 5;

async fn exec_subworkflow(ctx: &NodeCtx<'_>, input: Items) -> Result<Items> {
    let id = expr::value_to_string(&ctx.raw("workflowId"));
    if id.trim().is_empty() {
        bail!("choose the workflow to execute");
    }
    if ctx.depth >= MAX_SUBWORKFLOW_DEPTH {
        bail!("sub-workflows nested more than {MAX_SUBWORKFLOW_DEPTH} deep (is a workflow calling itself?)");
    }
    let wf = ctx.state.db.get_workflow(&id)?.ok_or_else(|| anyhow!("workflow '{id}' not found"))?;
    let trigger = wf
        .nodes
        .iter()
        .find(|n| n.node_type == "workflowTrigger" && !n.disabled)
        .ok_or_else(|| anyhow!("workflow '{}' has no 'When Called by Another Workflow' trigger", wf.name))?
        .id
        .clone();
    let each = expr::value_to_string(&ctx.raw("mode")) == "each";
    let input = if input.is_empty() { vec![json!({})] } else { input };
    let batches: Vec<Items> = if each { input.into_iter().map(|i| vec![i]).collect() } else { vec![input] };
    let actor = format!("workflow '{}' ({})", ctx.workflow.name, ctx.workflow.id);
    let mut out = vec![];
    for b in batches {
        let req = crate::engine::RunRequest {
            workflow: wf.clone(),
            mode: "subworkflow".into(),
            start_node: Some(trigger.clone()),
            trigger_items: Some(b),
            depth: ctx.depth + 1,
            pins: Default::default(),
            resume: None,
            persist_waits: false,
        };
        let res = crate::engine::run_nested(ctx.state, req, &actor).await;
        if res.status != "success" {
            bail!("sub-workflow '{}' failed (execution {}): {}", wf.name, res.execution_id, res.error.unwrap_or_default());
        }
        out.extend(res.last_output);
    }
    Ok(out)
}

fn credential_of(ctx: &NodeCtx, want: &[&str]) -> Result<(String, Value)> {
    let id = expr::value_to_string(&ctx.raw("credentialId"));
    if id.is_empty() {
        bail!("choose a credential");
    }
    let (t, data) = ctx.state.load_credential(&id).context("loading credential")?;
    if !want.contains(&t.as_str()) {
        bail!("this node needs a {} credential, not {t}", want.join(" or "));
    }
    Ok((t, data))
}

fn each_item(input: Items) -> Items {
    if input.is_empty() { vec![json!({})] } else { input }
}

async fn exec_send_email(ctx: &NodeCtx<'_>, input: Items) -> Result<Items> {
    let (_, cred) = credential_of(ctx, &["smtp"])?;
    let mut out = vec![];
    for (i, item) in each_item(input).iter().enumerate() {
        let mail = crate::messaging::Email {
            to: ctx.param_str("to", item, i)?,
            cc: ctx.param_str("cc", item, i)?,
            bcc: ctx.param_str("bcc", item, i)?,
            reply_to: ctx.param_str("replyTo", item, i)?,
            subject: ctx.param_str("subject", item, i)?,
            body: ctx.param_str("body", item, i)?,
            html: expr::value_to_string(&ctx.raw("format")) == "html",
        };
        let mut r = crate::messaging::send_email(ctx.state, &cred, &mail, ctx.workflow.settings.contains_phi).await?;
        r["to"] = json!(mail.to);
        r["subject"] = json!(mail.subject);
        out.push(r);
    }
    Ok(out)
}

async fn exec_teams(ctx: &NodeCtx<'_>, input: Items) -> Result<Items> {
    let (_, cred) = credential_of(ctx, &["teamsWebhook"])?;
    let mut out = vec![];
    for (i, item) in each_item(input).iter().enumerate() {
        let facts: Vec<(String, String)> = match ctx.param("facts", item, i)? {
            Value::Array(a) => a
                .iter()
                .filter_map(|f| Some((f["name"].as_str()?.to_string(), expr::value_to_string(&f["value"]))))
                .filter(|(n, _)| !n.trim().is_empty())
                .collect(),
            _ => vec![],
        };
        let button = Some((ctx.param_str("buttonText", item, i)?, ctx.param_str("buttonUrl", item, i)?));
        let title = ctx.param_str("title", item, i)?;
        let text = ctx.param_str("text", item, i)?;
        if title.is_empty() && text.is_empty() && facts.is_empty() {
            bail!("nothing to post: give a title, message or facts");
        }
        out.push(crate::messaging::post_teams(ctx.state, &cred, &title, &text, &facts, button, ctx.workflow.settings.contains_phi).await?);
    }
    Ok(out)
}

async fn exec_slack(ctx: &NodeCtx<'_>, input: Items) -> Result<Items> {
    let (t, cred) = credential_of(ctx, &["slackWebhook", "slackBot"])?;
    let mut out = vec![];
    for (i, item) in each_item(input).iter().enumerate() {
        let text = ctx.param_str("text", item, i)?;
        if text.trim().is_empty() {
            bail!("the message is empty");
        }
        out.push(crate::messaging::post_slack(ctx.state, &t, &cred, &ctx.param_str("channel", item, i)?, &text, ctx.workflow.settings.contains_phi).await?);
    }
    Ok(out)
}

async fn exec_sql(ctx: &NodeCtx<'_>, input: Items) -> Result<Items> {
    let (t, cred) = credential_of(ctx, &["postgres", "mysql", "mssql"])?;
    let sql = expr::value_to_string(&ctx.raw("query"));
    if sql.trim().is_empty() {
        bail!("the SQL is empty");
    }
    let select = expr::value_to_string(&ctx.raw("operation")) != "execute";
    let max_rows = ctx.param_f64("maxRows", &json!({}), 0).unwrap_or(1000.0).clamp(1.0, 10_000.0) as usize;
    let mut items = each_item(input);
    if expr::value_to_string(&ctx.raw("mode")) == "once" {
        items.truncate(1);
    }
    let mut out = vec![];
    for (i, item) in items.iter().enumerate() {
        let params: Vec<Value> = match ctx.param("params", item, i)? {
            Value::Array(a) => a.iter().map(|f| f["value"].clone()).collect(),
            _ => vec![],
        };
        let req = crate::data::SqlRequest { sql: sql.clone(), params, select, max_rows };
        out.extend(crate::data::run_sql(ctx.state, &t, &cred, &req, ctx.workflow.settings.contains_phi).await?);
    }
    Ok(out)
}

async fn exec_postgres(ctx: &NodeCtx<'_>, input: Items) -> Result<Items> {
    use crate::postgres as pg;
    let (_, cred) = credential_of(ctx, &["postgres"])?;
    let operation = expr::value_to_string(&ctx.raw("operation"));
    let mut items = each_item(input);
    if matches!(operation.as_str(), "select" | "delete" | "executeQuery") && expr::value_to_string(&ctx.raw("mode")) == "once" {
        items.truncate(1);
    }
    let first = items[0].clone();
    let mut conditions = vec![];
    let mut mappings = vec![];
    let mut query_params = vec![];
    let manual = expr::value_to_string(&ctx.raw("columnMode")) == "manual";
    for (i, item) in items.iter().enumerate() {
        match operation.as_str() {
            "select" | "delete" => conditions.push(pg::parse_conditions(&ctx.param("conditions", item, i)?)),
            "insert" | "update" | "upsert" => mappings.push(if manual { Some(pg::parse_mapping(&ctx.param("columns", item, i)?)) } else { None }),
            "executeQuery" => query_params.push(match ctx.param("params", item, i)? {
                Value::Array(a) => a.iter().map(|f| f["value"].clone()).collect(),
                _ => vec![],
            }),
            _ => {}
        }
    }
    let req = pg::Request {
        schema: ctx.param_str("schema", &first, 0)?,
        table: ctx.param_str("table", &first, 0)?,
        conditions,
        any: expr::value_to_string(&ctx.raw("combine")).eq_ignore_ascii_case("or"),
        order: ctx.param_str("sort", &first, 0)?,
        limit: ctx.param_f64("limit", &first, 0).unwrap_or(100.0).max(0.0) as usize,
        mappings,
        items,
        match_columns: pg::split_list(&ctx.param_str("matchColumns", &first, 0)?),
        returning: ctx.param_bool("returnRows"),
        ignore_conflicts: ctx.param_bool("ignoreConflicts"),
        allow_all_rows: ctx.param_bool("allowAllRows"),
        single_transaction: expr::value_to_string(&ctx.raw("transaction")) != "none",
        query: expr::value_to_string(&ctx.raw("query")),
        query_params,
        query_returns_rows: ctx.param_bool("returnsRows"),
        operation,
    };
    pg::run(ctx.state, &cred, ctx.workflow.settings.contains_phi, req).await
}

async fn exec_local_files(ctx: &NodeCtx<'_>, input: Items) -> Result<Items> {
    use crate::files;
    let roots = files::allowed_roots();
    let op = expr::value_to_string(&ctx.raw("operation"));
    let overwrite = ctx.param_bool("overwrite");
    let mut out = vec![];
    for (i, item) in each_item(input).into_iter().enumerate() {
        let path = files::resolve(&ctx.param_str("path", &item, i)?, &roots)?;
        let shown = files::display(&path);
        match op.as_str() {
            "list" => {
                let pattern = ctx.param_str("pattern", &item, i)?;
                let recursive = ctx.param_bool("recursive");
                let mut stack = vec![path.clone()];
                let mut found = 0usize;
                while let Some(dir) = stack.pop() {
                    let mut rd = tokio::fs::read_dir(&dir).await.with_context(|| format!("listing {}", files::display(&dir)))?;
                    while let Some(e) = rd.next_entry().await? {
                        let md = e.metadata().await?;
                        let name = e.file_name().to_string_lossy().to_string();
                        if md.is_dir() {
                            if recursive {
                                stack.push(e.path());
                            }
                            continue;
                        }
                        if !files::glob_match(&pattern, &name) {
                            continue;
                        }
                        let modified = md.modified().ok().map(|t| chrono::DateTime::<chrono::Utc>::from(t).to_rfc3339());
                        out.push(json!({ "path": files::display(&e.path()), "name": name, "size": md.len(), "modified": modified }));
                        found += 1;
                        if found >= 5000 {
                            bail!("more than 5000 files — narrow the folder or filter");
                        }
                    }
                }
            }
            "read" => {
                let md = tokio::fs::metadata(&path).await.with_context(|| format!("{shown} doesn't exist"))?;
                if md.len() as usize > files::max_bytes() {
                    bail!("{shown} is larger than {} MB", files::max_bytes() / 1024 / 1024);
                }
                let bytes = tokio::fs::read(&path).await.with_context(|| format!("reading {shown}"))?;
                let name = path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
                let mut it = if item.is_object() { item.clone() } else { json!({}) };
                set_path(&mut it, &ctx.param_str("fileField", &item, i)?, files::file_value(&name, None, &bytes));
                it["path"] = json!(shown);
                out.push(it);
            }
            "write" => {
                let bytes = if expr::value_to_string(&ctx.raw("source")) == "text" {
                    ctx.param_str("content", &item, i)?.into_bytes()
                } else {
                    files::from_item(&item, &ctx.param_str("fileField", &item, i)?)?.bytes
                };
                if path.is_dir() {
                    bail!("{shown} is a folder — give a file name");
                }
                if path.exists() && !overwrite {
                    bail!("{shown} already exists (turn on Overwrite to replace it)");
                }
                tokio::fs::write(&path, &bytes).await.with_context(|| format!("writing {shown}"))?;
                out.push(json!({ "path": shown, "size": bytes.len(), "written": true }));
            }
            "move" => {
                let to = files::resolve(&ctx.param_str("newPath", &item, i)?, &roots)?;
                let to = if to.is_dir() { to.join(path.file_name().ok_or_else(|| anyhow!("bad path"))?) } else { to };
                if to.exists() && !overwrite {
                    bail!("{} already exists", files::display(&to));
                }
                if tokio::fs::rename(&path, &to).await.is_err() {
                    // across drives: copy, then remove
                    tokio::fs::copy(&path, &to).await.with_context(|| format!("moving {shown}"))?;
                    tokio::fs::remove_file(&path).await?;
                }
                out.push(json!({ "path": shown, "newPath": files::display(&to), "moved": true }));
            }
            "delete" => {
                if path.is_dir() {
                    bail!("{shown} is a folder — only files are deleted");
                }
                tokio::fs::remove_file(&path).await.with_context(|| format!("deleting {shown}"))?;
                out.push(json!({ "path": shown, "deleted": true }));
            }
            "mkdir" => {
                tokio::fs::create_dir_all(&path).await.with_context(|| format!("creating {shown}"))?;
                out.push(json!({ "path": shown, "created": true }));
            }
            other => bail!("unknown operation '{other}'"),
        }
    }
    Ok(out)
}

async fn exec_sftp(ctx: &NodeCtx<'_>, input: Items) -> Result<Items> {
    let (_, cred) = credential_of(ctx, &["sftp"])?;
    let op = expr::value_to_string(&ctx.raw("operation"));
    let sftp = crate::data::sftp_connect(ctx.state, &cred, ctx.workflow.settings.contains_phi).await?;
    let text = expr::value_to_string(&ctx.raw("encoding")) != "base64";
    let mut out = vec![];
    for (i, item) in each_item(input).iter().enumerate() {
        let path = ctx.param_str("path", item, i)?;
        let s = &sftp.session;
        match op.as_str() {
            "list" => out.extend(sftp.list(&path, &ctx.param_str("pattern", item, i)?).await?),
            "download" => out.push(sftp.download(&path, text).await?),
            "upload" => out.push(sftp.upload(&path, &ctx.param_str("content", item, i)?, !text).await?),
            "rename" => {
                let to = ctx.param_str("newPath", item, i)?;
                s.rename(path.clone(), to.clone()).await.map_err(|e| anyhow!("SFTP rename: {e}"))?;
                out.push(json!({ "path": path, "newPath": to, "renamed": true }));
            }
            "delete" => {
                s.remove_file(path.clone()).await.map_err(|e| anyhow!("SFTP delete {path}: {e}"))?;
                out.push(json!({ "path": path, "deleted": true }));
            }
            "mkdir" => {
                s.create_dir(path.clone()).await.map_err(|e| anyhow!("SFTP mkdir {path}: {e}"))?;
                out.push(json!({ "path": path, "created": true }));
            }
            other => bail!("unknown operation '{other}'"),
        }
    }
    Ok(out)
}

async fn exec_fhir(ctx: &NodeCtx<'_>, input: Items) -> Result<Items> {
    use crate::healthcare::{bundle_entries, fhir_request, FhirCall};
    let cred_id = expr::value_to_string(&ctx.raw("credentialId"));
    let (_, cred) = credential_of(ctx, &["fhir"])?;
    let op = expr::value_to_string(&ctx.raw("operation"));
    let phi = ctx.workflow.settings.contains_phi;
    let mut out = vec![];
    for (i, item) in each_item(input).iter().enumerate() {
        let rt = ctx.param_str("resourceType", item, i)?;
        if rt.is_empty() || !rt.chars().all(|c| c.is_ascii_alphanumeric()) {
            bail!("resource type must be a FHIR type name like Patient");
        }
        let id = ctx.param_str("id", item, i)?;
        let need_id = || -> Result<String> {
            if id.is_empty() || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.') {
                bail!("give a valid resource id");
            }
            Ok(id.clone())
        };
        let resource = || -> Result<Value> {
            let v = parse_json_param(ctx.param("resource", item, i)?)?;
            if !v.is_object() {
                bail!("the resource must be a JSON object");
            }
            Ok(v)
        };
        let call = |method: reqwest::Method, path: String, body: Option<Value>| FhirCall { method, path, body, content_type: "application/fhir+json" };
        match op.as_str() {
            "read" => out.push(fhir_request(ctx.state, &cred_id, &cred, call(reqwest::Method::GET, format!("{rt}/{}", need_id()?), None), phi).await?.1),
            "search" => {
                let params: Vec<(String, String)> = match ctx.param("searchParams", item, i)? {
                    Value::Array(a) => a.iter().filter_map(|f| Some((f["name"].as_str()?.trim().to_string(), expr::value_to_string(&f["value"])))).filter(|(k, _)| !k.is_empty()).collect(),
                    _ => vec![],
                };
                let mut url = reqwest::Url::parse("http://x/")?;
                url.query_pairs_mut().extend_pairs(params.iter());
                let mut path = format!("{rt}{}", url.query().map(|q| format!("?{q}")).unwrap_or_default());
                let max_pages = ctx.param_f64("maxPages", item, i).unwrap_or(5.0).clamp(1.0, 50.0) as usize;
                for _ in 0..max_pages {
                    let (_, bundle) = fhir_request(ctx.state, &cred_id, &cred, call(reqwest::Method::GET, path.clone(), None), phi).await?;
                    let (entries, next) = bundle_entries(&bundle);
                    out.extend(entries);
                    match next {
                        Some(n) => path = n,
                        None => break,
                    }
                }
            }
            "create" => out.push(fhir_request(ctx.state, &cred_id, &cred, call(reqwest::Method::POST, rt.clone(), Some(resource()?)), phi).await?.1),
            "update" => {
                let mut r = resource()?;
                r["id"] = json!(need_id()?);
                out.push(fhir_request(ctx.state, &cred_id, &cred, call(reqwest::Method::PUT, format!("{rt}/{}", need_id()?), Some(r)), phi).await?.1);
            }
            "delete" => {
                let (status, _) = fhir_request(ctx.state, &cred_id, &cred, call(reqwest::Method::DELETE, format!("{rt}/{}", need_id()?), None), phi).await?;
                out.push(json!({ "resourceType": rt, "id": id, "deleted": true, "status": status }));
            }
            other => bail!("unknown FHIR operation '{other}'"),
        }
    }
    Ok(out)
}

async fn exec_hl7(ctx: &NodeCtx<'_>, input: Items) -> Result<Items> {
    use crate::healthcare as hc;
    let op = expr::value_to_string(&ctx.raw("operation"));
    let mut out = vec![];
    for (i, item) in each_item(input).iter().enumerate() {
        match op.as_str() {
            "parse" => out.push(hc::parse_hl7(&ctx.param_str("message", item, i)?)?),
            "build" => {
                let segs = parse_json_param(ctx.param("segments", item, i)?)?;
                let arr = segs.as_array().ok_or_else(|| anyhow!("segments must be a JSON array"))?;
                let raw = hc::build_hl7(arr)?;
                let mut parsed = hc::parse_hl7(&raw)?;
                parsed["raw"] = json!(raw);
                out.push(parsed);
            }
            "ack" => {
                let msg = hc::parse_hl7(&ctx.param_str("message", item, i)?)?;
                let ack = hc::ack_for(&msg, &expr::value_to_string(&ctx.raw("ackCode")), &ctx.param_str("ackText", item, i)?);
                out.push(json!({ "raw": ack, "controlId": msg["controlId"] }));
            }
            "send" => {
                let host = ctx.param_str("host", item, i)?;
                let port = ctx.param_f64("port", item, i)? as u16;
                if host.is_empty() {
                    bail!("give the receiving system's host");
                }
                let msg = ctx.param_str("message", item, i)?;
                hc::parse_hl7(&msg).context("the message to send isn't valid HL7")?;
                out.push(hc::mllp_send(ctx.state, &host, port, &msg.replace('\n', "\r"), ctx.workflow.settings.contains_phi).await?);
            }
            other => bail!("unknown HL7 operation '{other}'"),
        }
    }
    Ok(out)
}

async fn exec_directory(ctx: &NodeCtx<'_>, input: Items) -> Result<Items> {
    let is_entra = ctx.node.node_type == "entra";
    let cred_id = expr::value_to_string(&ctx.raw("credentialId"));
    let (_, cred) = credential_of(ctx, if is_entra { &["entraApp"] } else { &["ldap"] })?;
    let op = expr::value_to_string(&ctx.raw("operation"));
    let phi = ctx.workflow.settings.contains_phi;
    let mut out = vec![];
    for (i, item) in each_item(input).iter().enumerate() {
        let mut p = json!({});
        for k in ["user", "group", "search", "groupDn", "baseDn"] {
            if !ctx.raw(k).is_null() {
                p[k] = json!(ctx.param_str(k, item, i)?);
            }
        }
        if is_entra {
            out.extend(crate::directory::entra(ctx.state, &cred_id, &cred, &op, &p, phi).await?);
        } else {
            let raw = expr::value_to_string(&ctx.raw("filter"));
            p["filter"] = json!(expr::resolve_str_escaped(&raw, &ctx.expr_ctx(item, i), crate::directory::ldap_escape)?);
            out.extend(crate::directory::active_directory(ctx.state, &cred, &op, &p, phi).await?);
        }
    }
    Ok(out)
}

async fn exec_agent(ctx: &NodeCtx<'_>, input: Items) -> Result<Items> {
    let field = {
        let f = expr::value_to_string(&ctx.raw("outputField"));
        if f.trim().is_empty() { "agent".to_string() } else { f.trim().to_string() }
    };
    let tools: Vec<crate::agent::WorkflowTool> = match ctx.raw("tools") {
        Value::Array(a) => a
            .iter()
            .filter(|t| !t["workflowId"].as_str().unwrap_or("").is_empty())
            .map(|t| {
                let id = t["workflowId"].as_str().unwrap_or("").to_string();
                let label = t["name"].as_str().filter(|n| !n.trim().is_empty()).map(String::from).or_else(|| ctx.state.db.get_workflow(&id).ok().flatten().map(|w| w.name)).unwrap_or_else(|| "workflow".into());
                crate::agent::WorkflowTool {
                    name: crate::agent::tool_name(&label),
                    description: t["description"].as_str().filter(|d| !d.trim().is_empty()).map(String::from).unwrap_or_else(|| format!("Runs the '{label}' workflow.")),
                    workflow_id: id,
                }
            })
            .collect(),
        _ => vec![],
    };
    let mut seen = std::collections::HashSet::new();
    for t in &tools {
        if !seen.insert(t.name.clone()) || matches!(t.name.as_str(), "sql_query" | "http_get" | "current_time") {
            bail!("two tools are both named '{}' — give them different names", t.name);
        }
    }
    let sql = expr::value_to_string(&ctx.raw("sqlCredentialId"));
    let memory = expr::value_to_string(&ctx.raw("memory")) == "session";
    let mut out = vec![];
    for (i, item) in each_item(input).into_iter().enumerate() {
        let cfg = crate::agent::AgentConfig {
            system: ctx.param_str("system", &item, i)?,
            prompt: ctx.param_str("prompt", &item, i)?,
            workflow_tools: tools.clone(),
            sql_credential: if sql.trim().is_empty() { None } else { Some(sql.clone()) },
            http_get: ctx.param_bool("httpGet"),
            max_steps: ctx.param_f64("maxSteps", &item, i).unwrap_or(6.0).max(1.0) as usize,
            session: if memory { Some(ctx.param_str("sessionKey", &item, i)?) } else { None },
            local_model: ctx.param_str("localModel", &item, i)?,
            cloud_model: ctx.param_str("cloudModel", &item, i)?,
        };
        if memory && cfg.session.as_deref().is_none_or(|s| s.trim().is_empty()) {
            bail!("memory is on but the session key is empty for item {i}");
        }
        let actx = crate::agent::Ctx { state: ctx.state, workflow: ctx.workflow, node_id: &ctx.node.id, depth: ctx.depth };
        let res = crate::agent::run(&actx, &cfg).await?;
        let mut it = if item.is_object() { item } else { json!({ "value": item }) };
        set_path(&mut it, &field, res);
        out.push(it);
    }
    Ok(out)
}

async fn exec_ai(ctx: &NodeCtx<'_>, input: Items) -> Result<Items> {
    let op = expr::value_to_string(&ctx.raw("operation"));
    let field = {
        let f = expr::value_to_string(&ctx.raw("outputField"));
        if f.trim().is_empty() { "ai".to_string() } else { f.trim().to_string() }
    };
    let mut out = vec![];
    for (i, item) in each_item(input).into_iter().enumerate() {
        let task = crate::ai::AiTask {
            operation: op.clone(),
            text: ctx.param_str("text", &item, i)?,
            instructions: ctx.param_str("instructions", &item, i)?,
            categories: ctx.param_str("categories", &item, i)?.split(',').map(|c| c.trim().to_string()).filter(|c| !c.is_empty()).collect(),
            fields: match ctx.param("fields", &item, i)? {
                Value::Array(a) => a
                    .iter()
                    .filter_map(|f| Some((f["name"].as_str()?.trim().to_string(), expr::value_to_string(&f["value"]))))
                    .filter(|(n, _)| !n.is_empty())
                    .collect(),
                _ => vec![],
            },
            local_model: ctx.param_str("localModel", &item, i)?,
            cloud_model: ctx.param_str("cloudModel", &item, i)?,
        };
        let (value, cost) = crate::ai::run_task(ctx.state, &ctx.workflow.settings, &task).await?;
        let mut it = if item.is_object() { item } else { json!({ "value": item }) };
        set_path(&mut it, &field, value);
        if cost > 0.0 {
            set_path(&mut it, &format!("{field}Cost"), json!(cost));
        }
        out.push(it);
    }
    Ok(out)
}

fn exec_merge(ctx: &NodeCtx, a: Items, b: Items) -> Result<Items> {
    let mode = expr::value_to_string(&ctx.raw("mode"));
    Ok(match mode.as_str() {
        "combineByPosition" => {
            let n = a.len().max(b.len());
            (0..n)
                .map(|i| {
                    let mut base = a.get(i).cloned().unwrap_or(json!({}));
                    if let (Some(obj), Some(Value::Object(other))) = (base.as_object_mut(), b.get(i)) {
                        for (k, v) in other {
                            obj.insert(k.clone(), v.clone());
                        }
                    }
                    base
                })
                .collect()
        }
        _ => a.into_iter().chain(b).collect(),
    })
}

async fn exec_code(ctx: &NodeCtx<'_>, input: Items) -> Result<Items> {
    let code = expr::value_to_string(&ctx.raw("code"));
    let res = tokio::task::spawn_blocking(move || -> Result<Value> {
        let mut engine = expr::sandboxed_engine();
        engine.set_max_operations(5_000_000);
        engine.on_print(|_| {}); // never leak data into server logs
        engine.on_debug(|_, _, _| {});
        let mut scope = rhai::Scope::new();
        scope.push_dynamic("items", rhai::serde::to_dynamic(&input).map_err(|e| anyhow!("{e}"))?);
        let out: rhai::Dynamic = engine.eval_with_scope(&mut scope, &code).map_err(|e| anyhow!("script error: {e}"))?;
        if out.is_unit() {
            return Ok(Value::Null);
        }
        rhai::serde::from_dynamic(&out).map_err(|e| anyhow!("script result is not JSON-compatible: {e}"))
    })
    .await??;
    Ok(to_items(res))
}

async fn exec_http(ctx: &NodeCtx<'_>, input: Items) -> Result<Items> {
    let input = if input.is_empty() { vec![json!({})] } else { input };
    let cred_id = expr::value_to_string(&ctx.raw("credentialId"));
    let credential = if cred_id.is_empty() {
        None
    } else {
        Some(ctx.state.load_credential(&cred_id).context("loading credential")?)
    };
    let continue_on_fail = ctx.param_bool("continueOnFail");
    let full = ctx.param_bool("fullResponse");
    let mut out = vec![];
    for (idx, item) in input.iter().enumerate() {
        match http_one(ctx, item, idx, credential.as_ref(), full).await {
            Ok(items) => out.extend(items),
            Err(e) if continue_on_fail => out.push(json!({ "error": format!("{e:#}") })),
            Err(e) => return Err(e),
        }
    }
    Ok(out)
}

async fn http_one(ctx: &NodeCtx<'_>, item: &Value, idx: usize, cred: Option<&(String, Value)>, full: bool) -> Result<Items> {
    let method = ctx.param_str("method", item, idx)?.to_uppercase();
    let url = ctx.param_str("url", item, idx)?;
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        bail!("URL must start with http:// or https://");
    }
    let method = reqwest::Method::from_bytes(method.as_bytes())?;
    let timeout = ctx.param_f64("timeout", item, idx).unwrap_or(30.0).clamp(1.0, 600.0);
    let mut req = ctx.state.http_no_redirect.request(method, &url).timeout(Duration::from_secs_f64(timeout));

    for (key, list) in [("headers", true), ("query", false)] {
        if let Value::Array(fields) = ctx.param(key, item, idx)? {
            let pairs: Vec<(String, String)> = fields
                .iter()
                .filter_map(|f| {
                    let n = f["name"].as_str()?.trim().to_string();
                    (!n.is_empty()).then(|| (n, expr::value_to_string(&f["value"])))
                })
                .collect();
            if list {
                for (n, v) in pairs {
                    req = req.header(n, v);
                }
            } else {
                req = req.query(&pairs);
            }
        }
    }

    if let Some((ctype, data)) = cred {
        let s = |k: &str| data[k].as_str().unwrap_or("").to_string();
        req = match ctype.as_str() {
            "httpHeaderAuth" => req.header(s("name"), s("value")),
            "httpBasicAuth" => req.basic_auth(s("user"), Some(s("password"))),
            "bearerToken" => req.bearer_auth(s("token")),
            other => bail!("credential type '{other}' cannot be used with HTTP Request"),
        };
    }

    match expr::value_to_string(&ctx.raw("bodyType")).as_str() {
        "json" => {
            let body = parse_json_param(ctx.param("body", item, idx)?)?;
            req = req.json(&body);
        }
        "form" => {
            let body = parse_json_param(ctx.param("body", item, idx)?)?;
            let form: Vec<(String, String)> = body
                .as_object()
                .ok_or_else(|| anyhow!("form body must be a JSON object"))?
                .iter()
                .map(|(k, v)| (k.clone(), expr::value_to_string(v)))
                .collect();
            req = req.form(&form);
        }
        "raw" => {
            req = req.body(ctx.param_str("body", item, idx)?);
        }
        "file" => {
            let f = crate::files::from_item(item, &ctx.param_str("bodyFileField", item, idx)?)?;
            req = req.header(reqwest::header::CONTENT_TYPE, f.mime).body(f.bytes);
        }
        _ => {}
    }

    let built = req.build()?;
    let url_name = built.url().path_segments().and_then(|mut s| s.next_back().map(String::from)).filter(|s| !s.is_empty()).unwrap_or_else(|| "download".into());
    let resp = crate::outbound::send(ctx.state, built, ctx.workflow.settings.contains_phi).await?;
    let status = resp.status();
    let headers: Map<String, Value> = resp
        .headers()
        .iter()
        .map(|(k, v)| (k.to_string(), Value::String(v.to_str().unwrap_or("").to_string())))
        .collect();
    let bytes = resp.bytes().await?;
    let ctype = headers.get("content-type").and_then(|v| v.as_str()).unwrap_or("").to_ascii_lowercase();
    let format = expr::value_to_string(&ctx.raw("responseFormat"));
    let textual = ctype.is_empty() || ctype.starts_with("text/") || ctype.contains("json") || ctype.contains("xml") || ctype.contains("javascript") || ctype.contains("x-www-form-urlencoded");
    let as_file = status.is_success() && (format == "file" || (matches!(format.as_str(), "" | "auto") && (!textual || std::str::from_utf8(&bytes).is_err())));
    if as_file {
        if bytes.len() > crate::files::max_bytes() {
            bail!("the downloaded file is larger than {} MB (N8R_MAX_FILE_MB)", crate::files::max_bytes() / 1024 / 1024);
        }
        let name = headers
            .get("content-disposition")
            .and_then(|v| v.as_str())
            .and_then(|cd| cd.split(';').map(str::trim).find_map(|p| p.strip_prefix("filename=").map(|f| f.trim_matches('"').to_string())))
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| url_decode_simple(&url_name));
        let file = crate::files::file_value(&name, Some(&ctype), &bytes);
        return Ok(vec![if full { json!({ "statusCode": status.as_u16(), "headers": headers, "file": file }) } else { json!({ "file": file }) }]);
    }
    let text = String::from_utf8_lossy(&bytes).to_string();
    let body: Value = if format == "text" { Value::String(text) } else { serde_json::from_str(&text).unwrap_or(Value::String(text)) };
    if !status.is_success() {
        bail!("HTTP {} — {}", status.as_u16(), truncate(&expr::value_to_string(&body), 500));
    }
    if full {
        return Ok(vec![json!({ "statusCode": status.as_u16(), "headers": headers, "body": body })]);
    }
    Ok(match body {
        Value::String(s) => vec![json!({ "data": s })],
        other => to_items(other),
    })
}

fn url_decode_simple(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Some(v) = std::str::from_utf8(&b[i + 1..i + 3]).ok().and_then(|h| u8::from_str_radix(h, 16).ok()) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n { s.to_string() } else { s.chars().take(n).collect::<String>() + "…" }
}

/// Normalise a cron expression to the 6/7-field form the `cron` crate expects.
pub fn normalize_cron(expr: &str) -> String {
    let mut f: Vec<String> = expr.split_whitespace().map(String::from).collect();
    if f.len() == 5 {
        f.insert(0, "0".into());
    }
    // Day of week: standard cron numbers (0 or 7 = Sunday, 1 = Monday) — the cron
    // crate counts 1 = Sunday — so numbers become names.
    if f.len() >= 6 {
        f[5] = weekday_names(&f[5]);
    }
    f.join(" ")
}

fn weekday_names(field: &str) -> String {
    const N: [&str; 8] = ["SUN", "MON", "TUE", "WED", "THU", "FRI", "SAT", "SUN"];
    let day = |s: &str| s.parse::<usize>().ok().filter(|d| *d <= 7).map(|d| N[d].to_string());
    field
        .split(',')
        .map(|part| {
            let (range, step) = match part.split_once('/') {
                Some((r, st)) => (r, Some(st)),
                None => (part, None),
            };
            let mapped = match range.split_once('-') {
                Some((a, b)) => match (a.parse::<usize>(), b.parse::<usize>()) {
                    // a range ending on Sunday (…-7 or …-0) wraps: list the days
                    (Ok(x), Ok(y)) if (y == 7 || y == 0) && x > 0 && step.is_none() && x <= 7 => (x..=7).map(|d| N[d]).collect::<Vec<_>>().join(","),
                    _ => match (day(a), day(b)) {
                        (Some(x), Some(y)) => format!("{x}-{y}"),
                        _ => range.to_string(),
                    },
                },
                None => day(range).unwrap_or_else(|| range.to_string()),
            };
            match step {
                Some(st) => format!("{mapped}/{st}"),
                None => mapped,
            }
        })
        .collect::<Vec<_>>()
        .join(",")
}

#[cfg(test)]
mod tests {
    #[test]
    fn cron_weekdays_use_standard_numbers() {
        assert_eq!(normalize_cron("0 7 * * 1-5"), "0 0 7 * * MON-FRI");
        assert_eq!(normalize_cron("0 0 7 * * 0,6"), "0 0 7 * * SUN,SAT");
        assert_eq!(normalize_cron("0 30 6 * * 5-7"), "0 30 6 * * FRI,SAT,SUN");
        assert_eq!(normalize_cron("0 0 7 * * Mon-Fri"), "0 0 7 * * Mon-Fri");
        assert_eq!(normalize_cron("*/5 * * * *"), "0 */5 * * * *");
        use std::str::FromStr;
        let s = cron::Schedule::from_str(&normalize_cron("0 9 * * 1")).unwrap();
        assert_eq!(s.upcoming(chrono::Utc).next().unwrap().format("%a").to_string(), "Mon");
    }

    use super::*;

    #[test]
    fn compare_ops() {
        assert!(compare("equals", &json!(5), &json!("5")).unwrap());
        assert!(compare("gt", &json!("10"), &json!(9)).unwrap());
        assert!(compare("contains", &json!(["a", "b"]), &json!("b")).unwrap());
        assert!(compare("regex", &json!("abc123"), &json!("^abc\\d+$")).unwrap());
        assert!(compare("isEmpty", &json!(""), &Value::Null).unwrap());
        assert!(!compare("equals", &json!(true), &json!(1)).unwrap());
    }

    #[test]
    fn set_nested() {
        let mut v = json!({"a": 1});
        set_path(&mut v, "b.c.d", json!(2));
        assert_eq!(v, json!({"a": 1, "b": {"c": {"d": 2}}}));
    }

    #[test]
    fn switch_outputs_follow_rules() {
        let mut n = Node { id: "s".into(), name: "S".into(), node_type: "switch".into(), position: [0.0, 0.0], parameters: Map::new(), disabled: false, settings: Default::default() };
        assert_eq!(node_outputs(&n), vec!["fallback"]);
        n.parameters.insert("rules".into(), json!([{"name": "urgent", "value": "high"}, {"name": "", "value": "low"}]));
        n.parameters.insert("fallback".into(), json!(false));
        assert_eq!(node_outputs(&n), vec!["urgent", "rule 1"]);
    }

    #[test]
    fn cron_norm() {
        assert_eq!(normalize_cron("*/5 * * * *"), "0 */5 * * * *");
        assert!(normalize_cron("*/5 * * * *").parse::<cron::Schedule>().is_ok());
    }
}

// ------------------------------------------------------------------ documents

fn get_path<'v>(v: &'v Value, path: &str) -> Option<&'v Value> {
    let mut cur = v;
    for part in path.split('.').filter(|p| !p.is_empty()) {
        cur = match cur {
            Value::Array(a) => a.get(part.parse::<usize>().ok()?)?,
            other => other.get(part)?,
        };
    }
    Some(cur)
}

/// CPU-heavy parsing off the async threads.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    tokio::task::spawn_blocking(f).await.map_err(|e| anyhow!("document processing crashed: {e}"))?
}

async fn exec_extract_document(ctx: &NodeCtx<'_>, input: Items) -> Result<Items> {
    use crate::documents::{self as docs, Kind};
    let field_in = expr::value_to_string(&ctx.raw("fileField"));
    let field_out = {
        let f = expr::value_to_string(&ctx.raw("outputField"));
        if f.trim().is_empty() { "document".to_string() } else { f.trim().to_string() }
    };
    let mode = expr::value_to_string(&ctx.raw("outputMode"));
    let ocr = expr::value_to_string(&ctx.raw("ocr"));
    let header = ctx.param_bool("headerRow");
    let max_ocr = ctx.param_f64("maxOcrPages", &json!({}), 0).unwrap_or(20.0).clamp(0.0, 500.0) as usize;
    let mut out = vec![];
    for (i, item) in each_item(input).into_iter().enumerate() {
        let f = crate::files::from_item(&item, &field_in)?;
        let kind = docs::kind_of(&f)?;
        let (lm, cm) = (ctx.param_str("localModel", &item, i)?, ctx.param_str("cloudModel", &item, i)?);
        let rows_mode = match mode.as_str() {
            "rows" => true,
            "document" => false,
            _ => matches!(kind, Kind::Sheet | Kind::Csv),
        };
        if rows_mode {
            let sheet = ctx.param_str("sheet", &item, i)?;
            let bytes = f.bytes;
            let tables: Vec<(String, Vec<Vec<Value>>)> = match kind {
                Kind::Csv | Kind::Text => vec![(String::new(), blocking(move || docs::read_csv(&bytes, None)).await?)],
                Kind::Sheet => {
                    let all = sheet.trim() == "*";
                    let pick = if all || !sheet.trim().is_empty() { sheet.clone() } else { "1".into() };
                    blocking(move || docs::read_sheets(&bytes, if all { "" } else { &pick })).await?
                }
                Kind::Docx => {
                    let v = blocking(move || docs::docx_extract(&bytes)).await?;
                    let t = v["tables"].as_array().and_then(|t| t.first()).cloned().ok_or_else(|| anyhow!("the Word document has no table"))?;
                    let rows: Vec<Vec<Value>> = serde_json::from_value(t)?;
                    vec![(String::new(), rows)]
                }
                _ => bail!("rows output works with spreadsheets, CSV and Word tables, not this file"),
            };
            let multi = tables.len() > 1;
            for (name, rows) in tables {
                for mut r in docs::rows_to_items(rows, header) {
                    if multi {
                        r["_sheet"] = json!(name);
                    }
                    out.push(r);
                }
            }
            continue;
        }
        let name = f.name.clone();
        let bytes = f.bytes;
        let mut result = match kind {
            Kind::Pdf => {
                let b2 = bytes.clone();
                let pdf = blocking(move || docs::pdf_text(&b2)).await?;
                let mut pages: Vec<Value> = pdf.pages.iter().enumerate().map(|(n, t)| json!({ "page": n + 1, "text": t, "ocr": false })).collect();
                let mut notes = vec![];
                let mut model = None;
                let mut cost = 0.0;
                if ocr != "never" {
                    let todo: Vec<u32> = pdf.pages.iter().enumerate().filter(|(_, t)| ocr == "always" || t.trim().chars().count() < 25).map(|(n, _)| n as u32 + 1).take(max_ocr).collect();
                    if pdf.pages.iter().filter(|t| ocr == "always" || t.trim().chars().count() < 25).count() > todo.len() {
                        notes.push(format!("only the first {max_ocr} pages without text were read with OCR (Max pages to OCR)"));
                    }
                    for p in todo {
                        let b3 = bytes.clone();
                        let (imgs, skipped) = blocking(move || docs::pdf_page_images(&b3, p)).await?;
                        notes.extend(skipped);
                        if imgs.is_empty() {
                            continue;
                        }
                        let (texts, label, c) = docs::ocr_images(ctx.state, &ctx.workflow.settings, &imgs, &lm, &cm).await?;
                        cost += c;
                        model = Some(label);
                        let t = texts.join("\n\n");
                        if !t.trim().is_empty() {
                            pages[p as usize - 1] = json!({ "page": p, "text": t, "ocr": true });
                        }
                    }
                }
                let text = pages.iter().map(|p| p["text"].as_str().unwrap_or("")).collect::<Vec<_>>().join("\n\n");
                let mut v = json!({ "text": text.trim(), "pages": pages, "pageCount": pdf.pages.len(), "metadata": pdf.metadata });
                if let Some(m) = model {
                    v["ocrModel"] = json!(m);
                }
                if cost > 0.0 {
                    v["cost"] = json!(cost);
                }
                if !notes.is_empty() {
                    v["notes"] = json!(notes);
                }
                v
            }
            Kind::Docx => blocking(move || docs::docx_extract(&bytes)).await?,
            Kind::Pptx => blocking(move || docs::pptx_extract(&bytes)).await?,
            Kind::Sheet => {
                let sheets = blocking(move || docs::read_sheets(&bytes, "")).await?;
                let mut m = Map::new();
                for (n, rows) in sheets {
                    m.insert(n, json!(docs::rows_to_items(rows, header)));
                }
                json!({ "sheets": m })
            }
            Kind::Csv => json!({ "rows": docs::rows_to_items(blocking(move || docs::read_csv(&bytes, None)).await?, header) }),
            Kind::Image => {
                if ocr == "never" {
                    json!({ "text": "", "notes": ["OCR is off"] })
                } else {
                    let (texts, label, cost) = docs::ocr_images(ctx.state, &ctx.workflow.settings, &[(bytes, f.mime.clone())], &lm, &cm).await?;
                    let mut v = json!({ "text": texts.join(""), "ocrModel": label });
                    if cost > 0.0 {
                        v["cost"] = json!(cost);
                    }
                    v
                }
            }
            Kind::Text => json!({ "text": String::from_utf8_lossy(&bytes) }),
        };
        result["fileName"] = json!(name);
        let mut it = if item.is_object() { item } else { json!({}) };
        set_path(&mut it, &field_out, result);
        out.push(it);
    }
    Ok(out)
}

async fn exec_convert_to_file(ctx: &NodeCtx<'_>, input: Items) -> Result<Items> {
    use crate::documents as docs;
    let format = expr::value_to_string(&ctx.raw("format"));
    let field = {
        let f = expr::value_to_string(&ctx.raw("outputField"));
        if f.trim().is_empty() { "file".to_string() } else { f.trim().to_string() }
    };
    let delim = match expr::value_to_string(&ctx.raw("delimiter")).as_str() {
        ";" => b';',
        "tab" => b'\t',
        "|" => b'|',
        _ => b',',
    };
    let items = each_item(input);
    let first = items[0].clone();
    let fields: Vec<String> = ctx.param_str("fields", &first, 0)?.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
    let sheet = ctx.param_str("sheetName", &first, 0)?;
    let ext = match format.as_str() {
        "csv" => "csv",
        "json" => "json",
        "text" => "txt",
        _ => "xlsx",
    };
    let name_for = |item: &Value, i: usize| -> Result<String> {
        let n = ctx.param_str("fileName", item, i)?;
        let n = n.trim();
        Ok(if n.is_empty() { format!("export.{ext}") } else if !n.contains('.') { format!("{n}.{ext}") } else { n.to_string() })
    };
    let build = |rows: &[Value], item: &Value, i: usize| -> Result<Vec<u8>> {
        Ok(match format.as_str() {
            "csv" => docs::write_csv(rows, &docs::columns(rows, &fields), delim)?,
            "json" => serde_json::to_vec_pretty(&if rows.len() == 1 && ctx.raw("mode") == "each" { rows[0].clone() } else { json!(rows) })?,
            "text" => ctx.param_str("text", item, i)?.into_bytes(),
            _ => docs::write_xlsx(rows, &docs::columns(rows, &fields), &sheet)?,
        })
    };
    if expr::value_to_string(&ctx.raw("mode")) == "each" {
        let mut out = vec![];
        for (i, item) in items.iter().enumerate() {
            let bytes = build(std::slice::from_ref(item), item, i)?;
            let mut it = if item.is_object() { item.clone() } else { json!({}) };
            set_path(&mut it, &field, crate::files::file_value(&name_for(item, i)?, None, &bytes));
            out.push(it);
        }
        return Ok(out);
    }
    if format == "text" {
        let text: Vec<String> = items.iter().enumerate().map(|(i, it)| ctx.param_str("text", it, i)).collect::<Result<_>>()?;
        let mut it = json!({});
        set_path(&mut it, &field, crate::files::file_value(&name_for(&first, 0)?, None, text.join("\n").as_bytes()));
        return Ok(vec![it]);
    }
    let bytes = build(&items, &first, 0)?;
    let mut it = json!({ "rows": items.len() });
    set_path(&mut it, &field, crate::files::file_value(&name_for(&first, 0)?, None, &bytes));
    Ok(vec![it])
}

async fn exec_pdf(ctx: &NodeCtx<'_>, input: Items) -> Result<Items> {
    use crate::documents as docs;
    let op = expr::value_to_string(&ctx.raw("operation"));
    let field_in = expr::value_to_string(&ctx.raw("fileField"));
    let field_out = {
        let f = expr::value_to_string(&ctx.raw("outputField"));
        if f.trim().is_empty() { "file".to_string() } else { f.trim().to_string() }
    };
    let items = each_item(input);
    if op == "merge" {
        let mut pdfs = vec![];
        for it in &items {
            pdfs.push(crate::files::from_item(it, &field_in)?.bytes);
        }
        let n = pdfs.len();
        let bytes = blocking(move || docs::pdf_merge(&pdfs)).await?;
        let name = ctx.param_str("fileName", &items[0], 0)?;
        let name = if name.trim().is_empty() { "merged.pdf".to_string() } else { name };
        let pages = docs::pdf_page_count(&bytes)?;
        let mut it = json!({ "merged": n, "pageCount": pages });
        set_path(&mut it, &field_out, crate::files::file_value(&name, Some("application/pdf"), &bytes));
        return Ok(vec![it]);
    }
    let mut out = vec![];
    for (i, item) in items.into_iter().enumerate() {
        let f = crate::files::from_item(&item, &field_in)?;
        let stem = f.name.trim_end_matches(".pdf").trim_end_matches(".PDF").to_string();
        let bytes = f.bytes;
        let b2 = bytes.clone();
        let count = blocking(move || docs::pdf_page_count(&b2)).await?;
        match op.as_str() {
            "info" => {
                let b3 = bytes.clone();
                let meta = blocking(move || {
                    let doc = lopdf::Document::load_mem(&b3).map_err(|e| anyhow!("can't read the PDF: {e}"))?;
                    Ok(json!({ "encrypted": doc.is_encrypted(), "version": doc.version }))
                })
                .await?;
                let text = blocking(move || docs::pdf_text(&bytes)).await.ok();
                let mut it = if item.is_object() { item } else { json!({}) };
                it["pdf"] = json!({ "pageCount": count, "metadata": text.as_ref().map(|t| json!(t.metadata)).unwrap_or(json!({})),
                                    "hasText": text.as_ref().map(|t| t.pages.iter().any(|p| p.trim().chars().count() >= 25)).unwrap_or(false),
                                    "encrypted": meta["encrypted"], "version": meta["version"] });
                out.push(it);
            }
            "split" | "pages" => {
                let spec = ctx.param_str("ranges", &item, i)?;
                let ranges = if spec.trim().is_empty() && op == "split" { (1..=count).map(|p| vec![p]).collect() } else { docs::parse_ranges(&spec, count)? };
                let ranges = if op == "pages" { vec![ranges.concat()] } else { ranges };
                for r in ranges {
                    let (b4, keep) = (bytes.clone(), r.clone());
                    let part = blocking(move || docs::pdf_keep_pages(&b4, &keep)).await?;
                    let label = if r.len() == 1 { format!("p{}", r[0]) } else { format!("p{}-{}", r[0], r[r.len() - 1]) };
                    let name = if op == "pages" && !ctx.param_str("fileName", &item, i)?.trim().is_empty() { ctx.param_str("fileName", &item, i)? } else { format!("{stem}_{label}.pdf") };
                    let mut it = if item.is_object() { item.clone() } else { json!({}) };
                    it["pages"] = json!(r);
                    set_path(&mut it, &field_out, crate::files::file_value(&name, Some("application/pdf"), &part));
                    out.push(it);
                }
            }
            other => bail!("unknown operation '{other}'"),
        }
    }
    Ok(out)
}

async fn exec_word_template(ctx: &NodeCtx<'_>, input: Items) -> Result<Items> {
    let field_out = {
        let f = expr::value_to_string(&ctx.raw("outputField"));
        if f.trim().is_empty() { "file".to_string() } else { f.trim().to_string() }
    };
    let path = expr::value_to_string(&ctx.raw("templatePath"));
    let from_disk = if path.trim().is_empty() {
        None
    } else {
        let p = crate::files::resolve(&path, &crate::files::allowed_roots())?;
        Some(tokio::fs::read(&p).await.with_context(|| format!("reading the template {}", crate::files::display(&p)))?)
    };
    let manual = expr::value_to_string(&ctx.raw("valueMode")) == "manual";
    let mut out = vec![];
    for (i, item) in each_item(input).into_iter().enumerate() {
        let template = match &from_disk {
            Some(b) => b.clone(),
            None => crate::files::from_item(&item, &expr::value_to_string(&ctx.raw("templateField")))?.bytes,
        };
        let manual_vals: Vec<(String, String)> = if manual {
            match ctx.param("values", &item, i)? {
                Value::Array(a) => a.iter().map(|f| (f["name"].as_str().unwrap_or("").trim().to_string(), expr::value_to_string(&f["value"]))).collect(),
                _ => vec![],
            }
        } else {
            vec![]
        };
        let it2 = item.clone();
        let (bytes, missing) = blocking(move || {
            let lookup = |key: &str| -> Option<String> {
                if manual {
                    manual_vals.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone())
                } else {
                    get_path(&it2, key.trim_start_matches("$json.")).filter(|v| !v.is_null()).map(expr::value_to_string)
                }
            };
            crate::documents::docx_fill(&template, &lookup)
        })
        .await?;
        let name = ctx.param_str("fileName", &item, i)?;
        let name = if name.trim().is_empty() { "document.docx".to_string() } else if name.to_lowercase().ends_with(".docx") { name } else { format!("{name}.docx") };
        let mut it = if item.is_object() { item } else { json!({}) };
        set_path(&mut it, &field_out, crate::files::file_value(&name, None, &bytes));
        if !missing.is_empty() {
            it["missingPlaceholders"] = json!(missing);
        }
        out.push(it);
    }
    Ok(out)
}
