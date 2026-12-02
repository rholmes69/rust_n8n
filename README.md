# n8r — n8n-style workflow automation in Rust

n8r is a self-hosted workflow automation server inspired by [n8n](https://n8n.io), written in Rust.
It ships as a **single binary** that contains the workflow engine, REST API, webhook listener,
cron scheduler and a drag-and-drop browser editor.

> **Status:** working MVP. It covers n8n's core loop (build visually → run manually → activate on
> webhook/schedule → inspect executions) with a small, solid set of nodes. It is not feature-parity
> with n8n (no 400+ integrations, no JavaScript Code node). See [Roadmap](#roadmap).

---

## Features

| Area | What you get |
|---|---|
| Editor | Drag-and-drop canvas, pan/zoom, connect ports, per-node parameter panel, live output inspector, import/export JSON, Ctrl+S |
| Triggers | Manual, Webhook (`/webhook/<path>`), Schedule (cron, server local time), When Called by Another Workflow, Error Trigger, Email (IMAP), HL7 Listener (MLLP), Postgres Trigger |
| Actions | HTTP Request, AI, AI Agent, FHIR, HL7 v2, PostgreSQL, SQL Database, SFTP, Microsoft Entra ID, Active Directory, Send Email, Microsoft Teams, Slack, Edit Fields (Set), If, Switch, Merge, Loop Over Items, Execute Workflow (sub-workflows), Code (sandboxed **Rhai** script), Wait, No-op |
| ✨ AI Copilot | Chat panel in the editor that builds, changes, explains and debugs workflows — edits appear live on the canvas. Local (Ollama) or any OpenAI-compatible API (OpenRouter, Azure OpenAI, LM Studio) |
| Expressions | n8n-style `{{ $json.field }}`, `{{ $node["Name"].json.x }}`, math/string expressions |
| Storage | Embedded SQLite (WAL) — nothing else to install — or PostgreSQL (`N8R_DATABASE_URL`) for workers on several servers |
| Security | Users & roles, Argon2id passwords, lockout, HttpOnly session cookies + CSRF header, **AES-256-GCM encrypted credentials and execution data**, append-only audit log, retention policy, security headers, localhost bind by default |

---

## Quick start — Windows (native)

1. Install Rust: <https://rustup.rs> (choose the default MSVC toolchain; it prompts you to install
   *Visual Studio Build Tools → Desktop development with C++*, which is required).
2. In PowerShell, from this folder:

   ```powershell
   # one-time: copy the settings template, then edit .env (Notepad is fine)
   Copy-Item .env.example .env
   # create a 32-byte encryption key, paste it after N8R_ENCRYPTION_KEY= in .env,
   # and keep a copy somewhere safe
   $b = New-Object byte[] 32; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b); [Convert]::ToBase64String($b)

   cargo build --release
   .\target\release\n8r.exe
   ```

3. Open <http://127.0.0.1:5678> and create the admin account (first run only).

The release binary is self-contained: copy `target\release\n8r.exe` anywhere. Data lives in
`.\data\` (override with `N8R_DATA_DIR`). To run it as a Windows service, wrap it with
[NSSM](https://nssm.cc/) or WinSW and put a `.env` next to `n8r.exe` (or set `N8R_ENV_FILE`).

> If `N8R_ENCRYPTION_KEY` is not set, n8r generates `data\encryption.key` on first start and logs a
> warning. That works, but the key then sits next to the database — prefer the environment variable
> (or a secrets manager) in production, and **back the key up**: without it, stored credentials and
> execution history cannot be decrypted.

## Quick start — Docker

```bash
cp .env.example .env        # then set N8R_ENCRYPTION_KEY (openssl rand -base64 32)
docker compose up -d --build
```

The compose file publishes the port on `127.0.0.1` only, runs as a non-root user with a read-only
root filesystem, drops all capabilities and stores data in the `n8r_data` volume.

---

## Configuration

Settings are environment variables. The easy way is a **`.env` file**: copy `.env.example` (every setting,
with explanations) to `.env` and edit it. n8r reads, at startup, the file named in `N8R_ENV_FILE`, otherwise
`.env` in the folder you start it from, otherwise `.env` next to `n8r.exe`; the log says which one it used.
Variables already set in the environment (PowerShell `$env:…`, `setx`, Docker, the service wrapper) win over
the file. `.env` is in `.gitignore` — it can contain passwords and the encryption key, so keep it out of Git
and readable only by the account that runs n8r (on Windows: file *Properties → Security*). Docker Compose
reads the same `.env` (`env_file:`).

| Variable | Default | Purpose |
|---|---|---|
| `N8R_HOST` | `127.0.0.1` | Bind address (`0.0.0.0` in Docker) |
| `N8R_PORT` | `5678` | HTTP port |
| `N8R_DATA_DIR` | `./data` | SQLite DB + generated key file |
| `N8R_DATABASE_URL` | — | Store everything in PostgreSQL instead of SQLite, e.g. `postgresql://n8r:secret@db-host:5432/n8r` (`?sslmode=disable` for a local server without TLS; otherwise TLS with certificate checks). Percent-encode special characters in the password (`@` → `%40`, `:` → `%3A`, `/` → `%2F`, `#` → `%23`). |
| `N8R_DATABASE_CA_FILE` | — | PEM file with your private CA, when the PostgreSQL server's certificate isn't from a public or Windows-trusted CA |
| `N8R_ENCRYPTION_KEY` | *(generated)* | Base64 32-byte key for credentials & execution data |
| `N8R_ADMIN_EMAIL` / `N8R_ADMIN_PASSWORD` | — | Create the first admin non-interactively |
| `N8R_SESSION_HOURS` | `8` | Session lifetime |
| `N8R_SAVE_EXECUTION_DATA` | `all` | `all`, `errors` (only failed runs) or `none` (metadata only) |
| `N8R_EXECUTION_RETENTION_DAYS` | `30` | Hourly pruning of older executions (`0` = keep forever) |
| `N8R_MAX_CONCURRENT` | `10` | Max simultaneous executions (per process) |
| `N8R_MODE` | `main` | `main`, `web` or `worker` — see *Queue mode* |
| `N8R_WEBHOOK_TIMEOUT` | `120` | Seconds a *last node* webhook waits for its result |
| `N8R_SECURE_COOKIE` | `false` | Set `true` when served over HTTPS |
| `N8R_TRUST_PROXY` | `false` | Use `X-Forwarded-For` for client IPs in the audit log |
| `N8R_OLLAMA_URL` | `http://127.0.0.1:11434` | Default Ollama URL for the Copilot |
| `N8R_COPILOT_API_KEY` / `OPENROUTER_API_KEY` | — | Copilot cloud API key (overrides the stored one) |
| `N8R_REQUIRE_MFA` | `false` | Password accounts must enrol in two-factor authentication |
| `N8R_OIDC_*` | — | Single sign-on — see *Single sign-on and two-factor authentication* |
| `N8R_OUTBOUND_ALLOWLIST` | — | Extra allowed outbound hosts (comma-separated) |
| `N8R_SYSLOG_ADDR` | — | Forward the audit log: `udp://host:514` or `tcp://host:601` |
| `N8R_METRICS_TOKEN` | — | Enables `/metrics` for Prometheus (bearer token, 16+ chars) |
| `N8R_VAR_<KEY>` | — | Sets/overrides the variable `$vars.<KEY>` |
| `N8R_FILE_DIRS` | — | Folders the Local Files node may use (`;`-separated; mapped drives and UNC shares work) |
| `N8R_MAX_FILE_MB` | `25` | Largest file handled (uploads, downloads, attachments, documents) |
| `N8R_ENV_FILE` | — | Path of the settings file to load instead of `.env` (an error if it's missing) |
| `RUST_LOG` | `info` | Log level |

---

## Using it

### Concepts (same as n8n)

* A **workflow** is a graph of **nodes** joined by **connections**.
* Data flows as a list of **items** (JSON objects). Most nodes run once per item.
* An execution starts at one **trigger** node. Nodes run when all their connected inputs have data.
  If a branch produces no items, nodes downstream of it don't run (a Merge behind an If still runs
  with whatever arrived).
* **Execute workflow** in the editor runs the *current, unsaved* canvas from the Manual Trigger
  (or the first trigger) and shows each node's output. **Active** workflows listen for webhooks and
  schedules using the *saved* version.

### Nodes

| Node | Notes |
|---|---|
| Manual Trigger | Emits the JSON in *Test data* (object or array). |
| Webhook | `METHOD /webhook/<path>`. Item = `{headers, query, body, method, path}` (auth/cookie headers stripped). **Header Auth is the default** — pick a *Header Auth* credential; requests without the matching header get 401. *Respond*: `lastNode` returns the last node's output as JSON, `onReceived` returns 200 immediately. |
| Schedule Trigger | 6-field cron (`sec min hour dom month dow`), 5-field also accepted. E.g. `0 0 7 * * Mon-Fri`. Day-of-week numbers follow standard cron (0 or 7 = Sunday, 1 = Monday), as in n8n. |
| HTTP Request | Per item. Method, URL, headers, query, body (`json`/`form`/`raw`), optional credential (Header, Basic, Bearer), timeout, *Include status & headers*, *Continue on fail*. JSON arrays in responses are split into items. |
| Edit Fields (Set) | Add/overwrite fields; dotted names (`patient.mrn`) create nested objects; *Keep only set fields*. |
| If | `equals, notEquals, contains, notContains, startsWith, endsWith, gt, gte, lt, lte, isEmpty, isNotEmpty, regex, isTrue, isFalse`. Outputs **true** / **false**. |
| Merge | Two inputs. `append` or `combineByPosition`. |
| Code (Rhai) | Runs a [Rhai](https://rhai.rs/book/) script once with `items` (array of maps); return an array. Sandboxed: no file/network access, operation & size limits, `print` output discarded. |
| Wait | Pause for N seconds or *until* a time. In production runs, waits over a minute are saved to the queue and survive restarts (hours or days are fine). |
| Send Email | SMTP (`smtp` credential: host, port, security `starttls`/`tls`/`none`, username, password, From). To/Cc/Bcc/Reply-To, subject, text or HTML body; expressions everywhere. Works with Microsoft 365 (`smtp.office365.com:587`), Gmail, internal relays. |
| Postgres Trigger | Starts the workflow from PostgreSQL (`postgres` credential), three ways. **Row changes**: on activation n8r creates a small notify function and an `AFTER INSERT/UPDATE/DELETE` trigger on the table (named `n8r_<hash>`; the credential's user must own the table) and LISTENs — one execution per changed row, item `{op, schema, table, new, old}` (rows over ~8 KB arrive as `{truncated: true, key}` because NOTIFY payloads are limited). The trigger is removed again when the workflow is deactivated (optional). **Channel**: LISTEN to a channel your own SQL NOTIFYs; item `{channel, payload, pid}`. **Poll**: every N seconds (≥ 10) fetches rows whose cursor column (an increasing `id` or `updated_at`) is above the last one seen — nothing is installed, read-only access is enough, and nothing is missed while n8r is down. LISTEN connections reconnect with back-off; notifications sent while n8r is disconnected are not replayed, so use Poll where every row must be processed. Run triggers in one `main`/`web` process only. |
| Email Trigger (IMAP) | Starts the workflow once per new email (`imap` credential). Polls every N seconds (≥ 30) while active, remembers the last processed message (UID/UIDVALIDITY) so nothing runs twice, optionally marks mail read. Item: `{from, fromName, to, cc, subject, date, text, attachments[{name,size}], messageId}`. A test run peeks at up to 5 unread emails without marking them. |
| Microsoft Teams | Posts an Adaptive Card (title, message, facts, button) through a Teams *Workflows* / incoming webhook (`teamsWebhook` credential). |
| Slack | Posts a message through an incoming webhook (`slackWebhook`) or a bot token + channel (`slackBot`). |
| PostgreSQL | Rows without writing SQL (`postgres` credential): **Select** (conditions with = ≠ < > LIKE ILIKE IN / IS NULL, sort, limit), **Insert** (optionally skip existing rows), **Update** and **Upsert** (match on chosen columns, or the primary key), **Delete** (refuses to delete every row unless you allow it), or **Execute query** with `$1` parameters. Values come from the incoming item's matching fields (*auto*) or a column list you fill in (*manual*). Table and column pickers are loaded from the database; names are checked against the catalog and quoted, values are always bind parameters. By default all items are written in **one transaction** — if one fails, nothing is written. |
| SQL Database | PostgreSQL, MySQL/MariaDB or Microsoft SQL Server (`postgres` / `mysql` / `mssql` credential). *select* returns rows as items (numbers, dates, JSON, decimals mapped sensibly); *execute* returns `rowsAffected` (and `lastInsertId` on MySQL). Values go in **Parameters** — `$1` (PostgreSQL), `?` (MySQL), `@P1` (SQL Server); the SQL text is never built from expressions, so item data can't inject SQL. SQL Server supports SQL logins, and Windows authentication (`DOMAIN\user`, or blank for the service account) when n8r runs on Windows. TLS on by default. |
| Extract from Document | Reads a file from the item (`fileField`, e.g. `attachments.0`): **PDF** → `{text, pages[{page, text, ocr}], pageCount, metadata}`; **Word** (.docx) → `{text, paragraphs, tables}`; **PowerPoint** (.pptx) → `{text, slides[{slide, text, notes}]}`; **Excel** (.xlsx/.xls/.xlsb/.ods) and **CSV** → one item per row using the header row (pick a sheet, or `*` for all with `_sheet`); text files as text. **Scanned pages and photos** are read by a vision model (*OCR: auto* = only pages without a text layer, and images) — local Ollama `qwen2.5vl:7b` by default, under the same PHI rules as the AI node. All parsing is built in (no Office or Acrobat needed). Old binary .doc/.ppt aren't supported. |
| Convert to File | Items → **Excel** (bold header, frozen first row, auto-width), **CSV** (UTF-8 with BOM so Excel opens it correctly; `,` `;` tab or `|`), **JSON** or **text** — one file for all items, or one per item. Pick and order columns. |
| PDF | Page count and metadata (*info*), **split** into ranges (`1-3, 5, 8-`) or single pages, keep only some **pages**, or **merge** every incoming item's PDF into one file (in item order). |
| Word Template | Fills `{{placeholders}}` in a .docx — body, tables, headers and footers — from the item (`{{patient.mrn}}` for nested fields) or a value list; placeholders split by formatting are handled, the first run's formatting is kept. Template from a file inside `N8R_FILE_DIRS` or from a field. Unfilled placeholders are listed in `missingPlaceholders`. |
| Local Files | List (`*.pdf` filter, optional subfolders), read, write (a file from the item, or text), move (e.g. into `done\`), delete, create folders — only inside folders an admin allows with `N8R_FILE_DIRS` (`D:\n8r-files;\\fileserver\scans`); `..` and links can't escape them. Won't overwrite unless told to. |
| SFTP | list (with `*.csv`-style filter), download (text or base64), upload, rename/move, delete, mkdir (`sftp` credential: password or private key). The server's **host key fingerprint must be pinned** in the credential — the first connection without one fails and shows the fingerprint to verify. Files up to 25 MB. Typical pickup flow: Schedule → SFTP list → Loop Over Items → SFTP download → … → SFTP rename into `done/`. |
| FHIR | FHIR R4 read / search (follows `next` pages, one item per resource) / create / update / delete (`fhir` credential). Auth: none, bearer, basic, OAuth2 client credentials, or **SMART Backend Services** (JWT client assertion signed RS384 with your private key — what Epic and Oracle Health use for system integrations). Tokens are cached until they expire; OperationOutcome errors are shown readably; links outside the base URL are never followed. |
| HL7 v2 | **parse** (→ `messageType`, `triggerEvent`, `controlId`, `patient {id, name, dob, sex}`, `values {"PID.5.1": …}`, `segments`), **build** from JSON segments (escaping handled), **ack** (AA/AE/AR), **send** over MLLP and wait for the ACK. |
| HL7 Listener (MLLP) | Trigger: listens on a TCP port while active (default `127.0.0.1:2575`), runs the workflow once per message and replies AA, or AE/AR on failure (no data in the ACK). Optional sender IP allow-list. MLLP has no encryption — keep it on a trusted network/VPN or behind stunnel. |
| AI Agent | A model that works on each item's **prompt** by calling **tools** in a loop until it has an answer (max steps 1–20). Tools: your own **workflows** (each must start with *When Called by Another Workflow*; it receives the model's arguments, at least `{query}`, and its last output goes back to the model), an optional **read-only SQL** tool (PostgreSQL credential; SELECTs run in a `READ ONLY` transaction with a 15 s timeout, max 100 rows — the database refuses writes), optional **web GET** (outbound policy applies), and the current time. Optional **memory** per session key (last 20 messages, encrypted). Output `$json.agent = {output, steps[{tool, input, ok, result}], model, cost}`, so every tool call is visible in the run. Model choice follows PHI protection; for cloud use, the agent's workflow **and every tool workflow** must be *Verified: no PHI*. Per-node local/cloud model overrides (also on the AI node). |
| AI | Summarise, classify (into your categories), extract fields (JSON) or run your own prompt over item text, using the Copilot's model — a local Ollama model by default. Result goes to `$json.ai` (configurable). With a cloud model, the **PHI protection** rules below decide whether a workflow uses it, the local model, or neither. |
| Microsoft Entra ID | Microsoft Graph (app-only, `entraApp` credential): get/find users, disable/enable, revoke sessions, list a user's groups, add/remove group members, list group members. Needs Graph application permissions (e.g. `User.ReadWrite.All`, `GroupMember.ReadWrite.All`) with admin consent. |
| Active Directory (LDAP) | On-prem AD over LDAPS (or StartTLS — passwords are never sent in clear): find user, search with a filter (values from expressions are LDAP-escaped automatically), disable/enable accounts (`userAccountControl`), add/remove group members. |
| Switch | Routes each item by rules: every rule (name → value) becomes an output; first match wins unless *Send to every matching rule*; unmatched items go to *fallback*. |
| Loop Over Items | Splits items into batches on its **loop** output; connect the end of the loop back into it. When all batches are processed, the collected results leave on **done**. |
| Execute Workflow | Calls another workflow that starts with **When Called by Another Workflow**, once with all items or once per item, and returns its last node's output. Sub-runs are recorded as `subworkflow` executions; nesting is limited to 5 levels. |
| When Called by Another Workflow | Trigger for sub-workflows: outputs the items passed in by Execute Workflow. |
| No Operation | Pass-through. |

Any node can be **disabled** (it passes its input through).

### Importing from n8n

**Workflows → ⬆ Import** takes n8r exports and **n8n** workflows: a downloaded workflow, the file from
`n8n export:workflow --all`, the `{data: […]}` your n8n API returns, or nodes copied in the n8n editor (Ctrl+C,
then paste). Several workflows can come in one file; *Execute Workflow* calls, agent tools and error workflows
between them are re-linked (otherwise matched by workflow name).

* **Converted with their settings:** Manual/Schedule/Cron/Webhook/Email (IMAP)/Postgres/Error/sub-workflow
  triggers, HTTP Request (v1–v4: headers, query, JSON/form/raw/file bodies, timeouts, file responses), Edit
  Fields (Set) v1–v3, If and Filter (several simple conditions are combined into one expression), Switch (rules
  comparing one value), Merge (append / by position), Wait (interval / until), Loop Over Items, Execute
  Workflow, No-op, Send Email, Slack, Microsoft Teams, PostgreSQL (select/insert/update/upsert/delete/query
  with `$1` replacements), MySQL / SQL Server queries, SFTP, Read/Write Files, Extract from File, Convert to
  File, OpenAI, and LangChain AI Agent (with its Ollama/OpenAI/OpenRouter model, window memory, workflow /
  HTTP / Postgres tools folded in), Basic LLM Chain, Summarization, Text Classifier and Information Extractor.
  Retry and continue-on-error settings and node notes come along.
* **Expressions:** the `=` marker is dropped; `$('Node').item.json` / `.first().json` and `$input.item.json`
  become `$node["Node"].json` and `$json`. Expressions that use JavaScript are listed for a look.
* **Credentials:** n8n exports contain no secrets. Nodes are linked to an n8r credential with the same name and
  type when you have one; otherwise the report tells you which to create.
* **Everything else** — Code nodes (JavaScript/Python), Google Sheets and the hundreds of other SaaS nodes —
  becomes a **placeholder** Code node that keeps the original settings as comments and *stops the workflow*
  until you replace it, so nothing silently behaves differently. Sticky notes and pinned data are skipped.
* Imported workflows are always **inactive**. The import report lists every placeholder and everything to check.

### Files

A file travels inside an item as `{fileName, mimeType, size, data}` (base64), so it's encrypted at rest with the
execution like any other data. Where files come from:

* **Email Trigger** — *Include attachment contents* (on by default): `attachments[0]`, `attachments[1]`, …
* **Webhook** — multipart uploads (`<form enctype="multipart/form-data">`) give text fields in `body` and files in
  `files.<field name>`; a raw upload (e.g. `Content-Type: application/pdf`) arrives as `files.file`; HTML form posts
  become an object in `body`. Webhook bodies may be up to `N8R_MAX_FILE_MB`.
* **HTTP Request** — *Response: auto* returns PDFs, images and Office files as `$json.file` (name from
  `Content-Disposition` or the URL); *Body type: file* uploads a file.
* **SFTP** download and **Local Files** read.

Point another node at a file with its field name, e.g. `attachments.0` or `files.doc`.

### Reliability: retries, error handling, pinned data, variables

* **Node settings** (bottom of each node's panel): *Retry on fail* with max tries (1–10) and a wait between
  tries; *On error* → **Stop the workflow** (default) or **Continue**, which passes the input items on with an
  `error` field so the next nodes can deal with it; free-text notes. ↻ on the canvas marks retrying nodes.
* **Error workflows**: build a workflow that starts with an **Error Trigger** (e.g. post to Teams / send an
  email) and pick it under *Error workflow* in another workflow's panel (click empty canvas). When that workflow
  fails on a webhook, schedule or sub-workflow call, the error workflow receives
  `{execution: {id, error, lastNode, mode}, workflow: {id, name}}`. Test runs never trigger it.
* **Pinned data**: after a run, **📌 Pin output** freezes a node's output; test runs (Execute / Copilot) reuse it
  instead of running the node — handy for slow or costly APIs, or a sample webhook payload. Edit or unpin it
  any time. Production runs ignore pins. Pinned data is encrypted at rest like execution data.
* **Variables** (`$vars`): the Variables page holds instance-wide values such as base URLs —
  `{{ $vars.API_BASE }}/patients`. A server environment variable `N8R_VAR_<KEY>` overrides the stored value, so
  the same workflow works unchanged on test and production servers. Don't store secrets here (use Credentials).

### Version history and monitoring

* **🕘 History** (tab in the editor's side panel): every save that changes a workflow stores a version with
  author and time (newest 200 kept). Click a version to see what changed since the one before *and* compared
  with the editor now — nodes added/removed, parameter before/after values, connections, settings. **Restore**
  writes that version back as a new version (nothing is deleted) and is audited.
* **Dashboard**: executions, failure rate, average duration and runs in progress for the last 24 h / 7 / 30
  days; executions per hour/day (succeeded vs failed); failing workflows with their last error; slowest nodes;
  next scheduled runs. Node timings are kept as names and numbers only — no item data.
* **Prometheus** `/metrics` (off by default): set `N8R_METRICS_TOKEN` (16+ characters) and scrape with
  `Authorization: Bearer <token>`. Exposes `n8r_executions_total{status,mode}`,
  `n8r_execution_duration_seconds` (histogram), `n8r_node_failures_total{type}`,
  `n8r_webhook_auth_failures_total`, `n8r_workflows_active`, `n8r_executions_running`, `n8r_execution_slots_free`.

### Single sign-on and two-factor authentication

**Two-factor authentication (TOTP)** — Settings → *Two-factor authentication*: scan the QR code with any
authenticator app, confirm a code, and keep the 10 one-time recovery codes. Sign-in then asks for a code after
the password (5 wrong codes cancel the attempt; codes can't be replayed). Admins can **Reset MFA** for a user
who lost their phone. Set `N8R_REQUIRE_MFA=true` to make enrolment mandatory for password accounts — until
they enrol, users can only reach the setup screen. Secrets are stored encrypted.

**Single sign-on (OpenID Connect)** — works with Microsoft Entra ID, Okta, Google Workspace, Keycloak… Users
click *Sign in with …* on the login page; accounts are created on first sign-in (or only pre-created ones are
allowed with `N8R_OIDC_AUTO_CREATE=false`). SSO accounts rely on the identity provider's MFA/conditional access.

| Variable | Example / meaning |
|---|---|
| `N8R_OIDC_ISSUER` | `https://login.microsoftonline.com/<tenant-id>/v2.0` |
| `N8R_OIDC_CLIENT_ID` / `N8R_OIDC_CLIENT_SECRET` | from the app registration |
| `N8R_OIDC_REDIRECT_URL` | `https://n8r.example.org/api/auth/oidc/callback` (register it with the IdP) |
| `N8R_OIDC_SCOPES` | default `openid email profile` |
| `N8R_OIDC_LABEL` | button text, e.g. `Sign in with Microsoft` |
| `N8R_OIDC_ADMIN_GROUPS` | comma-separated group IDs/names (Entra: group object IDs or app roles) → `admin`; everyone else → `member`. Roles re-sync at each sign-in. |
| `N8R_OIDC_ALLOWED_GROUPS` | optional: only members of these groups may sign in |

Entra ID: register a web app with the redirect URL, add a client secret, and under *Token configuration* add
the `groups` (or app roles) and `email` claims. The flow uses PKCE, a state cookie bound to the browser, and
validates the ID token's signature (JWKS), issuer, audience, expiry and nonce.

### Access control, PHI tagging and audit integrity

* **Per-workflow permissions**: the creator of a workflow is its **owner**. In the workflow panel (click empty
  canvas) → *Sharing*, owners add people or *Everyone* as **editor** (change, run, activate) or **viewer**
  (read-only; executions visible). Only owners delete or re-share. Admins can do everything. Workflows created
  before this feature stay open to everyone until an owner shares them. People without access get "not found".
* **Credential sharing**: credentials belong to their creator; owners can share them as **user** (may reference
  them in workflows, never see the secret). A workflow can only start using a credential its editor may use.
* **🛡 Contains PHI tag** (workflow panel): HTTP, email, Teams and Slack calls from a PHI-tagged workflow only go to hosts marked
  *approved for PHI* (e.g. covered by a BAA); cloud AI follows the **PHI protection** rules (see AI Copilot).
  Tag changes are audited.
* **Outbound network** (Settings, admins): *Allow any host* or *Only hosts on this list* (`api.example.org`,
  `*.example.org`), each optionally approved for PHI. Every redirect hop is re-checked; cloud metadata endpoints
  (169.254.169.254 & co.) are always blocked. `N8R_OUTBOUND_ALLOWLIST=a.org,*.b.org` adds hosts from the environment.
* **Tamper-evident audit log**: each entry stores a SHA-256 hash covering the previous entry, so editing or
  deleting rows breaks the chain (the database also refuses UPDATE/DELETE). Settings → *Verify integrity*;
  *Export CSV/JSON* by date range (exports are audited). `N8R_SYSLOG_ADDR=udp://siem:514` (or `tcp://…`) streams
  every entry as RFC 5424 to your SIEM. Existing logs are hashed on first start of this version.

### Queue mode, workers and long waits

Production executions (schedules, emails, webhooks, HL7 messages) go through a **durable job queue** in the
database instead of running in memory, so a restart doesn't lose them. Test runs from the editor still run
directly.

| `N8R_MODE` | What the process does |
|---|---|
| `main` *(default)* | Web UI/API, triggers **and** runs jobs — a single process, like before |
| `web` | Web UI/API and triggers only; jobs are run by worker processes |
| `worker` | Runs jobs only (no web server). With SQLite: start as many as you like **on the same machine, sharing the same `N8R_DATA_DIR`**. With PostgreSQL storage: on **any number of servers** |

* **Wait** node: in production runs, waits over a minute are **saved** and the execution continues when due —
  even after a restart and on any worker (wait for hours or days, or *until* a time such as
  `{{ $json.appointmentTime }}`). The execution shows as *waiting* meanwhile. Test runs wait at most an hour.
* Webhooks with *Respond: last node* wait for the result (up to `N8R_WEBHOOK_TIMEOUT`, default 120 s), then
  answer `202` with the execution id; *Respond immediately* answers once the job is safely queued.
* If a worker dies mid-execution, its jobs are marked failed (never re-run automatically — they may already
  have had side effects). The Dashboard shows the queue and the worker processes; `/metrics` exposes
  `n8r_jobs_queued`, `n8r_jobs_waiting`, `n8r_workers`.
* Queued payloads and paused execution state are encrypted at rest like execution data.

#### PostgreSQL storage (several servers)

Set `N8R_DATABASE_URL` and n8r keeps users, workflows, credentials, executions, the queue and the audit log
in PostgreSQL (tables are created on first start). Give n8r **its own database** (`CREATE DATABASE n8r`),
not one another application uses. Workers on different servers then share one queue: jobs are claimed with
`FOR UPDATE SKIP LOCKED`, so each runs exactly once, and audit-log appends are serialised so the hash
chain never forks. Run one `web` (or `main`) process — it also runs the triggers — and as many `worker`
processes as you like. Every process must use the **same encryption key**: set `N8R_ENCRYPTION_KEY`
everywhere, or copy `encryption.key` from the first server's data folder.

Moving an existing SQLite install over (stop n8r first; the SQLite file is left untouched):

```powershell
$env:N8R_DATABASE_URL = "postgresql://n8r:secret@db-host:5432/n8r"
.\n8r.exe migrate-to-postgres     # copies everything into the (empty) database
.\n8r.exe                         # now runs on PostgreSQL
```

### ✨ AI Copilot

Click **✨ Copilot** in the editor (or press **Ctrl+Space**) and type what you want:

* *"When a POST arrives at /intake, if body.priority is "high" send it to https://example.org/alerts, otherwise pass it through"*
* *"Every weekday at 7:00 call https://api.example.org/status and stop if status isn't ok"*
* *"Add a node after the selected node that stamps the current time"* — "this node" / "it" mean the selected node
* *"Explain what this workflow does"* · *"Why did the last run fail?"*

A language model plans the change and calls tools (`add_node`, `update_node`, `connect`, `delete_node`,
`list_credentials`, `get_executions`, `get_execution`, optional `test_run`, …); each step shows up on the
canvas as it happens. Mistakes come back to the model as errors so it corrects itself (unknown parameter →
list of valid ones). Everything one request changes is a single **↩ Undo** (or Ctrl+Z); nothing is saved
until you press **Save**, and the Copilot can't activate or delete workflows.

Quick commands run instantly without a model: `run`, `save`, `undo`, `fit`, `activate`, `deactivate`, `clear`.
Tick **Allow test runs** to let the Copilot execute the draft to check its own work (real HTTP calls happen),
and **Speak replies** to hear answers (browser voice).

**🛡 PHI protection with cloud models (OpenRouter etc.)** — Settings → AI Copilot:

* **Treat every workflow as containing PHI** (on by default): cloud AI — Copilot and AI node — is only used on
  workflows an admin has ticked **✅ Verified: no PHI** in the workflow panel. Only admins can set or clear that
  flag (audited); it's taken from the saved workflow, never from an editor's unsaved draft, and a **Contains PHI**
  tag always overrides it.
* **AI on PHI workflows**: *use the local model (Ollama) instead* (default — the Copilot says when it switched),
  *block*, or *use the cloud model*. The cloud option needs the **BAA confirmation** tick **and** the API host
  on the PHI-approved list under Outbound network.
* **Zero data retention**: every request to OpenRouter asks only for providers that neither store prompts nor
  train on them (`provider: {data_collection: "deny", zdr: true}`); if a model has no such provider the request
  fails with an explanation instead of falling back.
* **Structure, not data**: cloud models never get item values, response bodies, Manual Trigger test data, or earlier
  tool results from the chat history — only node types, parameters and field names. *Let a local model see item
  values* applies to the local model only. Users should not type patient details into the chat.

**Templates**: *Workflows → 🧩 From template* (or ask the Copilot: "start from the offboarding template") offers
reviewed starting points — new-hire onboarding, offboarding (Entra + AD), HL7 lab-result routing to FHIR with
critical-value paging, ADT bed board, AI help-desk email triage, nightly SFTP→SQL claims import, uptime monitor,
and workflow-failure alerts. Add your credentials and replace the placeholders after creating one.

**Voice with local Whisper**: set *Speech-to-text server* to a [whisper.cpp](https://github.com/ggerganov/whisper.cpp)
server (`http://127.0.0.1:8080/inference`) or an OpenAI-compatible one such as faster-whisper-server
(`…/v1/audio/transcriptions`). The Copilot then gets **🎤** (speak one request; recording stops when you pause)
and **👂 Hands-free** (always listening for "Copilot, …"; right after a reply you can keep talking without the
wake word; "thanks" ends the follow-up, "Copilot, stop" cancels, "stop listening" turns it off — as in RustCut).
Audio is recorded as 16 kHz WAV in the browser, sent only to your server, never stored; the audit log records that
a transcription happened and its length, not the words.

**Setup (Settings → ✨ AI Copilot, admins):**

| Backend | Notes |
|---|---|
| Local — Ollama *(default, recommended for PHI)* | Install [Ollama](https://ollama.com) on the server or a machine on your network, `ollama pull qwen3:8b` (or another tool-calling model), set the URL. Nothing leaves your network. `N8R_OLLAMA_URL` sets the default URL. |
| Cloud / OpenAI-compatible | OpenRouter by default (`https://openrouter.ai/api/v1`, model `google/gemini-3.8-flash`); also Azure OpenAI, LM Studio, vLLM… The key is stored encrypted, or comes from `N8R_COPILOT_API_KEY` / `OPENROUTER_API_KEY`. Session cost is shown in the panel. |
| Off | Hides the Copilot's model features. |

**Privacy:** the model sees workflow definitions (node names, parameters, expressions) and credential
*names* — never secret values. From runs it gets only item counts and field names unless an admin enables
*Let the model see item values*; error texts are cut before any echoed response body. Every request is in
the audit log (`copilot.request`: backend, steps, tools, cost — not the prompt), test runs are recorded as
executions with mode `copilot`, and settings changes are audited. The optional 🎤 button uses the browser's
speech recognition (Chrome/Edge send audio to Google/Microsoft), so it's off by default.

### Expressions

Any parameter value can contain `{{ … }}`:

```text
{{ $json.email }}                       current item field
{{ $json["first name"] }}               keys with spaces
{{ $json.items[0].id }}                 arrays
{{ $node["HTTP Request"].json.token }}  first item output by another node
{{ $node["HTTP Request"].all }}         all items output by another node
{{ $json.qty * $json.price }}           arithmetic (Rhai)
{{ "Dear " + $json.name }}              string building
{{ $now }}  {{ $today }}  {{ $itemIndex }}  {{ $execution.id }}  {{ $workflow.name }}  {{ $vars.API_BASE }}
```

A parameter that is *only* one expression keeps its JSON type (number, object, …); mixed text is
interpolated into a string.

### Code node example

```rust
// add a full name and drop items without an email
let out = [];
for it in items {
    if it.email != () && it.email != "" {
        it.full_name = it.first + " " + it.last;
        out.push(it);
    }
}
out
```

### REST API

All `/api/*` routes (except `/api/health`, `/api/setup`, `/api/auth/login`) need a session.
Scripts can log in with `"returnToken": true` and then send `Authorization: Bearer <token>`:

```bash
TOKEN=$(curl -s -X POST http://127.0.0.1:5678/api/auth/login \
  -H 'content-type: application/json' \
  -d '{"email":"you@example.org","password":"…","returnToken":true}' | jq -r .token)

curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:5678/api/workflows
curl -X POST -H "Authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -d @examples/webhook-if-set.json http://127.0.0.1:5678/api/workflows
```

| Method & path | Purpose |
|---|---|
| `GET/POST /api/workflows`, `GET/PUT/DELETE /api/workflows/{id}` | CRUD |
| `POST /api/workflows/{id}/activate` `{"active":true}` | (De)activate (validates triggers) |
| `POST /api/workflows/{id}/run` `{"workflow"?:…,"startNode"?:…}` | Manual execution |
| `GET /api/executions?workflowId=&limit=`, `GET/DELETE /api/executions/{id}` | History |
| `GET/POST /api/credentials`, `PUT/DELETE /api/credentials/{id}` | Secrets are write-only |
| `GET /api/node-types`, `GET /api/credential-types` | Metadata |
| `GET/POST /api/users`, `POST /api/users/{id}/disable` | Admin only |
| `GET /api/audit?limit=&before=` | Admin only |
| `POST /api/copilot/chat` | Copilot request; streams NDJSON events (`status`, `tool`, `workflow`, `say`, `done`, `error`) |
| `GET/PUT /api/copilot/settings`, `POST /api/copilot/test` | Copilot settings (PUT/test: admin only) |

---

## Security notes for PHI / HIPAA environments

n8r was built with PHI in mind, but **software alone does not make a deployment HIPAA compliant**.
What n8r provides, and what you still need to do:

**Built in**

* Authentication on the editor and API (optional OIDC single sign-on and TOTP two-factor authentication; Argon2id hashes, 12+ char passwords with 3 character
  classes, 5-attempt / 15-minute lockout, sessions stored only as SHA-256 hashes, revoked on
  password change or user disable).
* Roles: `admin` (users, audit log) and `member`, plus per-workflow owner/editor/viewer and per-credential sharing.
* Credentials **and execution data** (the item payloads, which is where PHI usually lands) are
  encrypted at rest with AES-256-GCM, each bound to its record id.
* Credential secrets are never returned by the API or shown in the UI.
* Append-only audit log (DB trigger blocks updates) of logins/failures, user changes, workflow
  create/update/activate/delete, credential create/update/delete/use, execution start/finish/view/
  delete, webhook auth failures and retention pruning.
* Configurable data minimisation (`N8R_SAVE_EXECUTION_DATA=errors|none`) and retention.
* Webhooks default to header authentication; `Authorization`/`Cookie` headers are never stored.
* Errors returned to webhook callers don't include data; internal errors are logged without payloads;
  Code-node `print` output is discarded.
* HttpOnly + SameSite=Strict cookies, CSRF header check, CSP / X-Frame-Options / nosniff /
  no-referrer headers, `Cache-Control: no-store` on the API, 4 MB body limit, localhost bind.

**Your responsibility**

* Serve it over **HTTPS** (IIS ARR, Caddy, nginx, Traefik…) and set `N8R_SECURE_COOKIE=true`.
  Don't expose port 5678 directly.
* Keep the encryption key in a secrets manager and back it up separately from the database.
  Use full-disk encryption (BitLocker) on the host as well — the SQLite file still holds workflow
  definitions, execution metadata and the audit log in plaintext.
* Only send PHI to third-party APIs you have a **BAA** with. The HTTP Request node can reach any URL
  the server can reach — restrict outbound traffic with your firewall if needed.
* Back up `data/` regularly and test restores; review the audit log; disable departed users.
* Have your security/compliance team review the deployment before production PHI use.

---

## Project layout

```
src/
  main.rs       config, startup, shared state
  api.rs        REST API, auth extractor, webhooks, static UI
  engine.rs     graph executor + execution recording
  nodes.rs      node definitions (UI schema) and implementations
  expr.rs       {{ expression }} resolver (fast path + sandboxed Rhai)
  scheduler.rs  cron triggers, retention/housekeeping
  metrics.rs    Prometheus counters for /metrics
  messaging.rs  SMTP, IMAP, Teams and Slack
  ai.rs         AI node, Whisper speech-to-text, workflow templates
  jobs.rs       durable job queue, workers, resumable waits
  healthcare.rs FHIR client (SMART backend auth), HL7 v2, MLLP
  directory.rs  Microsoft Graph (Entra ID) and Active Directory (LDAP)
  data.rs       SQL databases (PostgreSQL, MySQL, SQL Server) and SFTP
  outbound.rs   outbound allow-list / PHI host policy, syslog forwarding
  auth.rs       TOTP two-factor authentication and OpenID Connect single sign-on
  copilot.rs    AI Copilot: model loop (Ollama / OpenAI-compatible), workflow-editing tools, redaction
  db.rs         schema & queries (SQLite and PostgreSQL)
  store.rs      storage backends: SQLite / PostgreSQL connections, transactions
  postgres.rs   PostgreSQL node and Postgres Trigger
  crypto.rs     AES-GCM vault, Argon2 passwords, tokens
web/            index.html, app.js, style.css (embedded into the binary)
templates/      reviewed workflow templates (embedded)
examples/       importable workflow JSON
```

Run the tests with `cargo test`.

## Adding a node

1. Add its description (type, inputs, outputs, parameters) to `descriptions()` in `src/nodes.rs`.
2. Add a match arm in `nodes::execute` returning one `Vec<Item>` per output.
   Use `ctx.param("name", &item, idx)` to read parameters with expressions resolved.

The editor builds the parameter form from the description automatically.

## Roadmap

Ideas for next steps: more integrations (Epic-specific APIs, DICOM, X12 EDI),
SAML, API keys.

## License

MIT
