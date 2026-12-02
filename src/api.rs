//! HTTP layer: REST API, auth, webhooks and the embedded editor UI.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::{ConnectInfo, DefaultBodyLimit, FromRequestParts, Path, Query, State};
use axum::http::{header, request::Parts, HeaderMap, HeaderValue, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use tower_http::set_header::SetResponseHeaderLayer;

use crate::auth;
use crate::copilot;
use crate::crypto;
use crate::db::User;
use crate::engine::{self, RunRequest};
use crate::models::Workflow;
use crate::nodes;
use crate::outbound;
use crate::scheduler;
use crate::AppState;

type S = Arc<AppState>;
const COOKIE: &str = "n8r_session";
const MAX_FAILED_LOGINS: u32 = 5;
const LOCKOUT: Duration = Duration::from_secs(15 * 60);

// ------------------------------------------------------------------ errors

pub struct ApiError(StatusCode, String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        // Don't leak internals (which may include data) to clients.
        tracing::error!("internal error: {e:#}");
        ApiError(StatusCode::INTERNAL_SERVER_ERROR, "internal server error".into())
    }
}

fn bad(msg: impl Into<String>) -> ApiError {
    ApiError(StatusCode::BAD_REQUEST, msg.into())
}
fn not_found() -> ApiError {
    ApiError(StatusCode::NOT_FOUND, "not found".into())
}

type R<T> = Result<T, ApiError>;

// ------------------------------------------------------------------ auth extractor

pub struct AuthUser {
    pub user: User,
    pub ip: Option<String>,
}

impl AuthUser {
    fn require_admin(&self) -> R<()> {
        if self.user.role == "admin" {
            Ok(())
        } else {
            Err(ApiError(StatusCode::FORBIDDEN, "admin role required".into()))
        }
    }
}

fn client_ip(parts: &Parts, trust_proxy: bool) -> Option<String> {
    if trust_proxy {
        if let Some(f) = parts.headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            return f.split(',').next().map(|s| s.trim().to_string());
        }
    }
    parts.extensions.get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip().to_string())
}

fn cookie_token(headers: &HeaderMap) -> Option<String> {
    headers.get_all(header::COOKIE).iter().filter_map(|v| v.to_str().ok()).flat_map(|v| v.split(';')).find_map(|kv| {
        let (k, v) = kv.trim().split_once('=')?;
        (k == COOKIE).then(|| v.to_string())
    })
}

impl FromRequestParts<S> for AuthUser {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let unauth = || ApiError(StatusCode::UNAUTHORIZED, "authentication required".into());
        let bearer = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .map(|s| s.trim().to_string());
        let (token, via_cookie) = match bearer {
            Some(t) => (t, false),
            None => (cookie_token(&parts.headers).ok_or_else(unauth)?, true),
        };
        // CSRF: cookie-authenticated state changes must carry a custom header,
        // which browsers won't send cross-origin without a (denied) CORS preflight.
        if via_cookie && !matches!(parts.method, Method::GET | Method::HEAD) && parts.headers.get("x-n8r-csrf").is_none() {
            return Err(ApiError(StatusCode::FORBIDDEN, "missing CSRF header".into()));
        }
        let user = state.db.session_user(&crypto::sha256_hex(&token))?.ok_or_else(unauth)?;
        // Policy: local accounts must enrol in MFA before doing anything else.
        if state.config.require_mfa && user.auth_source == "local" && !user.mfa_enabled {
            // (inside the nested /api router the prefix is already stripped)
            let p = parts.uri.path().trim_start_matches("/api");
            let allowed = ["/auth/me", "/auth/logout", "/auth/password", "/auth/mfa/setup", "/auth/mfa/enable"];
            if !allowed.contains(&p) {
                return Err(ApiError(StatusCode::FORBIDDEN, "mfa_enrollment_required: set up two-factor authentication in Settings first".into()));
            }
        }
        Ok(AuthUser { user, ip: client_ip(parts, state.config.trust_proxy) })
    }
}

pub struct ClientIp(Option<String>);
impl FromRequestParts<S> for ClientIp {
    type Rejection = ApiError;
    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        Ok(ClientIp(client_ip(parts, state.config.trust_proxy)))
    }
}

// ------------------------------------------------------------------ router

pub fn router(state: S) -> Router {
    let api = Router::new()
        .route("/health", get(|| async { Json(json!({"status": "ok"})) }))
        .route("/setup", get(setup_status).post(setup))
        .route("/auth/login", post(login))
        .route("/auth/logout", post(logout))
        .route("/auth/me", get(me))
        .route("/auth/password", post(change_password))
        .route("/auth/mfa/verify", post(mfa_verify))
        .route("/auth/mfa/setup", post(mfa_setup))
        .route("/auth/mfa/enable", post(mfa_enable))
        .route("/auth/mfa/disable", post(mfa_disable))
        .route("/auth/oidc/login", get(oidc_login))
        .route("/auth/oidc/callback", get(oidc_callback))
        .route("/users/{id}/reset-mfa", post(reset_user_mfa))
        .route("/node-types", get(node_types))
        .route("/credential-types", get(credential_types))
        .route("/workflows", get(list_workflows).post(create_workflow))
        .route("/workflows/import", post(import_workflows).layer(DefaultBodyLimit::max(32 * 1024 * 1024)))
        .route("/workflows/{id}", get(get_workflow).put(update_workflow).delete(delete_workflow))
        .route("/workflows/{id}/activate", post(activate_workflow))
        .route("/workflows/{id}/run", post(run_workflow))
        .route("/workflows/{id}/shares", get(get_wf_shares).put(put_wf_shares))
        .route("/credentials/{id}/shares", get(get_cred_shares).put(put_cred_shares))
        .route("/credentials/{id}/postgres/schema", get(postgres_schema))
        .route("/users/directory", get(user_directory))
        .route("/outbound", get(get_outbound).put(put_outbound))
        .route("/audit/verify", get(verify_audit))
        .route("/audit/export", get(export_audit))
        .route("/workflows/{id}/versions", get(list_versions))
        .route("/workflows/{id}/versions/{version}", get(get_version))
        .route("/workflows/{id}/versions/{version}/restore", post(restore_version))
        .route("/stats", get(stats))
        .route("/workflows/{id}/pins", get(list_pins))
        .route("/workflows/{id}/pins/{node_id}", axum::routing::put(set_pin).delete(delete_pin))
        .route("/variables", get(list_variables))
        .route("/variables/{key}", axum::routing::put(set_variable).delete(delete_variable))
        .route("/executions", get(list_executions))
        .route("/executions/{id}", get(get_execution).delete(delete_execution))
        .route("/credentials", get(list_credentials).post(create_credential))
        .route("/credentials/{id}", axum::routing::put(update_credential).delete(delete_credential))
        .route("/users", get(list_users).post(create_user))
        .route("/users/{id}/disable", post(disable_user))
        .route("/audit", get(list_audit))
        .route("/copilot/settings", get(copilot_settings).put(update_copilot_settings))
        .route("/copilot/test", post(test_copilot))
        .route("/copilot/chat", post(copilot_chat))
        .route("/copilot/transcribe", post(transcribe))
        .route("/templates", get(list_templates))
        .route("/templates/{id}/use", post(use_template))
        .layer(SetResponseHeaderLayer::overriding(header::CACHE_CONTROL, HeaderValue::from_static("no-store")));

    Router::new()
        .nest("/api", api)
        // uploads may carry files up to N8R_MAX_FILE_MB (base64 adds a third in transit for JSON bodies)
        .route("/webhook/{*path}", any(webhook).layer(DefaultBodyLimit::max(crate::files::max_bytes() * 4 / 3 + 1024 * 1024)))
        .route("/metrics", get(metrics))
        .route("/", get(|| async { static_file("index.html") }))
        .route("/app.js", get(|| async { static_file("app.js") }))
        .route("/style.css", get(|| async { static_file("style.css") }))
        .layer(DefaultBodyLimit::max(4 * 1024 * 1024))
        .layer(SetResponseHeaderLayer::overriding(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff")))
        .layer(SetResponseHeaderLayer::overriding(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY")))
        .layer(SetResponseHeaderLayer::overriding(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer")))
        .layer(SetResponseHeaderLayer::if_not_present(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"),
        ))
        .with_state(state)
}

fn static_file(name: &str) -> Response {
    let (body, ctype): (&'static str, &str) = match name {
        "index.html" => (include_str!("../web/index.html"), "text/html; charset=utf-8"),
        "app.js" => (include_str!("../web/app.js"), "application/javascript; charset=utf-8"),
        "style.css" => (include_str!("../web/style.css"), "text/css; charset=utf-8"),
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    ([(header::CONTENT_TYPE, ctype), (header::CACHE_CONTROL, "no-cache")], body).into_response()
}

// ------------------------------------------------------------------ auth handlers

#[derive(Deserialize)]
struct Credentials {
    email: String,
    password: String,
    /// API clients may ask for the bearer token in the body; the browser UI
    /// relies on the HttpOnly cookie only, so the token is never exposed to JS.
    #[serde(default, rename = "returnToken")]
    return_token: bool,
}

fn session_cookie(state: &AppState, token: &str, max_age: i64) -> HeaderValue {
    let secure = if state.config.secure_cookie { "; Secure" } else { "" };
    HeaderValue::from_str(&format!("{COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={max_age}{secure}")).unwrap()
}

fn start_session(state: &AppState, user: &User, return_token: bool) -> R<Response> {
    let token = crypto::new_token();
    let expires = chrono::Utc::now() + chrono::Duration::hours(state.config.session_hours);
    state.db.create_session(&crypto::sha256_hex(&token), &user.id, &expires.to_rfc3339())?;
    let mut body = json!({ "user": user, "expiresAt": expires.to_rfc3339() });
    if return_token {
        body["token"] = json!(token);
    }
    let mut resp = Json(body).into_response();
    resp.headers_mut().insert(header::SET_COOKIE, session_cookie(state, &token, state.config.session_hours * 3600));
    Ok(resp)
}

async fn setup_status(State(st): State<S>) -> R<Json<Value>> {
    Ok(Json(json!({
        "needsSetup": st.db.user_count()? == 0,
        "sso": st.oidc.as_ref().map(|o| json!({ "label": o.label })),
        "requireMfa": st.config.require_mfa,
    })))
}

async fn setup(State(st): State<S>, ClientIp(ip): ClientIp, Json(c): Json<Credentials>) -> R<Response> {
    if st.db.user_count()? > 0 {
        return Err(ApiError(StatusCode::CONFLICT, "setup already completed".into()));
    }
    let email = c.email.trim().to_lowercase();
    if !email.contains('@') {
        return Err(bad("a valid email is required"));
    }
    crypto::validate_password_strength(&c.password).map_err(|e| bad(e.to_string()))?;
    let user = st.db.create_user(&email, &crypto::hash_password(&c.password)?, "admin")?;
    st.audit(&user.email, "user.create", &user.id, "initial admin via setup", ip.as_deref());
    start_session(&st, &user, c.return_token)
}

async fn login(State(st): State<S>, ClientIp(ip): ClientIp, Json(c): Json<Credentials>) -> R<Response> {
    let email = c.email.trim().to_lowercase();
    {
        let mut f = st.login_failures.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((count, since)) = f.get(&email) {
            if *count >= MAX_FAILED_LOGINS && since.elapsed() < LOCKOUT {
                drop(f);
                st.audit(&email, "auth.login.locked", &email, "login attempt while locked out", ip.as_deref());
                return Err(ApiError(StatusCode::TOO_MANY_REQUESTS, "too many failed attempts; try again later".into()));
            }
            if since.elapsed() >= LOCKOUT {
                f.remove(&email);
            }
        }
    }
    let user = st.db.user_by_email(&email)?;
    let ok = match &user {
        Some(u) => crypto::verify_password(&c.password, &u.password_hash) && !u.disabled,
        None => {
            crypto::verify_password(&c.password, crypto::dummy_hash());
            false
        }
    };
    if !ok {
        let mut f = st.login_failures.lock().unwrap_or_else(|p| p.into_inner());
        let e = f.entry(email.clone()).or_insert((0, Instant::now()));
        e.0 += 1;
        drop(f);
        st.audit(&email, "auth.login.failed", &email, "invalid credentials", ip.as_deref());
        return Err(ApiError(StatusCode::UNAUTHORIZED, "invalid email or password".into()));
    }
    let user = user.unwrap();
    st.login_failures.lock().unwrap_or_else(|p| p.into_inner()).remove(&email);
    if user.mfa_enabled {
        let token = st.mfa_pending.insert(format!("{}|{}", user.id, c.return_token));
        st.audit(&user.email, "auth.login.password_ok", &user.id, "waiting for MFA code", ip.as_deref());
        return Ok(Json(json!({ "mfaRequired": true, "mfaToken": token })).into_response());
    }
    st.audit(&user.email, "auth.login", &user.id, "", ip.as_deref());
    start_session(&st, &user, c.return_token)
}

// ------------------------------------------------------------------ MFA

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MfaVerify {
    mfa_token: String,
    code: String,
}

/// Second step of a login: a TOTP code or a one-time recovery code.
async fn mfa_verify(State(st): State<S>, ClientIp(ip): ClientIp, Json(m): Json<MfaVerify>) -> R<Response> {
    let pending = st.mfa_pending.get(&m.mfa_token).ok_or_else(|| ApiError(StatusCode::UNAUTHORIZED, "the sign-in expired; start again".into()))?;
    let (user_id, return_token) = pending.split_once('|').unwrap_or((&pending, "false"));
    let user = st.db.user_by_id(user_id)?.filter(|u| !u.disabled).ok_or_else(|| ApiError(StatusCode::UNAUTHORIZED, "account unavailable".into()))?;
    let (sealed, last_step, codes) = st.db.mfa_state(&user.id)?.unwrap_or_default();
    let secret = sealed.and_then(|s| st.vault.open(&format!("totp:{}", user.id), &s).ok()).and_then(|b| auth::base32_decode(&b));
    let code = m.code.trim();
    let mut how = "";
    if let Some(secret) = &secret {
        if let Some(step) = auth::verify(secret, code, auth::unix_now(), last_step) {
            st.db.set_totp_last_step(&user.id, step)?;
            how = "totp";
        }
    }
    if how.is_empty() && code.len() >= 8 {
        let h = auth::hash_recovery(code);
        if codes.contains(&h) {
            let rest: Vec<String> = codes.into_iter().filter(|c| *c != h).collect();
            st.db.set_recovery_codes(&user.id, &rest)?;
            how = "recovery code";
            st.audit(&user.email, "auth.mfa.recovery_used", &user.id, &format!("{} recovery codes left", rest.len()), ip.as_deref());
        }
    }
    if how.is_empty() {
        let alive = st.mfa_pending.fail(&m.mfa_token, 5);
        st.audit(&user.email, "auth.mfa.failed", &user.id, if alive { "wrong code" } else { "wrong code; sign-in cancelled" }, ip.as_deref());
        return Err(ApiError(StatusCode::UNAUTHORIZED, if alive { "wrong code".into() } else { "too many wrong codes; sign in again".into() }));
    }
    st.mfa_pending.take(&m.mfa_token);
    st.audit(&user.email, "auth.login", &user.id, &format!("with MFA ({how})"), ip.as_deref());
    start_session(&st, &user, return_token == "true")
}

async fn mfa_setup(State(st): State<S>, auth: AuthUser) -> R<Json<Value>> {
    if auth.user.auth_source != "local" {
        return Err(bad("single sign-on accounts use your organisation's MFA"));
    }
    if auth.user.mfa_enabled {
        return Err(bad("two-factor authentication is already on; turn it off first to re-enrol"));
    }
    let secret = auth::base32_encode(&auth::new_secret());
    st.db.set_totp_pending(&auth.user.id, &st.vault.seal(&format!("totp:{}", auth.user.id), &secret)?)?;
    let uri = auth::otpauth_uri(&secret, &auth.user.email);
    Ok(Json(json!({ "secret": secret, "uri": uri, "qrSvg": auth::qr_svg(&uri)? })))
}

#[derive(Deserialize)]
struct CodeReq {
    code: String,
}

async fn mfa_enable(State(st): State<S>, auth: AuthUser, Json(c): Json<CodeReq>) -> R<Json<Value>> {
    let (sealed, _, _) = st.db.mfa_state(&auth.user.id)?.unwrap_or_default();
    let secret = sealed
        .and_then(|s| st.vault.open(&format!("totp:{}", auth.user.id), &s).ok())
        .and_then(|b| auth::base32_decode(&b))
        .ok_or_else(|| bad("start the setup first"))?;
    let step = auth::verify(&secret, &c.code, auth::unix_now(), 0).ok_or_else(|| bad("that code didn't match — check the time on your phone and try the next code"))?;
    let codes = auth::recovery_codes();
    st.db.enable_mfa(&auth.user.id, &codes.iter().map(|c| auth::hash_recovery(c)).collect::<Vec<_>>())?;
    st.db.set_totp_last_step(&auth.user.id, step)?;
    st.audit(&auth.user.email, "auth.mfa.enabled", &auth.user.id, "", auth.ip.as_deref());
    Ok(Json(json!({ "ok": true, "recoveryCodes": codes })))
}

#[derive(Deserialize)]
struct MfaDisable {
    password: String,
}

async fn mfa_disable(State(st): State<S>, auth: AuthUser, Json(d): Json<MfaDisable>) -> R<Json<Value>> {
    if !crypto::verify_password(&d.password, &auth.user.password_hash) {
        return Err(ApiError(StatusCode::FORBIDDEN, "wrong password".into()));
    }
    st.db.disable_mfa(&auth.user.id)?;
    st.audit(&auth.user.email, "auth.mfa.disabled", &auth.user.id, "", auth.ip.as_deref());
    Ok(Json(json!({ "ok": true, "requireMfa": st.config.require_mfa })))
}

async fn reset_user_mfa(State(st): State<S>, auth: AuthUser, Path(id): Path<String>) -> R<Json<Value>> {
    auth.require_admin()?;
    let u = st.db.user_by_id(&id)?.ok_or_else(not_found)?;
    st.db.disable_mfa(&id)?;
    st.db.set_user_disabled(&id, u.disabled)?; // also ends sessions when disabled
    st.audit(&auth.user.email, "auth.mfa.reset", &id, &u.email, auth.ip.as_deref());
    Ok(Json(json!({ "ok": true })))
}

// ------------------------------------------------------------------ single sign-on (OIDC)

const OIDC_COOKIE: &str = "n8r_oidc";

fn redirect(to: &str) -> Response {
    (StatusCode::FOUND, [(header::LOCATION, to.to_string())]).into_response()
}

fn login_error(msg: &str) -> Response {
    let enc: String = msg.bytes().map(|b| if b.is_ascii_alphanumeric() { (b as char).to_string() } else { format!("%{b:02X}") }).collect();
    redirect(&format!("/#/login?error={enc}"))
}

async fn oidc_login(State(st): State<S>) -> Response {
    let Some(cfg) = st.oidc.clone() else { return StatusCode::NOT_FOUND.into_response() };
    let state = crypto::new_token();
    match auth::authorize_url(&st.http, &st.oidc_cache, &cfg, &state).await {
        Ok((url, req)) => {
            let key = st.oidc_pending.insert(req);
            // bind the request to this browser: cookie holds our key, `state` maps to it
            let mut r = redirect(&url);
            let secure = if st.config.secure_cookie { "; Secure" } else { "" };
            r.headers_mut().insert(
                header::SET_COOKIE,
                HeaderValue::from_str(&format!("{OIDC_COOKIE}={state}.{key}; HttpOnly; SameSite=Lax; Path=/api/auth/oidc; Max-Age=600{secure}")).unwrap(),
            );
            r
        }
        Err(e) => {
            tracing::error!("OIDC login failed: {e:#}");
            login_error("Single sign-on is unavailable right now.")
        }
    }
}

#[derive(Deserialize)]
struct OidcCallback {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

async fn oidc_callback(State(st): State<S>, ClientIp(ip): ClientIp, headers: HeaderMap, Query(q): Query<OidcCallback>) -> Response {
    let Some(cfg) = st.oidc.clone() else { return StatusCode::NOT_FOUND.into_response() };
    if let Some(e) = q.error {
        return login_error(&format!("Sign-in was cancelled or refused ({}).", q.error_description.unwrap_or(e)));
    }
    let cookie = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|kv| kv.trim().strip_prefix(&format!("{OIDC_COOKIE}=")).map(String::from))
        .unwrap_or_default();
    let (cookie_state, key) = cookie.split_once('.').unwrap_or(("", ""));
    let (Some(code), Some(state)) = (q.code, q.state) else { return login_error("The sign-in response was incomplete.") };
    if cookie_state.is_empty() || !crypto::constant_time_eq(cookie_state.as_bytes(), state.as_bytes()) {
        return login_error("The sign-in didn't start in this browser — try again.");
    }
    let Some(req) = st.oidc_pending.take(key) else { return login_error("The sign-in expired — try again.") };
    let id = match auth::complete(&st.http, &st.oidc_cache, &cfg, &code, &req).await {
        Ok(i) => i,
        Err(e) => {
            tracing::warn!("OIDC callback rejected: {e:#}");
            st.audit("sso", "auth.sso.failed", "oidc", &format!("{e:#}"), ip.as_deref());
            return login_error("Single sign-on failed. Ask IT to check the n8r SSO settings.");
        }
    };
    if !auth::group_allowed(&cfg, &id.groups) {
        st.audit(&id.email, "auth.sso.denied", "oidc", "not in an allowed group", ip.as_deref());
        return login_error("Your account isn't allowed to use n8r. Ask IT for access.");
    }
    let role = auth::role_for(&cfg, &id.groups);
    let user = match st.db.user_by_email(&id.email) {
        Ok(Some(u)) => u,
        Ok(None) if cfg.auto_create => {
            let unusable = match crypto::hash_password(&crypto::new_token()) {
                Ok(h) => h,
                Err(_) => return login_error("Sign-in failed."),
            };
            match st.db.create_user(&id.email, &unusable, role.unwrap_or("member")) {
                Ok(u) => {
                    let _ = st.db.set_auth_source(&u.id, "oidc");
                    st.audit(&id.email, "user.create", &u.id, &format!("via SSO role={}", u.role), ip.as_deref());
                    match st.db.user_by_id(&u.id) {
                        Ok(Some(u)) => u,
                        _ => return login_error("Sign-in failed."),
                    }
                }
                Err(_) => return login_error("Sign-in failed."),
            }
        }
        Ok(None) => return login_error("No n8r account exists for you yet. Ask an admin to add you."),
        Err(_) => return login_error("Sign-in failed."),
    };
    if user.disabled {
        st.audit(&user.email, "auth.sso.denied", &user.id, "account disabled", ip.as_deref());
        return login_error("Your n8r account is disabled.");
    }
    if let Some(r) = role {
        if r != user.role {
            let _ = st.db.set_role(&user.id, r);
            st.audit("sso", "user.role_sync", &user.id, &format!("{} -> {r} (from IdP groups)", user.role), ip.as_deref());
        }
    }
    let user = st.db.user_by_id(&user.id).ok().flatten().unwrap_or(user);
    st.audit(&user.email, "auth.login", &user.id, &format!("via SSO (sub {})", id.subject), ip.as_deref());
    match start_session(&st, &user, false) {
        Ok(resp) => {
            let mut r = redirect("/#/workflows");
            if let Some(c) = resp.headers().get(header::SET_COOKIE) {
                r.headers_mut().append(header::SET_COOKIE, c.clone());
            }
            r.headers_mut().append(header::SET_COOKIE, HeaderValue::from_static("n8r_oidc=; HttpOnly; Path=/api/auth/oidc; Max-Age=0"));
            r
        }
        Err(e) => e.into_response(),
    }
}

async fn logout(State(st): State<S>, auth: AuthUser, headers: HeaderMap) -> R<Response> {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(String::from)
        .or_else(|| cookie_token(&headers));
    if let Some(t) = token {
        st.db.delete_session(&crypto::sha256_hex(&t))?;
    }
    st.audit(&auth.user.email, "auth.logout", &auth.user.id, "", auth.ip.as_deref());
    let mut resp = Json(json!({"ok": true})).into_response();
    resp.headers_mut().insert(header::SET_COOKIE, session_cookie(&st, "", 0));
    Ok(resp)
}

async fn me(auth: AuthUser) -> Json<Value> {
    Json(json!({ "user": auth.user }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PwChange {
    current_password: String,
    new_password: String,
}

async fn change_password(State(st): State<S>, auth: AuthUser, Json(p): Json<PwChange>) -> R<Json<Value>> {
    if !crypto::verify_password(&p.current_password, &auth.user.password_hash) {
        return Err(ApiError(StatusCode::FORBIDDEN, "current password is wrong".into()));
    }
    crypto::validate_password_strength(&p.new_password).map_err(|e| bad(e.to_string()))?;
    st.db.set_password(&auth.user.id, &crypto::hash_password(&p.new_password)?)?;
    st.audit(&auth.user.email, "user.password_change", &auth.user.id, "all sessions revoked", auth.ip.as_deref());
    Ok(Json(json!({"ok": true})))
}

// ------------------------------------------------------------------ users / audit (admin)

async fn list_users(State(st): State<S>, auth: AuthUser) -> R<Json<Value>> {
    auth.require_admin()?;
    Ok(Json(json!(st.db.list_users()?)))
}

#[derive(Deserialize)]
struct NewUser {
    email: String,
    password: String,
    role: String,
}

async fn create_user(State(st): State<S>, auth: AuthUser, Json(n): Json<NewUser>) -> R<Json<Value>> {
    auth.require_admin()?;
    if !["admin", "member"].contains(&n.role.as_str()) {
        return Err(bad("role must be admin or member"));
    }
    let email = n.email.trim().to_lowercase();
    if !email.contains('@') {
        return Err(bad("a valid email is required"));
    }
    crypto::validate_password_strength(&n.password).map_err(|e| bad(e.to_string()))?;
    let u = st.db.create_user(&email, &crypto::hash_password(&n.password)?, &n.role).map_err(|e| bad(e.to_string()))?;
    st.audit(&auth.user.email, "user.create", &u.id, &format!("{} role={}", u.email, u.role), auth.ip.as_deref());
    Ok(Json(json!(u)))
}

#[derive(Deserialize)]
struct DisableReq {
    disabled: bool,
}

async fn disable_user(State(st): State<S>, auth: AuthUser, Path(id): Path<String>, Json(d): Json<DisableReq>) -> R<Json<Value>> {
    auth.require_admin()?;
    if id == auth.user.id {
        return Err(bad("you cannot disable yourself"));
    }
    st.db.user_by_id(&id)?.ok_or_else(not_found)?;
    st.db.set_user_disabled(&id, d.disabled)?;
    st.audit(&auth.user.email, if d.disabled { "user.disable" } else { "user.enable" }, &id, "", auth.ip.as_deref());
    Ok(Json(json!({"ok": true})))
}

#[derive(Deserialize)]
struct AuditQuery {
    limit: Option<i64>,
    before: Option<i64>,
}

async fn list_audit(State(st): State<S>, auth: AuthUser, Query(q): Query<AuditQuery>) -> R<Json<Value>> {
    auth.require_admin()?;
    Ok(Json(json!(st.db.list_audit(q.limit.unwrap_or(200).clamp(1, 1000), q.before)?)))
}

// ------------------------------------------------------------------ metadata

async fn node_types(_auth: AuthUser) -> Json<Value> {
    Json(json!(nodes::descriptions()))
}

fn credential_type_list() -> Value {
    json!([
        {"type": "httpHeaderAuth", "displayName": "Header Auth", "fields": [
            {"name": "name", "label": "Header name"}, {"name": "value", "label": "Header value", "secret": true}]},
        {"type": "httpBasicAuth", "displayName": "Basic Auth", "fields": [
            {"name": "user", "label": "User"}, {"name": "password", "label": "Password", "secret": true}]},
        {"type": "bearerToken", "displayName": "Bearer Token", "fields": [
            {"name": "token", "label": "Token", "secret": true}]},
        {"type": "smtp", "displayName": "SMTP (send email)", "fields": [
            {"name": "host", "label": "Server, e.g. smtp.office365.com"}, {"name": "port", "label": "Port (587 STARTTLS, 465 TLS)"},
            {"name": "security", "label": "Security: starttls, tls or none"}, {"name": "username", "label": "Username"},
            {"name": "password", "label": "Password / app password", "secret": true}, {"name": "from", "label": "From, e.g. n8r <n8r@example.org>"}]},
        {"type": "imap", "displayName": "IMAP (read email)", "fields": [
            {"name": "host", "label": "Server, e.g. outlook.office365.com"}, {"name": "port", "label": "Port (993)"},
            {"name": "security", "label": "Security: tls or none"}, {"name": "username", "label": "Username"},
            {"name": "password", "label": "Password / app password", "secret": true}]},
        {"type": "teamsWebhook", "displayName": "Microsoft Teams webhook", "fields": [
            {"name": "url", "label": "Workflows / incoming webhook URL", "secret": true}]},
        {"type": "slackWebhook", "displayName": "Slack incoming webhook", "fields": [
            {"name": "url", "label": "Webhook URL (https://hooks.slack.com/…)", "secret": true}]},
        {"type": "slackBot", "displayName": "Slack bot token", "fields": [
            {"name": "token", "label": "Bot token (xoxb-…)", "secret": true}]},
        {"type": "postgres", "displayName": "PostgreSQL", "fields": [
            {"name": "host", "label": "Host"}, {"name": "port", "label": "Port (5432)"}, {"name": "database", "label": "Database"},
            {"name": "username", "label": "User"}, {"name": "password", "label": "Password", "secret": true},
            {"name": "tls", "label": "TLS: on (verify certificate) or off"}]},
        {"type": "mysql", "displayName": "MySQL / MariaDB", "fields": [
            {"name": "host", "label": "Host"}, {"name": "port", "label": "Port (3306)"}, {"name": "database", "label": "Database"},
            {"name": "username", "label": "User"}, {"name": "password", "label": "Password", "secret": true},
            {"name": "tls", "label": "TLS: on or off"}]},
        {"type": "mssql", "displayName": "Microsoft SQL Server", "fields": [
            {"name": "host", "label": "Host"}, {"name": "port", "label": "Port (1433)"}, {"name": "database", "label": "Database"},
            {"name": "username", "label": "User (SQL login, or DOMAIN\\user / blank for Windows auth when n8r runs on Windows)"},
            {"name": "password", "label": "Password", "secret": true},
            {"name": "tls", "label": "TLS: on (verify), trust (accept self-signed) or off"}]},
        {"type": "fhir", "displayName": "FHIR server", "fields": [
            {"name": "baseUrl", "label": "Base URL, e.g. https://fhir.example.org/api/FHIR/R4"},
            {"name": "auth", "label": "Auth: none, bearer, basic, clientCredentials or smartBackend"},
            {"name": "token", "label": "Bearer token (bearer)", "secret": true},
            {"name": "username", "label": "User (basic)"}, {"name": "password", "label": "Password (basic)", "secret": true},
            {"name": "tokenUrl", "label": "Token URL (clientCredentials / smartBackend)"},
            {"name": "clientId", "label": "Client ID"}, {"name": "clientSecret", "label": "Client secret (clientCredentials)", "secret": true},
            {"name": "privateKey", "label": "Private key PEM (smartBackend, RS384)", "secret": true, "multiline": true},
            {"name": "scope", "label": "Scope, e.g. system/Patient.read system/Observation.read"}]},
        {"type": "entraApp", "displayName": "Microsoft Entra app (Graph)", "fields": [
            {"name": "tenantId", "label": "Tenant ID"}, {"name": "clientId", "label": "Application (client) ID"},
            {"name": "clientSecret", "label": "Client secret", "secret": true}]},
        {"type": "ldap", "displayName": "Active Directory (LDAP)", "fields": [
            {"name": "url", "label": "URL, e.g. ldaps://dc01.delta.local:636"},
            {"name": "bindDn", "label": "Bind user, e.g. svc-n8r@delta.local"},
            {"name": "password", "label": "Password", "secret": true},
            {"name": "baseDn", "label": "Base DN, e.g. DC=delta,DC=local"}]},
        {"type": "sftp", "displayName": "SFTP", "fields": [
            {"name": "host", "label": "Host"}, {"name": "port", "label": "Port (22)"}, {"name": "username", "label": "User"},
            {"name": "password", "label": "Password (or use a key)", "secret": true},
            {"name": "privateKey", "label": "Private key (OpenSSH/PEM/PuTTY)", "secret": true, "multiline": true},
            {"name": "passphrase", "label": "Key passphrase", "secret": true},
            {"name": "hostKey", "label": "Server host key fingerprint (SHA256:…) — leave blank once to see it"}]}
    ])
}

async fn credential_types(_auth: AuthUser) -> Json<Value> {
    Json(credential_type_list())
}

// ------------------------------------------------------------------ access control

fn rank(role: &str) -> u8 {
    match role {
        "owner" => 3,
        "editor" | "user" => 2,
        "viewer" => 1,
        _ => 0,
    }
}

/// The caller's role on a workflow (admins are owners of everything).
/// Workflows the caller can't see answer 404, so their existence isn't revealed.
fn wf_role(st: &AppState, auth: &AuthUser, wf_id: &str) -> R<String> {
    if auth.user.role == "admin" {
        return Ok("owner".into());
    }
    st.db.workflow_role(wf_id, &auth.user.id)?.ok_or_else(not_found)
}

fn need_wf(st: &AppState, auth: &AuthUser, wf_id: &str, min: &str) -> R<String> {
    let r = wf_role(st, auth, wf_id)?;
    if rank(&r) < rank(min) {
        return Err(ApiError(StatusCode::FORBIDDEN, format!("you need {min} access to this workflow (you have {r})")));
    }
    Ok(r)
}

fn cred_role(st: &AppState, auth: &AuthUser, cred_id: &str) -> R<Option<String>> {
    if auth.user.role == "admin" {
        return Ok(Some("owner".into()));
    }
    Ok(st.db.credential_role(cred_id, &auth.user.id)?)
}

/// Ids of workflows the caller can see (None = all, for admins).
fn visible_workflows(st: &AppState, auth: &AuthUser) -> R<Option<std::collections::HashSet<String>>> {
    if auth.user.role == "admin" {
        return Ok(None);
    }
    let mut set = std::collections::HashSet::new();
    for w in st.db.list_workflows()? {
        if st.db.workflow_role(&w.id, &auth.user.id)?.is_some() {
            set.insert(w.id);
        }
    }
    Ok(Some(set))
}

fn credential_ids(wf: &Workflow) -> std::collections::HashSet<String> {
    wf.nodes
        .iter()
        .filter_map(|n| n.parameters.get("credentialId").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).map(String::from))
        .collect()
}

/// A workflow may only start using credentials the saving user may use.
fn check_new_credentials(st: &AppState, auth: &AuthUser, wf: &Workflow, before: Option<&Workflow>) -> R<()> {
    let old = before.map(credential_ids).unwrap_or_default();
    for id in credential_ids(wf).difference(&old) {
        if cred_role(st, auth, id)?.is_none() {
            return Err(ApiError(StatusCode::FORBIDDEN, "the workflow uses a credential that hasn't been shared with you".into()));
        }
    }
    Ok(())
}

// ------------------------------------------------------------------ sharing

#[derive(Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct Share {
    /// a user id, or "*" for everyone
    user_id: String,
    role: String,
}

fn shares_json(st: &AppState, rows: Vec<(String, String)>) -> Value {
    json!(rows
        .into_iter()
        .map(|(u, r)| {
            let email = if u == "*" { "Everyone".to_string() } else { st.db.user_by_id(&u).ok().flatten().map(|x| x.email).unwrap_or_else(|| "(deleted user)".into()) };
            json!({ "userId": u, "email": email, "role": r })
        })
        .collect::<Vec<_>>())
}

async fn get_wf_shares(State(st): State<S>, auth: AuthUser, Path(id): Path<String>) -> R<Json<Value>> {
    let my = need_wf(&st, &auth, &id, "viewer")?;
    Ok(Json(json!({ "myRole": my, "shares": shares_json(&st, st.db.list_shares("workflow_shares", "workflow_id", &id)?) })))
}

async fn put_wf_shares(State(st): State<S>, auth: AuthUser, Path(id): Path<String>, Json(shares): Json<Vec<Share>>) -> R<Json<Value>> {
    need_wf(&st, &auth, &id, "owner")?;
    validate_shares(&st, &shares, &["owner", "editor", "viewer"])?;
    if !shares.iter().any(|s| s.role == "owner" && s.user_id != "*") {
        return Err(bad("a workflow needs at least one owner"));
    }
    let rows: Vec<(String, String)> = shares.iter().map(|s| (s.user_id.clone(), s.role.clone())).collect();
    st.db.set_shares("workflow_shares", "workflow_id", &id, &rows)?;
    st.audit(&auth.user.email, "workflow.share", &id, &rows.iter().map(|(u, r)| format!("{u}={r}")).collect::<Vec<_>>().join(" "), auth.ip.as_deref());
    Ok(Json(json!({ "ok": true })))
}

async fn get_cred_shares(State(st): State<S>, auth: AuthUser, Path(id): Path<String>) -> R<Json<Value>> {
    let my = cred_role(&st, &auth, &id)?.ok_or_else(not_found)?;
    Ok(Json(json!({ "myRole": my, "shares": shares_json(&st, st.db.list_shares("credential_shares", "credential_id", &id)?) })))
}

async fn put_cred_shares(State(st): State<S>, auth: AuthUser, Path(id): Path<String>, Json(shares): Json<Vec<Share>>) -> R<Json<Value>> {
    if cred_role(&st, &auth, &id)?.as_deref() != Some("owner") {
        return Err(ApiError(StatusCode::FORBIDDEN, "only the credential's owner can share it".into()));
    }
    validate_shares(&st, &shares, &["owner", "user"])?;
    if !shares.iter().any(|s| s.role == "owner" && s.user_id != "*") {
        return Err(bad("a credential needs at least one owner"));
    }
    let rows: Vec<(String, String)> = shares.iter().map(|s| (s.user_id.clone(), s.role.clone())).collect();
    st.db.set_shares("credential_shares", "credential_id", &id, &rows)?;
    st.audit(&auth.user.email, "credential.share", &id, &rows.iter().map(|(u, r)| format!("{u}={r}")).collect::<Vec<_>>().join(" "), auth.ip.as_deref());
    Ok(Json(json!({ "ok": true })))
}

fn validate_shares(st: &AppState, shares: &[Share], roles: &[&str]) -> R<()> {
    for s in shares {
        if !roles.contains(&s.role.as_str()) {
            return Err(bad(format!("role must be one of {}", roles.join(", "))));
        }
        if s.user_id != "*" && st.db.user_by_id(&s.user_id)?.is_none() {
            return Err(bad("unknown user"));
        }
        if s.user_id == "*" && s.role == "owner" {
            return Err(bad("everyone can't be an owner"));
        }
    }
    Ok(())
}

/// Who can be picked in share dialogs (any signed-in user).
async fn user_directory(State(st): State<S>, _auth: AuthUser) -> R<Json<Value>> {
    Ok(Json(json!(st.db.list_users()?.into_iter().filter(|u| !u.disabled).map(|u| json!({ "id": u.id, "email": u.email })).collect::<Vec<_>>())))
}

// ------------------------------------------------------------------ outbound policy, audit export

async fn get_outbound(State(st): State<S>, _auth: AuthUser) -> R<Json<Value>> {
    Ok(Json(json!(outbound::Policy::load(&st))))
}

async fn put_outbound(State(st): State<S>, auth: AuthUser, Json(mut p): Json<outbound::Policy>) -> R<Json<Value>> {
    auth.require_admin()?;
    p.hosts.retain(|h| h.note != "N8R_OUTBOUND_ALLOWLIST");
    for h in p.hosts.iter_mut() {
        h.pattern = h.pattern.trim().to_lowercase();
    }
    p.validate().map_err(|e| bad(e.to_string()))?;
    st.db.set_setting("outbound", &serde_json::to_string(&p).map_err(anyhow::Error::from)?)?;
    st.audit(
        &auth.user.email,
        "outbound.update",
        "outbound",
        &format!("mode={} hosts={} phi_hosts={}", p.mode, p.hosts.len(), p.hosts.iter().filter(|h| h.phi).count()),
        auth.ip.as_deref(),
    );
    Ok(Json(json!(outbound::Policy::load(&st))))
}

async fn verify_audit(State(st): State<S>, auth: AuthUser) -> R<Json<Value>> {
    auth.require_admin()?;
    let (n, broken) = st.db.verify_audit()?;
    st.audit(&auth.user.email, "audit.verify", "audit_log", &format!("rows={n} ok={}", broken.is_none()), auth.ip.as_deref());
    Ok(Json(json!({ "ok": broken.is_none(), "rows": n, "brokenAt": broken })))
}

#[derive(Deserialize)]
struct ExportQuery {
    format: Option<String>,
    from: Option<String>,
    to: Option<String>,
}

async fn export_audit(State(st): State<S>, auth: AuthUser, Query(q): Query<ExportQuery>) -> R<Response> {
    auth.require_admin()?;
    let from = q.from.unwrap_or_else(|| "0000".into());
    let to = q.to.map(|t| format!("{t}\u{10FFFF}")).unwrap_or_else(|| "9999".into());
    let rows = st.db.audit_range(&from, &to)?;
    let csv = q.format.as_deref() != Some("json");
    st.audit(&auth.user.email, "audit.export", "audit_log", &format!("rows={} format={}", rows.len(), if csv { "csv" } else { "json" }), auth.ip.as_deref());
    let stamp = chrono::Utc::now().format("%Y%m%d-%H%M%S");
    if !csv {
        let body = serde_json::to_string_pretty(&rows).map_err(anyhow::Error::from)?;
        return Ok(([(header::CONTENT_TYPE, "application/json".to_string()), (header::CONTENT_DISPOSITION, format!("attachment; filename=\"n8r-audit-{stamp}.json\""))], body).into_response());
    }
    let cell = |v: &Value| {
        let s = match v { Value::String(s) => s.clone(), Value::Null => String::new(), o => o.to_string() };
        // quote, and neutralise spreadsheet formulas
        let s = if s.starts_with(['=', '+', '-', '@']) { format!("'{s}") } else { s };
        format!("\"{}\"", s.replace('"', "\"\""))
    };
    let mut out = String::from("id,ts,actor,action,target,detail,ip,hash\r\n");
    for r in &rows {
        let line: Vec<String> = ["id", "ts", "actor", "action", "target", "detail", "ip", "hash"].iter().map(|k| cell(&r[*k])).collect();
        out.push_str(&line.join(","));
        out.push_str("\r\n");
    }
    Ok(([(header::CONTENT_TYPE, "text/csv; charset=utf-8".to_string()), (header::CONTENT_DISPOSITION, format!("attachment; filename=\"n8r-audit-{stamp}.csv\""))], out).into_response())
}

// ------------------------------------------------------------------ workflows

async fn list_workflows(State(st): State<S>, auth: AuthUser) -> R<Json<Value>> {
    let mut list = vec![];
    for w in st.db.list_workflows()? {
        let role = if auth.user.role == "admin" { Some("owner".to_string()) } else { st.db.workflow_role(&w.id, &auth.user.id)? };
        if let Some(role) = role {
            list.push(json!({"id": w.id, "name": w.name, "active": w.active, "nodeCount": w.nodes.len(), "createdAt": w.created_at,
                             "updatedAt": w.updated_at, "myRole": role, "containsPhi": w.settings.contains_phi}));
        }
    }
    Ok(Json(json!(list)))
}

async fn get_workflow(State(st): State<S>, auth: AuthUser, Path(id): Path<String>) -> R<Json<Value>> {
    let role = need_wf(&st, &auth, &id, "viewer")?;
    let wf = st.db.get_workflow(&id)?.ok_or_else(not_found)?;
    let mut v = json!(wf);
    v["myRole"] = json!(role);
    Ok(Json(v))
}

/// Validation required before a workflow can be active.
fn validate_activation(st: &AppState, wf: &Workflow) -> R<()> {
    let triggers: Vec<_> = wf.nodes.iter().filter(|n| !n.disabled && matches!(n.node_type.as_str(), "webhook" | "schedule" | "emailTrigger" | "hl7Trigger" | "postgresTrigger")).collect();
    if triggers.is_empty() {
        return Err(bad("an active workflow needs an enabled Webhook, Schedule, Email, HL7 or Postgres trigger"));
    }
    let others = st.db.list_workflows()?;
    for n in triggers {
        let p = |k: &str| n.parameters.get(k).and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
        if n.node_type == "hl7Trigger" {
            let port = n.parameters.get("port").and_then(|v| v.as_f64().or_else(|| v.as_str().and_then(|s| s.parse().ok()))).unwrap_or(2575.0);
            if !(1.0..=65535.0).contains(&port) || port.fract() != 0.0 {
                return Err(bad(format!("'{}': invalid port", n.name)));
            }
            let addr = p("bindAddress");
            if !addr.is_empty() && addr.parse::<std::net::IpAddr>().is_err() {
                return Err(bad(format!("'{}': listen address must be an IP address", n.name)));
            }
            for o in others.iter().filter(|o| o.active && o.id != wf.id) {
                if o.nodes.iter().any(|on| on.node_type == "hl7Trigger" && !on.disabled && on.parameters.get("port").and_then(|v| v.as_f64().or_else(|| v.as_str().and_then(|s| s.parse().ok()))).unwrap_or(2575.0) == port) {
                    return Err(bad(format!("port {port} is already used by active workflow '{}'", o.name)));
                }
            }
        } else if n.node_type == "postgresTrigger" {
            let cfg = crate::postgres::TriggerConfig::from_params(&n.parameters);
            if cfg.cred_id.is_empty() {
                return Err(bad(format!("'{}': choose a PostgreSQL credential", n.name)));
            }
            match cfg.mode.as_str() {
                "channel" if cfg.channel.is_empty() => return Err(bad(format!("'{}': enter the channel to listen on", n.name))),
                "rowChanges" | "poll" if cfg.table.is_empty() => return Err(bad(format!("'{}': choose a table", n.name))),
                "poll" if cfg.cursor.is_empty() => return Err(bad(format!("'{}': choose the column that increases with each new row", n.name))),
                "rowChanges" | "poll" | "channel" => {}
                other => return Err(bad(format!("'{}': unknown mode '{other}'", n.name))),
            }
        } else if n.node_type == "emailTrigger" {
            if p("credentialId").is_empty() {
                return Err(bad(format!("'{}': choose an IMAP credential", n.name)));
            }
        } else if n.node_type == "schedule" {
            let expr = nodes::normalize_cron(&p("cron"));
            expr.parse::<cron::Schedule>().map_err(|e| bad(format!("'{}': invalid cron expression: {e}", n.name)))?;
        } else {
            let path = p("path").trim_matches('/').to_string();
            if path.is_empty() || !path.chars().all(|c| c.is_ascii_alphanumeric() || "-_/".contains(c)) {
                return Err(bad(format!("'{}': webhook path must be non-empty and use only letters, digits, - _ /", n.name)));
            }
            let auth = n.parameters.get("authentication").and_then(|v| v.as_str()).unwrap_or("headerAuth");
            if auth == "headerAuth" && p("credentialId").is_empty() {
                return Err(bad(format!("'{}': select a Header Auth credential (or set authentication to none)", n.name)));
            }
            for o in others.iter().filter(|o| o.active && o.id != wf.id) {
                if o.nodes.iter().any(|on| on.node_type == "webhook" && !on.disabled
                    && on.parameters.get("path").and_then(|v| v.as_str()).map(|s| s.trim().trim_matches('/')) == Some(path.as_str()))
                {
                    return Err(bad(format!("webhook path '{path}' is already used by active workflow '{}'", o.name)));
                }
            }
        }
    }
    Ok(())
}

/// The error workflow must exist, have an Error Trigger and not be the workflow itself.
fn validate_settings(st: &AppState, wf: &Workflow) -> R<()> {
    let ew = wf.settings.error_workflow.trim();
    if ew.is_empty() {
        return Ok(());
    }
    if ew == wf.id {
        return Err(bad("a workflow can't be its own error workflow"));
    }
    let target = st.db.get_workflow(ew)?.ok_or_else(|| bad("the error workflow doesn't exist"))?;
    if !target.nodes.iter().any(|n| n.node_type == "errorTrigger") {
        return Err(bad(format!("'{}' has no Error Trigger node", target.name)));
    }
    Ok(())
}

async fn create_workflow(State(st): State<S>, auth: AuthUser, Json(mut wf): Json<Workflow>) -> R<Json<Workflow>> {
    if auth.user.role != "admin" {
        wf.settings.verified_no_phi = false; // only admins can vouch for that
    }
    wf.id = String::new();
    wf.active = false;
    wf.created_at = String::new();
    wf.validate().map_err(bad)?;
    validate_settings(&st, &wf)?;
    check_new_credentials(&st, &auth, &wf, None)?;
    st.db.save_workflow(&mut wf)?;
    st.db.set_shares("workflow_shares", "workflow_id", &wf.id, &[(auth.user.id.clone(), "owner".into())])?;
    st.db.add_version(&wf, &auth.user.email, "created")?;
    st.audit(&auth.user.email, "workflow.create", &wf.id, &wf.name, auth.ip.as_deref());
    Ok(Json(wf))
}

/// Imports workflows: n8r's own export, or n8n exports (one workflow, an array,
/// `{data: [...]}` from n8n's API, or nodes copied from the n8n editor). n8n
/// workflows are translated; the response lists what needs attention.
async fn import_workflows(State(st): State<S>, auth: AuthUser, Json(body): Json<Value>) -> R<Json<Value>> {
    let mut results = vec![];
    if !crate::n8n::looks_like_n8n(&body) {
        let list = crate::n8n::workflows_in(&body);
        for w in list {
            let mut wf: Workflow = serde_json::from_value(w).map_err(|e| bad(format!("not an n8r or n8n workflow: {e}")))?;
            if auth.user.role != "admin" {
                wf.settings.verified_no_phi = false;
            }
            wf.id = String::new();
            wf.active = false;
            wf.created_at = String::new();
            wf.validate().map_err(bad)?;
            check_new_credentials(&st, &auth, &wf, None)?;
            st.db.save_workflow(&mut wf)?;
            st.db.set_shares("workflow_shares", "workflow_id", &wf.id, &[(auth.user.id.clone(), "owner".into())])?;
            st.db.add_version(&wf, &auth.user.email, "imported")?;
            st.audit(&auth.user.email, "workflow.import", &wf.id, &wf.name, auth.ip.as_deref());
            results.push(json!({ "id": wf.id, "name": wf.name, "source": "n8r", "warnings": [], "unsupported": [] }));
        }
        return Ok(Json(json!({ "imported": results })));
    }
    // credentials this user may use, for matching by name
    let creds: Vec<crate::n8n::CredRef> = st
        .db
        .list_credentials()?
        .into_iter()
        .filter(|c| cred_role(&st, &auth, c["id"].as_str().unwrap_or("")).ok().flatten().is_some())
        .map(|c| crate::n8n::CredRef { id: c["id"].as_str().unwrap_or("").into(), name: c["name"].as_str().unwrap_or("").into(), ctype: c["type"].as_str().unwrap_or("").into() })
        .collect();
    let sources = crate::n8n::workflows_in(&body);
    if sources.len() > 200 {
        return Err(bad("more than 200 workflows in one import"));
    }
    let mut converted = vec![];
    for (i, w) in sources.iter().enumerate() {
        let mut c = crate::n8n::convert(w, &creds).map_err(|e| bad(format!("workflow {}: {e:#}", i + 1)))?;
        if w["name"].as_str().is_none_or(|n| n.trim().is_empty()) && sources.len() == 1 {
            c.workflow.name = "Pasted from n8n".into();
        }
        c.workflow.validate().map_err(|e| bad(format!("'{}': {e}", c.workflow.name)))?;
        converted.push(c);
    }
    // create first, then link Execute Workflow / tool / error-workflow references
    let mut id_map = std::collections::HashMap::new();
    for c in converted.iter_mut() {
        let refs_later = c.workflow.clone();
        c.workflow.settings.error_workflow = String::new();
        for n in c.workflow.nodes.iter_mut() {
            if n.parameters.get("workflowId").and_then(|v| v.as_str()).is_some_and(|r| r.starts_with("n8n:")) {
                n.parameters.insert("workflowId".into(), json!(""));
            }
        }
        st.db.save_workflow(&mut c.workflow)?;
        let new_id = c.workflow.id.clone();
        c.workflow = Workflow { id: new_id.clone(), created_at: c.workflow.created_at.clone(), updated_at: c.workflow.updated_at.clone(), ..refs_later };
        st.db.set_shares("workflow_shares", "workflow_id", &new_id, &[(auth.user.id.clone(), "owner".into())])?;
        if let Some(old) = &c.n8n_id {
            id_map.insert(old.clone(), new_id);
        }
    }
    let existing: Vec<(String, String)> = st
        .db
        .list_workflows()?
        .into_iter()
        .filter(|w| need_wf(&st, &auth, &w.id, "viewer").is_ok())
        .map(|w| (w.id, w.name))
        .collect();
    for c in converted.iter_mut() {
        let more = crate::n8n::link_workflows(&mut c.workflow, &id_map, &existing);
        c.warnings.extend(more);
        // a linked error workflow must start with an Error Trigger
        if validate_settings(&st, &c.workflow).is_err() {
            c.warnings.push("the error workflow couldn't be linked (it needs an Error Trigger) — choose one in the workflow panel".into());
            c.workflow.settings.error_workflow = String::new();
        }
        check_new_credentials(&st, &auth, &c.workflow, None)?;
        st.db.save_workflow(&mut c.workflow)?;
        st.db.add_version(&c.workflow, &auth.user.email, "imported from n8n")?;
        st.audit(&auth.user.email, "workflow.import", &c.workflow.id, &format!("{} (from n8n, {} placeholder node(s))", c.workflow.name, c.unsupported.len()), auth.ip.as_deref());
        results.push(json!({ "id": c.workflow.id, "name": c.workflow.name, "source": "n8n", "nodes": c.workflow.nodes.len(),
                             "warnings": c.warnings, "unsupported": c.unsupported }));
    }
    Ok(Json(json!({ "imported": results })))
}

async fn update_workflow(State(st): State<S>, auth: AuthUser, Path(id): Path<String>, Json(mut wf): Json<Workflow>) -> R<Json<Workflow>> {
    need_wf(&st, &auth, &id, "editor")?;
    let existing = st.db.get_workflow(&id)?.ok_or_else(not_found)?;
    check_new_credentials(&st, &auth, &wf, Some(&existing))?;
    wf.id = id;
    wf.created_at = existing.created_at.clone();
    wf.active = existing.active;
    wf.validate().map_err(bad)?;
    validate_settings(&st, &wf)?;
    if existing.settings.contains_phi != wf.settings.contains_phi {
        st.audit(&auth.user.email, "workflow.phi_tag", &wf.id, if wf.settings.contains_phi { "tagged as containing PHI" } else { "PHI tag removed" }, auth.ip.as_deref());
    }
    if existing.settings.verified_no_phi != wf.settings.verified_no_phi {
        if auth.user.role != "admin" {
            return Err(ApiError(StatusCode::FORBIDDEN, "only an admin can mark a workflow as verified free of PHI".into()));
        }
        st.audit(&auth.user.email, "workflow.no_phi_verified", &wf.id, if wf.settings.verified_no_phi { "marked as verified free of PHI (cloud AI allowed)" } else { "no-PHI verification removed" }, auth.ip.as_deref());
    }
    if wf.active {
        validate_activation(&st, &wf)?;
    }
    st.db.save_workflow(&mut wf)?;
    let v = st.db.add_version(&wf, &auth.user.email, "")?;
    scheduler::sync(st.clone(), &wf);
    st.audit(&auth.user.email, "workflow.update", &wf.id, &format!("{} ({} nodes) v{v}", wf.name, wf.nodes.len()), auth.ip.as_deref());
    Ok(Json(wf))
}

async fn delete_workflow(State(st): State<S>, auth: AuthUser, Path(id): Path<String>) -> R<Json<Value>> {
    need_wf(&st, &auth, &id, "owner")?;
    if !st.db.delete_workflow(&id)? {
        return Err(not_found());
    }
    scheduler::remove(&st, &id);
    st.db.delete_pins_for(&id)?;
    st.db.delete_versions_for(&id)?;
    st.db.delete_shares_for("workflow_shares", "workflow_id", &id)?;
    st.audit(&auth.user.email, "workflow.delete", &id, "", auth.ip.as_deref());
    Ok(Json(json!({"ok": true})))
}

#[derive(Deserialize)]
struct ActivateReq {
    active: bool,
}

async fn activate_workflow(State(st): State<S>, auth: AuthUser, Path(id): Path<String>, Json(a): Json<ActivateReq>) -> R<Json<Workflow>> {
    need_wf(&st, &auth, &id, "editor")?;
    let mut wf = st.db.get_workflow(&id)?.ok_or_else(not_found)?;
    if a.active {
        validate_activation(&st, &wf)?;
    }
    wf.active = a.active;
    st.db.save_workflow(&mut wf)?;
    scheduler::sync(st.clone(), &wf);
    st.audit(&auth.user.email, if a.active { "workflow.activate" } else { "workflow.deactivate" }, &id, &wf.name, auth.ip.as_deref());
    Ok(Json(wf))
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct RunReq {
    /// Optional unsaved version of the workflow from the editor.
    workflow: Option<Workflow>,
    start_node: Option<String>,
}

async fn run_workflow(State(st): State<S>, auth: AuthUser, Path(id): Path<String>, body: Option<Json<RunReq>>) -> R<Json<Value>> {
    need_wf(&st, &auth, &id, "editor")?;
    let saved = st.db.get_workflow(&id)?.ok_or_else(not_found)?;
    let req = body.map(|b| b.0).unwrap_or_default();
    let mut wf = req.workflow.unwrap_or(saved.clone());
    check_new_credentials(&st, &auth, &wf, Some(&saved))?;
    // the no-PHI verification comes from the saved workflow, never from the editor's draft
    wf.settings.verified_no_phi = saved.settings.verified_no_phi;
    wf.id = saved.id;
    wf.validate().map_err(bad)?;
    let pins = engine::load_pins(&st, &wf.id);
    let run = RunRequest { workflow: wf, mode: "manual".into(), start_node: req.start_node, trigger_items: None, depth: 0, pins, resume: None, persist_waits: false };
    let actor = format!("{} ({})", auth.user.email, auth.ip.unwrap_or_default());
    let res = engine::run_and_record(&st, run, &actor).await;
    Ok(Json(json!(res)))
}

// ------------------------------------------------------------------ versions

async fn list_versions(State(st): State<S>, auth: AuthUser, Path(id): Path<String>) -> R<Json<Value>> {
    need_wf(&st, &auth, &id, "viewer")?;
    let wf = st.db.get_workflow(&id)?.ok_or_else(not_found)?;
    let mut list = st.db.list_versions(&id)?;
    if list.is_empty() {
        // Workflows saved before version history existed: start the history now.
        st.db.add_version(&wf, "system", "first recorded version")?;
        list = st.db.list_versions(&id)?;
    }
    Ok(Json(json!(list)))
}

async fn get_version(State(st): State<S>, auth: AuthUser, Path((id, version)): Path<(String, i64)>) -> R<Json<Value>> {
    need_wf(&st, &auth, &id, "viewer")?;
    Ok(Json(st.db.get_version(&id, version)?.ok_or_else(not_found)?))
}

async fn restore_version(State(st): State<S>, auth: AuthUser, Path((id, version)): Path<(String, i64)>) -> R<Json<Workflow>> {
    need_wf(&st, &auth, &id, "editor")?;
    let mut wf = st.db.get_workflow(&id)?.ok_or_else(not_found)?;
    let v = st.db.get_version(&id, version)?.ok_or_else(not_found)?;
    wf.name = v["name"].as_str().unwrap_or(&wf.name).to_string();
    wf.nodes = serde_json::from_value(v["nodes"].clone()).map_err(anyhow::Error::from)?;
    wf.connections = serde_json::from_value(v["connections"].clone()).map_err(anyhow::Error::from)?;
    let verified = wf.settings.verified_no_phi;
    wf.settings = serde_json::from_value(v["settings"].clone()).unwrap_or_default();
    if auth.user.role != "admin" {
        wf.settings.verified_no_phi = verified;
    }
    wf.validate().map_err(bad)?;
    if wf.active {
        validate_activation(&st, &wf)?;
    }
    st.db.save_workflow(&mut wf)?;
    let nv = st.db.add_version(&wf, &auth.user.email, &format!("restored from v{version}"))?;
    scheduler::sync(st.clone(), &wf);
    st.audit(&auth.user.email, "workflow.restore", &id, &format!("v{version} -> v{nv}"), auth.ip.as_deref());
    Ok(Json(wf))
}

// ------------------------------------------------------------------ monitoring

#[derive(Deserialize)]
struct StatsQuery {
    hours: Option<i64>,
}

async fn stats(State(st): State<S>, _auth: AuthUser, Query(q): Query<StatsQuery>) -> R<Json<Value>> {
    let hours = q.hours.unwrap_or(24).clamp(1, 24 * 90);
    let since = (chrono::Utc::now() - chrono::Duration::hours(hours)).to_rfc3339();
    let mut v = st.db.stats(&since)?;
    if let Some(visible) = visible_workflows(&st, &_auth)? {
        for key in ["topFailing", "slowestNodes"] {
            if let Some(a) = v[key].as_array_mut() {
                a.retain(|x| x["workflowId"].as_str().map(|w| visible.contains(w)).unwrap_or(false));
            }
        }
    }
    let wfs = st.db.list_workflows()?;
    v["hours"] = json!(hours);
    v["workflows"] = json!({ "total": wfs.len(), "active": wfs.iter().filter(|w| w.active).count() });
    let mut upcoming = scheduler::upcoming(&st, 50);
    if let Some(visible) = visible_workflows(&st, &_auth)? {
        upcoming.retain(|x| x["workflowId"].as_str().map(|w| visible.contains(w)).unwrap_or(false));
    }
    upcoming.truncate(10);
    v["upcoming"] = json!(upcoming);
    v["queue"] = st.db.queue_stats().unwrap_or(Value::Null);
    Ok(Json(v))
}

/// Prometheus scrape endpoint. Off unless N8R_METRICS_TOKEN is set; requires `Authorization: Bearer <token>`.
async fn metrics(State(st): State<S>, headers: HeaderMap) -> Response {
    let Some(expected) = st.config.metrics_token.as_deref() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let got = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer ")).unwrap_or("");
    if !crypto::constant_time_eq(expected.as_bytes(), got.trim().as_bytes()) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let wfs = st.db.list_workflows().unwrap_or_default();
    let running = st.db.count_running().unwrap_or(0);
    let q = st.db.queue_stats().unwrap_or(Value::Null);
    let body = st.metrics.render(&[
        ("n8r_workflows_total", "Saved workflows.", wfs.len() as f64),
        ("n8r_workflows_active", "Active workflows.", wfs.iter().filter(|w| w.active).count() as f64),
        ("n8r_executions_running", "Executions in progress.", running as f64),
        ("n8r_execution_slots_free", "Free execution slots (N8R_MAX_CONCURRENT).", st.exec_limit.available_permits() as f64),
        ("n8r_jobs_queued", "Jobs waiting for a worker.", q["queued"].as_f64().unwrap_or(0.0)),
        ("n8r_jobs_waiting", "Executions paused at a Wait node.", q["waiting"].as_f64().unwrap_or(0.0)),
        ("n8r_workers", "Worker processes seen in the last minute.", q["workers"].as_array().map(|a| a.len()).unwrap_or(0) as f64),
    ]);
    ([(header::CONTENT_TYPE, "text/plain; version=0.0.4")], body).into_response()
}

// ------------------------------------------------------------------ pinned data

async fn list_pins(State(st): State<S>, auth: AuthUser, Path(id): Path<String>) -> R<Json<Value>> {
    need_wf(&st, &auth, &id, "viewer")?;
    st.db.get_workflow(&id)?.ok_or_else(not_found)?;
    Ok(Json(json!(engine::load_pins(&st, &id))))
}

#[derive(Deserialize)]
struct PinReq {
    items: Vec<Value>,
}

async fn set_pin(State(st): State<S>, auth: AuthUser, Path((id, node_id)): Path<(String, String)>, Json(p): Json<PinReq>) -> R<Json<Value>> {
    need_wf(&st, &auth, &id, "editor")?;
    st.db.get_workflow(&id)?.ok_or_else(not_found)?;
    if node_id.is_empty() || node_id.len() > 100 {
        return Err(bad("bad node id"));
    }
    let items: Vec<Value> = p.items.into_iter().map(|v| if v.is_object() { v } else { json!({ "value": v }) }).collect();
    let text = serde_json::to_string(&items).map_err(anyhow::Error::from)?;
    if text.len() > 1_000_000 {
        return Err(bad("pinned data is limited to 1 MB"));
    }
    st.db.set_pin(&id, &node_id, &st.vault.seal(&engine::pin_aad(&id, &node_id), &text)?)?;
    st.audit(&auth.user.email, "pin.set", &id, &format!("node={node_id} items={}", items.len()), auth.ip.as_deref());
    Ok(Json(json!({ "ok": true, "items": items.len() })))
}

async fn delete_pin(State(st): State<S>, auth: AuthUser, Path((id, node_id)): Path<(String, String)>) -> R<Json<Value>> {
    need_wf(&st, &auth, &id, "editor")?;
    st.db.delete_pin(&id, &node_id)?;
    st.audit(&auth.user.email, "pin.clear", &id, &format!("node={node_id}"), auth.ip.as_deref());
    Ok(Json(json!({ "ok": true })))
}

// ------------------------------------------------------------------ variables

fn valid_var_key(k: &str) -> bool {
    !k.is_empty() && k.len() <= 64 && k.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_') && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

async fn list_variables(State(st): State<S>, _auth: AuthUser) -> R<Json<Value>> {
    let mut out: Vec<Value> = st
        .db
        .list_variables()?
        .into_iter()
        .map(|(k, v, d, u)| json!({ "key": k, "value": v, "description": d, "updatedAt": u, "source": "stored" }))
        .collect();
    for (k, v) in std::env::vars() {
        if let Some(key) = k.strip_prefix("N8R_VAR_").filter(|k| !k.is_empty()) {
            out.retain(|x| x["key"] != key);
            out.push(json!({ "key": key, "value": v, "description": "set by environment variable", "source": "environment" }));
        }
    }
    Ok(Json(json!(out)))
}

#[derive(Deserialize)]
struct VarReq {
    value: String,
    #[serde(default)]
    description: String,
}

async fn set_variable(State(st): State<S>, auth: AuthUser, Path(key): Path<String>, Json(v): Json<VarReq>) -> R<Json<Value>> {
    auth.require_admin()?;
    if !valid_var_key(&key) {
        return Err(bad("keys use letters, digits and _ (and don't start with a digit)"));
    }
    if v.value.len() > 10_000 {
        return Err(bad("value too long"));
    }
    st.db.set_variable(&key, &v.value, v.description.trim())?;
    st.audit(&auth.user.email, "variable.set", &key, "", auth.ip.as_deref());
    Ok(Json(json!({ "ok": true })))
}

async fn delete_variable(State(st): State<S>, auth: AuthUser, Path(key): Path<String>) -> R<Json<Value>> {
    auth.require_admin()?;
    if !st.db.delete_variable(&key)? {
        return Err(not_found());
    }
    st.audit(&auth.user.email, "variable.delete", &key, "", auth.ip.as_deref());
    Ok(Json(json!({ "ok": true })))
}

// ------------------------------------------------------------------ executions

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ExecQuery {
    workflow_id: Option<String>,
    limit: Option<i64>,
}

async fn list_executions(State(st): State<S>, auth: AuthUser, Query(q): Query<ExecQuery>) -> R<Json<Value>> {
    let mut list = st.db.list_executions(q.workflow_id.as_deref(), q.limit.unwrap_or(100).clamp(1, 500))?;
    if let Some(visible) = visible_workflows(&st, &auth)? {
        list.retain(|e| e["workflowId"].as_str().map(|w| visible.contains(w)).unwrap_or(false));
    }
    Ok(Json(json!(list)))
}

async fn get_execution(State(st): State<S>, auth: AuthUser, Path(id): Path<String>) -> R<Json<Value>> {
    let (mut e, data) = st.db.get_execution(&id)?.ok_or_else(not_found)?;
    need_wf(&st, &auth, e["workflowId"].as_str().unwrap_or(""), "viewer")?;
    e["nodeRuns"] = match data {
        Some(sealed) => serde_json::from_str(&st.vault.open(&id, &sealed)?).map_err(anyhow::Error::from)?,
        None => Value::Null,
    };
    st.audit(&auth.user.email, "execution.view", &id, "", auth.ip.as_deref());
    Ok(Json(e))
}

async fn delete_execution(State(st): State<S>, auth: AuthUser, Path(id): Path<String>) -> R<Json<Value>> {
    let (e, _) = st.db.get_execution(&id)?.ok_or_else(not_found)?;
    need_wf(&st, &auth, e["workflowId"].as_str().unwrap_or(""), "editor")?;
    if !st.db.delete_execution(&id)? {
        return Err(not_found());
    }
    st.audit(&auth.user.email, "execution.delete", &id, "", auth.ip.as_deref());
    Ok(Json(json!({"ok": true})))
}

// ------------------------------------------------------------------ credentials

#[derive(Deserialize)]
struct CredReq {
    name: String,
    #[serde(rename = "type")]
    ctype: String,
    data: Map<String, Value>,
}

fn store_credential(st: &AppState, id: &str, c: &CredReq) -> R<()> {
    let types = credential_type_list();
    let def = types.as_array().unwrap().iter().find(|t| t["type"] == c.ctype.as_str()).ok_or_else(|| bad("unknown credential type"))?;
    if c.name.trim().is_empty() {
        return Err(bad("name is required"));
    }
    // keep only declared fields
    let mut data = Map::new();
    for f in def["fields"].as_array().unwrap() {
        let k = f["name"].as_str().unwrap();
        data.insert(k.into(), c.data.get(k).cloned().unwrap_or(Value::String(String::new())));
    }
    let plain = serde_json::to_vec(&data).map_err(anyhow::Error::from)?;
    let (nonce, ct) = st.vault.encrypt(id, &plain)?;
    st.db.insert_credential(id, c.name.trim(), &c.ctype, &nonce, &ct)?;
    Ok(())
}

async fn list_credentials(State(st): State<S>, auth: AuthUser) -> R<Json<Value>> {
    let mut out = vec![];
    for mut c in st.db.list_credentials()? {
        if let Some(role) = cred_role(&st, &auth, c["id"].as_str().unwrap_or(""))? {
            c["myRole"] = json!(role);
            out.push(c);
        }
    }
    Ok(Json(json!(out)))
}

/// Tables and columns behind a PostgreSQL credential, for the node editor's pickers.
/// Names only — never row data.
async fn postgres_schema(State(st): State<S>, auth: AuthUser, Path(id): Path<String>) -> R<Json<Value>> {
    if cred_role(&st, &auth, &id)?.is_none() {
        return Err(ApiError(StatusCode::FORBIDDEN, "you don't have access to this credential".into()));
    }
    let (ctype, cred) = st.load_credential(&id)?;
    if ctype != "postgres" {
        return Err(ApiError(StatusCode::BAD_REQUEST, "not a PostgreSQL credential".into()));
    }
    // PHI = false: only metadata leaves the database here, but the host still has to be allowed.
    let client = crate::postgres::connect(&st, &cred, false).await.map_err(|e| ApiError(StatusCode::BAD_GATEWAY, format!("{e:#}")))?;
    let schema = crate::postgres::describe_schema(&client).await.map_err(|e| ApiError(StatusCode::BAD_GATEWAY, format!("{e:#}")))?;
    Ok(Json(schema))
}

async fn create_credential(State(st): State<S>, auth: AuthUser, Json(c): Json<CredReq>) -> R<Json<Value>> {
    let id = uuid::Uuid::new_v4().to_string();
    store_credential(&st, &id, &c)?;
    st.db.set_shares("credential_shares", "credential_id", &id, &[(auth.user.id.clone(), "owner".into())])?;
    st.audit(&auth.user.email, "credential.create", &id, &format!("{} type={}", c.name, c.ctype), auth.ip.as_deref());
    Ok(Json(json!({"id": id, "name": c.name, "type": c.ctype})))
}

async fn update_credential(State(st): State<S>, auth: AuthUser, Path(id): Path<String>, Json(c): Json<CredReq>) -> R<Json<Value>> {
    st.db.get_credential_raw(&id)?.ok_or_else(not_found)?;
    if cred_role(&st, &auth, &id)?.as_deref() != Some("owner") {
        return Err(ApiError(StatusCode::FORBIDDEN, "only the credential's owner can change it".into()));
    }
    store_credential(&st, &id, &c)?;
    st.audit(&auth.user.email, "credential.update", &id, &c.name, auth.ip.as_deref());
    Ok(Json(json!({"id": id, "name": c.name, "type": c.ctype})))
}

async fn delete_credential(State(st): State<S>, auth: AuthUser, Path(id): Path<String>) -> R<Json<Value>> {
    if cred_role(&st, &auth, &id)?.as_deref() != Some("owner") {
        return Err(ApiError(StatusCode::FORBIDDEN, "only the credential's owner can delete it".into()));
    }
    st.db.delete_shares_for("credential_shares", "credential_id", &id)?;
    if !st.db.delete_credential(&id)? {
        return Err(not_found());
    }
    st.audit(&auth.user.email, "credential.delete", &id, "", auth.ip.as_deref());
    Ok(Json(json!({"ok": true})))
}

// ------------------------------------------------------------------ copilot

fn copilot_info(st: &AppState) -> Value {
    let s = copilot::Settings::load(st);
    let key = copilot::api_key(st);
    let label = copilot::Backend::from_settings(st, &s).map(|b| b.label()).unwrap_or_else(|e| {
        if s.backend == "off" { "off".into() } else { format!("not ready: {e}") }
    });
    json!({
        "settings": s,
        "enabled": s.backend != "off",
        "label": label,
        "speech": !s.whisper_url.trim().is_empty(),
        "hasKey": key.is_some(),
        "keySource": key.map(|k| k.1),
    })
}

async fn copilot_settings(State(st): State<S>, _auth: AuthUser) -> R<Json<Value>> {
    Ok(Json(copilot_info(&st)))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CopilotSettingsReq {
    settings: copilot::Settings,
    /// New API key (stored encrypted). Empty/absent keeps the current one.
    api_key: Option<String>,
    #[serde(default)]
    clear_key: bool,
}

async fn update_copilot_settings(State(st): State<S>, auth: AuthUser, Json(r): Json<CopilotSettingsReq>) -> R<Json<Value>> {
    auth.require_admin()?;
    r.settings.validate().map_err(|e| bad(e.to_string()))?;
    let before = copilot::Settings::load(&st);
    r.settings.save(&st)?;
    let mut detail = format!(
        "backend={} model={} share_data={} voice_input={}",
        r.settings.backend,
        if r.settings.backend == "openai" { &r.settings.api_model } else { &r.settings.ollama_model },
        r.settings.share_data,
        r.settings.voice_input
    );
    if r.clear_key {
        copilot::set_api_key(&st, None)?;
        detail.push_str(" api_key=cleared");
    } else if let Some(k) = r.api_key.as_deref().filter(|k| !k.trim().is_empty()) {
        copilot::set_api_key(&st, Some(k))?;
        detail.push_str(" api_key=updated");
    }
    if before.phi_route != r.settings.phi_route || before.cloud_baa != r.settings.cloud_baa || before.phi_by_default != r.settings.phi_by_default {
        detail.push_str(&format!(" phi_route={} cloud_baa={} phi_by_default={}", r.settings.phi_route, r.settings.cloud_baa, r.settings.phi_by_default));
    }
    if before.share_data != r.settings.share_data {
        detail.push_str(if r.settings.share_data { " (data sharing ENABLED)" } else { " (data sharing disabled)" });
    }
    st.audit(&auth.user.email, "copilot.settings.update", "copilot", &detail, auth.ip.as_deref());
    Ok(Json(copilot_info(&st)))
}

async fn test_copilot(State(st): State<S>, auth: AuthUser) -> R<Json<Value>> {
    auth.require_admin()?;
    let s = copilot::Settings::load(&st);
    Ok(Json(match copilot::test_connection(&st, &s).await {
        Ok(m) => json!({ "ok": true, "message": m }),
        Err(e) => json!({ "ok": false, "message": format!("{e:#}") }),
    }))
}

/// Speech to text through the configured local Whisper server. Body: WAV audio.
async fn transcribe(State(st): State<S>, auth: AuthUser, body: axum::body::Bytes) -> R<Json<Value>> {
    if body.len() < 44 || &body[..4] != b"RIFF" {
        return Err(bad("send a WAV recording"));
    }
    let secs = (body.len() as f64 - 44.0) / 32000.0; // 16 kHz mono 16-bit
    let text = crate::ai::transcribe(&st, body.to_vec()).await.map_err(|e| bad(format!("{e:#}")))?;
    // never log what was said (it may contain patient details) — only that it happened
    st.audit(&auth.user.email, "copilot.transcribe", "speech", &format!("{secs:.1}s audio"), auth.ip.as_deref());
    Ok(Json(json!({ "text": text })))
}

async fn list_templates(_auth: AuthUser) -> Json<Value> {
    Json(json!(crate::ai::template_list()))
}

async fn use_template(State(st): State<S>, auth: AuthUser, Path(id): Path<String>) -> R<Json<Workflow>> {
    let mut wf = crate::ai::instantiate(&id).map_err(|e| bad(e.to_string()))?;
    wf.validate().map_err(bad)?;
    st.db.save_workflow(&mut wf)?;
    st.db.set_shares("workflow_shares", "workflow_id", &wf.id, &[(auth.user.id.clone(), "owner".into())])?;
    st.db.add_version(&wf, &auth.user.email, &format!("from template {id}"))?;
    st.audit(&auth.user.email, "workflow.create", &wf.id, &format!("{} (template {id})", wf.name), auth.ip.as_deref());
    Ok(Json(wf))
}

/// Streams Copilot events as newline-delimited JSON until the request is done.
async fn copilot_chat(State(st): State<S>, auth: AuthUser, Json(req): Json<copilot::ChatRequest>) -> R<Response> {
    need_wf(&st, &auth, &req.workflow_id, "editor")?;
    if req.message.trim().is_empty() {
        return Err(bad("message is empty"));
    }
    if req.message.chars().count() > 8000 {
        return Err(bad("message is too long (8000 characters max)"));
    }
    if copilot::Settings::load(&st).backend == "off" {
        return Err(bad("The Copilot is turned off. An admin can turn it on in Settings → AI Copilot."));
    }
    let (tx, rx) = tokio::sync::mpsc::channel::<Value>(64);
    let actor = copilot::Actor { email: auth.user.email.clone(), ip: auth.ip.clone(), user_id: auth.user.id.clone(), admin: auth.user.role == "admin" };
    tokio::spawn(copilot::run(st.clone(), actor, req, tx));
    let stream = futures::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|v| (Ok::<_, std::convert::Infallible>(axum::body::Bytes::from(format!("{v}\n"))), rx))
    });
    Ok((
        [(header::CONTENT_TYPE, "application/x-ndjson"), (header::CACHE_CONTROL, "no-store"), (header::HeaderName::from_static("x-accel-buffering"), "no")],
        axum::body::Body::from_stream(stream),
    )
        .into_response())
}

// ------------------------------------------------------------------ webhooks

const STRIP_HEADERS: &[&str] = &["authorization", "cookie", "proxy-authorization"];

/// Webhook body → (body, files). JSON is parsed; HTML-form posts become an object;
/// multipart uploads give text fields in `body` and files in `files.<field name>`
/// (a list when one field has several files).
async fn parse_webhook_body(ctype: &str, body: axum::body::Bytes) -> anyhow::Result<(Value, Map<String, Value>)> {
    let mut files = Map::new();
    let lower = ctype.to_ascii_lowercase();
    if lower.starts_with("multipart/form-data") {
        let boundary = multer::parse_boundary(ctype).map_err(|e| anyhow::anyhow!("bad multipart upload: {e}"))?;
        let stream = futures::stream::once(async move { Ok::<_, std::convert::Infallible>(body) });
        let mut mp = multer::Multipart::new(stream, boundary);
        let mut fields = Map::new();
        while let Some(field) = mp.next_field().await.map_err(|e| anyhow::anyhow!("bad multipart upload: {e}"))? {
            let name = field.name().unwrap_or("file").to_string();
            match field.file_name().map(String::from) {
                Some(fname) => {
                    let mime = field.content_type().map(|m| m.to_string());
                    let bytes = field.bytes().await.map_err(|e| anyhow::anyhow!("bad multipart upload: {e}"))?;
                    if bytes.len() > crate::files::max_bytes() {
                        anyhow::bail!("{fname} is larger than {} MB", crate::files::max_bytes() / 1024 / 1024);
                    }
                    let f = crate::files::file_value(&fname, mime.as_deref(), &bytes);
                    match files.get_mut(&name) {
                        Some(Value::Array(a)) => a.push(f),
                        Some(prev) => *prev = Value::Array(vec![prev.clone(), f]),
                        None => {
                            files.insert(name, f);
                        }
                    }
                }
                None => {
                    let text = field.text().await.unwrap_or_default();
                    fields.insert(name, Value::String(text));
                }
            }
        }
        return Ok((Value::Object(fields), files));
    }
    let text = String::from_utf8_lossy(&body).to_string();
    if lower.starts_with("application/x-www-form-urlencoded") {
        let m: Map<String, Value> = text
            .split('&')
            .filter(|kv| !kv.is_empty())
            .map(|kv| {
                let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
                (url_decode(&k.replace('+', " ")), Value::String(url_decode(&v.replace('+', " "))))
            })
            .collect();
        return Ok((Value::Object(m), files));
    }
    let known_text = lower.is_empty() || lower.starts_with("text/") || lower.contains("json") || lower.contains("xml") || lower.contains("hl7");
    if !known_text && !body.is_empty() && std::str::from_utf8(&body).is_err() {
        // a raw binary upload (e.g. Content-Type: application/pdf)
        files.insert("file".into(), crate::files::file_value("upload", Some(ctype), &body));
        return Ok((Value::Null, files));
    }
    Ok((if text.is_empty() { Value::Null } else { serde_json::from_str(&text).unwrap_or(Value::String(text)) }, files))
}

async fn webhook(
    State(st): State<S>,
    ClientIp(ip): ClientIp,
    method: Method,
    Path(path): Path<String>,
    uri: Uri,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let path = path.trim_matches('/').to_string();
    let workflows = match st.db.list_workflows() {
        Ok(w) => w,
        Err(e) => return ApiError::from(e).into_response(),
    };
    let found = workflows.into_iter().filter(|w| w.active).find_map(|w| {
        let node = w.nodes.iter().find(|n| {
            let p = n.parameters.get("path").and_then(|v| v.as_str()).unwrap_or("").trim().trim_matches('/');
            let m = n.parameters.get("httpMethod").and_then(|v| v.as_str()).unwrap_or("POST");
            n.node_type == "webhook" && !n.disabled && p == path && (m == "ANY" || m.eq_ignore_ascii_case(method.as_str()))
        })?;
        Some((node.clone(), w.clone()))
    });
    let (node, wf) = match found {
        Some(x) => x,
        None => return ApiError(StatusCode::NOT_FOUND, "webhook not registered".into()).into_response(),
    };

    // authentication
    let auth_mode = node.parameters.get("authentication").and_then(|v| v.as_str()).unwrap_or("headerAuth");
    let mut auth_header_name = String::new();
    if auth_mode == "headerAuth" {
        let cred_id = node.parameters.get("credentialId").and_then(|v| v.as_str()).unwrap_or("");
        let ok = match st.load_credential(cred_id) {
            Ok((t, data)) if t == "httpHeaderAuth" => {
                auth_header_name = data["name"].as_str().unwrap_or("").to_lowercase();
                let expected = data["value"].as_str().unwrap_or("");
                let got = headers.get(&auth_header_name).and_then(|v| v.to_str().ok()).unwrap_or("");
                !expected.is_empty() && crypto::constant_time_eq(expected.as_bytes(), got.as_bytes())
            }
            _ => false,
        };
        if !ok {
            st.audit("webhook", "webhook.auth_failed", &wf.id, &format!("path={path}"), ip.as_deref());
            st.metrics.webhook_auth_failure();
            return ApiError(StatusCode::UNAUTHORIZED, "unauthorized".into()).into_response();
        }
    }

    let hdrs: Map<String, Value> = headers
        .iter()
        .filter(|(k, _)| !STRIP_HEADERS.contains(&k.as_str()) && k.as_str() != auth_header_name)
        .map(|(k, v)| (k.to_string(), Value::String(v.to_str().unwrap_or("").to_string())))
        .collect();
    let query: HashMap<String, String> = uri
        .query()
        .map(|q| q.split('&').filter_map(|kv| {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            Some((url_decode(k), url_decode(v)))
        }).collect())
        .unwrap_or_default();
    let ctype = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let (body_json, files) = match parse_webhook_body(&ctype, body).await {
        Ok(x) => x,
        Err(e) => return ApiError(StatusCode::BAD_REQUEST, format!("{e:#}")).into_response(),
    };
    let mut item = json!({ "headers": hdrs, "query": query, "body": body_json, "method": method.as_str(), "path": path });
    if !files.is_empty() {
        item["files"] = Value::Object(files);
    }

    let actor = format!("webhook ({})", ip.unwrap_or_default());
    let respond = node.parameters.get("responseMode").and_then(|v| v.as_str()).unwrap_or("lastNode");
    let items = vec![item];
    if respond == "onReceived" {
        // durable: the job is on the queue before we answer
        return match crate::jobs::enqueue(&st, &wf, "webhook", Some(&node.id), Some(&items), &actor) {
            Ok(job) => (StatusCode::OK, Json(json!({"message": "Workflow started", "jobId": job}))).into_response(),
            Err(e) => ApiError::from(e).into_response(),
        };
    }
    let res = match crate::jobs::submit_and_wait(&st, &wf, "webhook", Some(&node.id), Some(&items), &actor, st.config.webhook_timeout).await {
        Ok(r) => r,
        Err(e) => return ApiError::from(e).into_response(),
    };
    match res.status.as_str() {
        "success" => {
            let out = if res.last_output.len() == 1 { res.last_output[0].clone() } else { json!(res.last_output) };
            (StatusCode::OK, Json(out)).into_response()
        }
        "waiting" => (StatusCode::ACCEPTED, Json(json!({"message": "Workflow is waiting and will continue later", "executionId": res.execution_id}))).into_response(),
        "queued" | "running" => (StatusCode::ACCEPTED, Json(json!({"message": "Workflow is still running", "executionId": res.execution_id}))).into_response(),
        _ => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": "workflow execution failed", "executionId": res.execution_id}))).into_response(),
    }
}

fn url_decode(s: &str) -> String {
    let s = s.replace('+', " ");
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Some(b) = std::str::from_utf8(&bytes[i + 1..i + 3]).ok().and_then(|h| u8::from_str_radix(h, 16).ok()) {
                out.push(b);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}
