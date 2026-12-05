//! The JSON API under `/api`: private endpoints for the panel, not a public interface.

use crate::audit::Audit;
use crate::auth::{self, Auth, AuthError, Role, RoleChange, User};
use crate::backend::{
    Action, Backend, BackendError, DeploySpec, NewDevice, Outcome, Query, QueryFilter,
};
use axum::body::Body;
use axum::extract::{FromRequestParts, Path, Query as UrlQuery, Request, State};
use axum::http::header::{self, HeaderName, HeaderValue};
use axum::http::{request::Parts, HeaderMap, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const COOKIE: &str = "fb_session";
/// How long the bar offers Undo.
const UNDO_SECONDS: u64 = 10;

struct UndoSlot {
    id: u64,
    expires: u64,
    by: String,
    /// What Undo runs: the opposite of the action. `firstboot undo` is never called.
    inverse: Action,
}

type Job = Box<dyn FnOnce() + Send>;

pub struct AppState {
    pub auth: Auth,
    pub audit: Audit,
    pub backend: Arc<dyn Backend>,
    secure_cookies: bool,
    demo: bool,
    undo: Mutex<(u64, Option<UndoSlot>)>,
    /// Password hashing runs one at a time on its own thread: its 9 MiB buffer is allocated once,
    /// and a flood of sign-ins cannot multiply it.
    hash_tx: Mutex<std::sync::mpsc::Sender<Job>>,
    setup_token: Option<std::path::PathBuf>,
    hosts: Option<HostPolicy>,
}

/// The names a request may be addressed to. A browser that was lured to a hostile site can be
/// made to send requests to the panel's address under the attacker's own name (DNS rebinding);
/// refusing every name the panel does not know closes that door before sign-in or CSRF checks.
#[derive(Debug, Clone)]
pub struct HostPolicy {
    names: Vec<String>,
    /// No `--allowed-host` was given: an IP address is accepted as it is (a browser cannot be
    /// rebound onto one), so a panel started by an older unit keeps working.
    any_ip: bool,
}

/// The host of a `Host` header: lower case, without port, brackets or a trailing dot.
fn bare_host(raw: &str) -> String {
    let raw = raw.trim().to_ascii_lowercase();
    let host = match raw.strip_prefix('[') {
        Some(rest) => rest.split(']').next().unwrap_or(""),
        None => match raw.rsplit_once(':') {
            Some((h, _)) if !h.contains(':') => h,
            _ => raw.as_str(),
        },
    };
    host.trim_end_matches('.').to_string()
}

impl HostPolicy {
    /// `allowed` are the names and addresses given with `--allowed-host`; `panel_name` is the
    /// server's own name (`--host`). Loopback is always allowed (development, the socket).
    pub fn new(allowed: &[String], panel_name: &str) -> Self {
        let mut names: Vec<String> = allowed.iter().map(|h| bare_host(h)).collect();
        names.push(bare_host(panel_name));
        Self {
            names,
            any_ip: allowed.is_empty(),
        }
    }

    pub fn permits(&self, raw: &str) -> bool {
        let host = bare_host(raw);
        if host.is_empty() {
            return false;
        }
        let ip = host.parse::<std::net::IpAddr>().ok();
        host == "localhost"
            || ip.is_some_and(|ip| ip.is_loopback() || self.any_ip)
            || self.names.contains(&host)
    }
}

impl AppState {
    pub fn new(
        auth: Auth,
        audit: Audit,
        backend: Box<dyn Backend>,
        secure_cookies: bool,
        demo: bool,
    ) -> Self {
        let (tx, rx) = std::sync::mpsc::channel::<Job>();
        std::thread::Builder::new()
            .name("argon2".into())
            .stack_size(256 * 1024)
            .spawn(move || {
                while let Ok(job) = rx.recv() {
                    job();
                }
            })
            .expect("cannot start the hashing thread");
        Self {
            auth,
            audit,
            backend: Arc::from(backend),
            secure_cookies,
            demo,
            undo: Mutex::new((0, None)),
            hash_tx: Mutex::new(tx),
            setup_token: None,
            hosts: None,
        }
    }

    /// Refuse every request whose `Host` (and, behind the proxy, `X-Forwarded-Host`) is not
    /// allowed by the policy. Without it every name is accepted (demo, tests).
    pub fn with_host_policy(mut self, policy: HostPolicy) -> Self {
        self.hosts = Some(policy);
        self
    }

    /// The file that holds the first-run setup token; it is deleted once the first owner exists.
    pub fn with_setup_token(mut self, path: std::path::PathBuf) -> Self {
        self.setup_token = Some(path);
        self
    }
}

/// The three accounts of demo mode. Their passwords and authenticator secrets are public.
pub const DEMO_ACCOUNTS: [(&str, Role, &str, &str); 3] = [
    (
        "owner",
        Role::Owner,
        "demo-owner-password",
        "firstboot-demo-owner",
    ),
    (
        "dev",
        Role::Deployer,
        "demo-deployer-password",
        "firstboot-demo-deployer",
    ),
    (
        "viewer",
        Role::Viewer,
        "demo-viewer-password",
        "firstboot-demo-viewer",
    ),
];

pub fn seed_demo_users(auth: &Auth) {
    for (name, role, password, secret) in DEMO_ACCOUNTS {
        let grants: &[&str] = if role == Role::Deployer {
            &["shop", "uptime-kuma"]
        } else {
            &[]
        };
        let mut u = auth.make_user(name, role, password, secret.as_bytes(), grants);
        if role == Role::Owner {
            u.mode = "simple".into();
        }
        auth.insert_user(u);
    }
}

#[derive(Clone)]
pub struct Ctx {
    s: Arc<AppState>,
    /// Behind nginx on a Unix socket: `X-Forwarded-*` are the proxy's.
    proxied: bool,
}

// ---- errors ---------------------------------------------------------------------------------

pub struct ApiError {
    status: StatusCode,
    code: &'static str,
    message: String,
    retry_after: Option<u64>,
}

impl ApiError {
    fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            retry_after: None,
        }
    }
    fn unauthenticated() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
            "Sign in first.",
        )
    }
    fn forbidden() -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "Your role does not allow this.",
        )
    }
    fn invalid(m: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "invalid", m)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut r = (self.status, Json(json!({"error": self.code, "message": self.message, "retry_after": self.retry_after})))
            .into_response();
        if let Some(s) = self.retry_after {
            if let Ok(v) = HeaderValue::from_str(&s.to_string()) {
                r.headers_mut().insert(header::RETRY_AFTER, v);
            }
        }
        r
    }
}

impl From<BackendError> for ApiError {
    fn from(e: BackendError) -> Self {
        let (status, code) = match &e {
            BackendError::Invalid(_) => (StatusCode::BAD_REQUEST, "invalid"),
            BackendError::NotFound(_) => (StatusCode::NOT_FOUND, "not_found"),
            BackendError::Refused(_) => (StatusCode::CONFLICT, "refused"),
            BackendError::Failed(_) => (StatusCode::BAD_GATEWAY, "failed"),
            BackendError::Unavailable(_) => (StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
        };
        Self::new(status, code, e.to_string())
    }
}

fn auth_error(e: AuthError) -> ApiError {
    match e {
        AuthError::Invalid => ApiError::new(
            StatusCode::UNAUTHORIZED,
            "bad_credentials",
            "That did not match. Check the name, password and code.",
        ),
        AuthError::Locked(left) => {
            let mut e = ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "locked",
                format!(
                    "Too many attempts. Try again in {} minutes.",
                    left.div_ceil(60)
                ),
            );
            e.retry_after = Some(left);
            e
        }
        AuthError::Policy(m) => ApiError::invalid(m),
    }
}

type ApiResult = Result<Response, ApiError>;

fn ok(v: Value) -> ApiResult {
    Ok(Json(v).into_response())
}

// ---- session --------------------------------------------------------------------------------

fn cookie_token(h: &HeaderMap) -> Option<&str> {
    h.get(header::COOKIE)?
        .to_str()
        .ok()?
        .split(';')
        .find_map(|p| p.trim().strip_prefix("fb_session="))
}

pub struct Session(pub User, pub String);

impl FromRequestParts<Ctx> for Session {
    type Rejection = ApiError;
    async fn from_request_parts(parts: &mut Parts, ctx: &Ctx) -> Result<Self, ApiError> {
        let token = cookie_token(&parts.headers).ok_or_else(ApiError::unauthenticated)?;
        let user = ctx
            .s
            .auth
            .session_user(token, auth::unix_now())
            .ok_or_else(ApiError::unauthenticated)?;
        Ok(Session(user, token.to_string()))
    }
}

impl Ctx {
    /// The address nginx saw, as `X-Real-IP`. Only the proxy on the socket is believed.
    fn source(&self, h: &HeaderMap) -> Option<String> {
        if !self.proxied {
            return None;
        }
        let v = h.get("x-real-ip")?.to_str().ok()?.trim();
        v.parse::<std::net::IpAddr>().ok().map(|ip| ip.to_string())
    }

    fn secure(&self, h: &HeaderMap) -> bool {
        self.s.secure_cookies
            || (self.proxied
                && h.get("x-forwarded-proto").and_then(|v| v.to_str().ok()) == Some("https"))
    }

    fn set_cookie(&self, h: &HeaderMap, token: &str, max_age: u64) -> HeaderValue {
        let secure = if self.secure(h) { "; Secure" } else { "" };
        HeaderValue::from_str(&format!(
            "{COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}{secure}"
        ))
        .unwrap_or_else(|_| HeaderValue::from_static(""))
    }
}

fn public_user(u: &User) -> Value {
    json!({"name": u.name, "role": u.role, "mode": u.mode, "grants": u.grants})
}

// ---- generic read and write ------------------------------------------------------------------

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> T + Send + 'static,
) -> Result<T, ApiError> {
    tokio::task::spawn_blocking(f).await.map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed",
            "The request was interrupted.",
        )
    })
}

async fn hashed<T: Send + 'static>(
    ctx: &Ctx,
    f: impl FnOnce() -> T + Send + 'static,
) -> Result<T, ApiError> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let job: Job = Box::new(move || {
        let _ = tx.send(f());
    });
    let sent = ctx
        .s
        .hash_tx
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .send(job);
    let interrupted = || {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed",
            "The request was interrupted.",
        )
    };
    sent.map_err(|_| interrupted())?;
    rx.await.map_err(|_| interrupted())
}

async fn run_query(ctx: &Ctx, u: &User, q: Query) -> Result<Value, ApiError> {
    if !q.allowed_for(u.role) {
        return Err(ApiError::forbidden());
    }
    q.validate()?;
    let b = ctx.s.backend.clone();
    Ok(blocking(move || b.query(&q)).await??)
}

async fn read(ctx: &Ctx, u: &User, q: Query) -> ApiResult {
    ok(run_query(ctx, u, q).await?)
}

/// Whether a deployer holds a grant for the app (`*` is every app).
fn has_grant(u: &User, app: &str) -> bool {
    u.grants.iter().any(|g| g == "*" || g == app)
}

/// An app a deployer has no grant for does not exist as far as they can tell.
fn app_visible(u: &User, app: &str) -> Result<(), ApiError> {
    if u.role != Role::Deployer || has_grant(u, app) {
        return Ok(());
    }
    Err(ApiError::new(
        StatusCode::NOT_FOUND,
        "not_found",
        format!("no app named {app}"),
    ))
}

fn allowed(u: &User, a: &Action) -> bool {
    match u.role {
        Role::Owner => true,
        Role::Viewer => false,
        Role::Deployer => a.deployer_ok() && a.app().is_some_and(|app| has_grant(u, app)),
    }
}

async fn run_action(ctx: &Ctx, u: &User, a: Action) -> Result<(Outcome, Option<Value>), ApiError> {
    let line = a.describe();
    if !allowed(u, &a) {
        ctx.s.audit.record(&u.name, &line, "denied");
        return Err(match a.owner_only_option() {
            Some(why) if u.role == Role::Deployer => {
                ApiError::new(StatusCode::FORBIDDEN, "forbidden", why)
            }
            _ => ApiError::forbidden(),
        });
    }
    a.validate()?;
    let b = ctx.s.backend.clone();
    let action = a.clone();
    let result = blocking(move || b.act(&action)).await?;
    let mut outcome = match result {
        Ok(o) => o,
        Err(e) => {
            ctx.s.audit.record(&u.name, &line, "failed");
            return Err(e.into());
        }
    };
    ctx.s.audit.record(&u.name, &line, "ok");
    if matches!(a, Action::DeviceAdd(_)) {
        if let Some(cfg) = outcome
            .data
            .get("config")
            .and_then(Value::as_str)
            .map(str::to_string)
        {
            outcome.data["qr_svg"] = Value::String(qr_svg(&cfg));
        }
    }
    let now = auth::unix_now();
    let mut slot = ctx.s.undo.lock().unwrap_or_else(|e| e.into_inner());
    let undo = a.undo_offer().map(|(label, inverse)| {
        slot.0 += 1;
        slot.1 = Some(UndoSlot {
            id: slot.0,
            expires: now + UNDO_SECONDS,
            by: u.name.clone(),
            inverse,
        });
        json!({"id": slot.0, "label": label, "ttl": UNDO_SECONDS})
    });
    if undo.is_none() {
        slot.1 = None;
    }
    Ok((outcome, undo))
}

async fn write(ctx: &Ctx, u: &User, a: Action) -> ApiResult {
    let (outcome, undo) = run_action(ctx, u, a).await?;
    ok(json!({"data": outcome.data, "undo": undo}))
}

pub fn qr_svg(data: &str) -> String {
    use qrcode::render::svg;
    qrcode::QrCode::new(data.as_bytes())
        .map(|c| {
            c.render::<svg::Color>()
                .min_dimensions(220, 220)
                .quiet_zone(true)
                .dark_color(svg::Color("#000000"))
                .light_color(svg::Color("#ffffff"))
                .build()
        })
        .unwrap_or_default()
}

// ---- session, sign-in and setup ----------------------------------------------------------------

async fn session_info(State(ctx): State<Ctx>, headers: HeaderMap) -> ApiResult {
    let user = cookie_token(&headers).and_then(|t| ctx.s.auth.session_user(t, auth::unix_now()));
    match user {
        Some(u) => ok(json!({
            "authenticated": true, "user": public_user(&u), "demo": ctx.s.demo, "backend": ctx.s.backend.name(),
        })),
        None => ok(
            json!({"authenticated": false, "needs_setup": ctx.s.auth.needs_setup(), "demo": ctx.s.demo}),
        ),
    }
}

#[derive(Deserialize)]
struct LoginBody {
    username: String,
    password: String,
    code: String,
}

async fn login(State(ctx): State<Ctx>, headers: HeaderMap, Json(b): Json<LoginBody>) -> ApiResult {
    if b.username.len() > 64 || b.password.len() > 256 || b.code.len() > 32 {
        return Err(ApiError::invalid("That is too long."));
    }
    let auth_ctx = ctx.clone();
    let name = b.username.trim().to_lowercase();
    let source = ctx.source(&headers);
    let result = hashed(&ctx, move || {
        auth_ctx.s.auth.login_from(
            source.as_deref(),
            &b.username,
            &b.password,
            &b.code,
            auth::unix_now(),
        )
    })
    .await?;
    match result {
        Ok((token, user)) => {
            ctx.s.audit.record(&user.name, "auth.login", "ok");
            let mut r = Json(json!({"user": public_user(&user)})).into_response();
            r.headers_mut().insert(
                header::SET_COOKIE,
                ctx.set_cookie(&headers, &token, auth::SESSION_MAX),
            );
            Ok(r)
        }
        Err(e) => {
            ctx.s.audit.record(
                &name,
                "auth.login",
                if matches!(e, AuthError::Locked(_)) {
                    "locked"
                } else {
                    "failed"
                },
            );
            Err(auth_error(e))
        }
    }
}

async fn logout(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Session(u, token): Session,
) -> ApiResult {
    ctx.s.auth.logout(&token);
    ctx.s.audit.record(&u.name, "auth.logout", "ok");
    let mut r = Json(json!({"ok": true})).into_response();
    r.headers_mut()
        .insert(header::SET_COOKIE, ctx.set_cookie(&headers, "", 0));
    Ok(r)
}

#[derive(Deserialize)]
struct PasswordBody {
    current: String,
    new: String,
}

async fn change_password(
    State(ctx): State<Ctx>,
    Session(u, token): Session,
    Json(b): Json<PasswordBody>,
) -> ApiResult {
    let c = ctx.clone();
    let name = u.name.clone();
    hashed(&ctx, move || {
        c.s.auth.change_password(&name, &b.current, &b.new, &token)
    })
    .await?
    .map_err(auth_error)?;
    ctx.s.audit.record(&u.name, "auth.password", "ok");
    ok(json!({"ok": true}))
}

#[derive(Deserialize)]
struct ModeBody {
    mode: String,
}

async fn set_mode(
    State(ctx): State<Ctx>,
    Session(u, _): Session,
    Json(b): Json<ModeBody>,
) -> ApiResult {
    if !matches!(b.mode.as_str(), "simple" | "advanced") {
        return Err(ApiError::invalid("The mode is simple or advanced."));
    }
    ctx.s.auth.set_mode(&u.name, &b.mode);
    ok(json!({"mode": b.mode}))
}

#[derive(Deserialize)]
struct BeginBody {
    token: String,
    #[serde(default)]
    username: String,
    password: String,
}

async fn setup_begin(State(ctx): State<Ctx>, Json(b): Json<BeginBody>) -> ApiResult {
    let c = ctx.clone();
    let e = hashed(&ctx, move || {
        c.s.auth
            .begin_enrol(&b.token, &b.username, &b.password, auth::unix_now())
    })
    .await?
    .map_err(|e| match e {
        AuthError::Invalid => ApiError::new(
            StatusCode::UNAUTHORIZED,
            "bad_token",
            "That setup token is not valid.",
        ),
        e => auth_error(e),
    })?;
    ok(json!({"id": e.id, "secret": e.secret_b32, "uri": e.uri, "qr_svg": qr_svg(&e.uri)}))
}

#[derive(Deserialize)]
struct FinishBody {
    id: String,
    code: String,
}

async fn setup_finish(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Json(b): Json<FinishBody>,
) -> ApiResult {
    let done = ctx
        .s
        .auth
        .finish_enrol(&b.id, &b.code, auth::unix_now())
        .map_err(auth_error)?;
    ctx.s.audit.record(&done.user.name, "auth.enrol", "ok");
    if let Some(path) = &ctx.s.setup_token {
        if !ctx.s.auth.needs_setup() {
            let _ = std::fs::remove_file(path);
        }
    }
    let mut r =
        Json(json!({"user": public_user(&done.user), "recovery_codes": done.recovery_codes}))
            .into_response();
    r.headers_mut().insert(
        header::SET_COOKIE,
        ctx.set_cookie(&headers, &done.session, auth::SESSION_MAX),
    );
    Ok(r)
}

// ---- Home and Apps -------------------------------------------------------------------------------

async fn home(State(ctx): State<Ctx>, Session(u, _): Session) -> ApiResult {
    let mut v = run_query(&ctx, &u, Query::Home).await?;
    if u.role == Role::Deployer {
        // A deployer sees its apps, not the devices or the defence.
        for k in ["devices", "components", "attention"] {
            v[k] = json!([]);
        }
        v["updates_waiting"] = json!(0);
        retain_granted(&u, &mut v);
    }
    ok(v)
}

/// Keeps the apps of `v["apps"]` a deployer holds a grant for.
fn retain_granted(u: &User, v: &mut Value) {
    if let Some(list) = v.get_mut("apps").and_then(Value::as_array_mut) {
        list.retain(|a| a["name"].as_str().is_some_and(|n| has_grant(u, n)));
    }
}

async fn apps(State(ctx): State<Ctx>, Session(u, _): Session) -> ApiResult {
    let mut v = run_query(&ctx, &u, Query::Apps).await?;
    if u.role == Role::Deployer {
        retain_granted(&u, &mut v);
    }
    ok(v)
}

async fn app_detail(
    State(ctx): State<Ctx>,
    Session(u, _): Session,
    Path(name): Path<String>,
) -> ApiResult {
    app_visible(&u, &name)?;
    read(&ctx, &u, Query::App { name }).await
}

#[derive(Deserialize)]
struct LogsParams {
    lines: Option<usize>,
}

async fn app_logs(
    State(ctx): State<Ctx>,
    Session(u, _): Session,
    Path(name): Path<String>,
    UrlQuery(p): UrlQuery<LogsParams>,
) -> ApiResult {
    app_visible(&u, &name)?;
    let lines = p.lines.unwrap_or(200).clamp(1, 1000);
    read(&ctx, &u, Query::AppLogs { name, lines }).await
}

async fn deploy(
    State(ctx): State<Ctx>,
    Session(u, _): Session,
    Json(spec): Json<DeploySpec>,
) -> ApiResult {
    write(&ctx, &u, Action::AppDeploy(spec)).await
}

async fn app_verb(
    State(ctx): State<Ctx>,
    Session(u, _): Session,
    Path((name, verb)): Path<(String, String)>,
) -> ApiResult {
    let action = match verb.as_str() {
        "update" => Action::AppUpdate { name },
        "rollback" => Action::AppRollback { name },
        "restart" => Action::AppRestart { name },
        "expose" => Action::AppExposure { name, public: true },
        "hide" => Action::AppExposure {
            name,
            public: false,
        },
        _ => {
            return Err(ApiError::new(
                StatusCode::NOT_FOUND,
                "not_found",
                "No such action.",
            ))
        }
    };
    write(&ctx, &u, action).await
}

// ---- Network ------------------------------------------------------------------------------------

async fn device_add(
    State(ctx): State<Ctx>,
    Session(u, _): Session,
    Json(d): Json<NewDevice>,
) -> ApiResult {
    write(&ctx, &u, Action::DeviceAdd(d)).await
}

#[derive(Deserialize)]
struct LevelBody {
    level: String,
}

async fn device_level(
    State(ctx): State<Ctx>,
    Session(u, _): Session,
    Path(id): Path<String>,
    Json(b): Json<LevelBody>,
) -> ApiResult {
    write(&ctx, &u, Action::DeviceLevel { id, level: b.level }).await
}

#[derive(Deserialize)]
struct PauseBody {
    minutes: u32,
    device: Option<String>,
}

async fn blocking_pause(
    State(ctx): State<Ctx>,
    Session(u, _): Session,
    Json(b): Json<PauseBody>,
) -> ApiResult {
    write(
        &ctx,
        &u,
        Action::BlockingPause {
            minutes: b.minutes,
            device: b.device,
        },
    )
    .await
}

#[derive(Deserialize)]
struct ListAddBody {
    name: Option<String>,
    url: Option<String>,
    catalogue_id: Option<String>,
}

async fn list_add(
    State(ctx): State<Ctx>,
    Session(u, _): Session,
    Json(b): Json<ListAddBody>,
) -> ApiResult {
    write(
        &ctx,
        &u,
        Action::ListAdd {
            name: b.name,
            url: b.url,
            catalogue_id: b.catalogue_id,
        },
    )
    .await
}

#[derive(Deserialize)]
struct EnabledBody {
    enabled: bool,
}

async fn list_toggle(
    State(ctx): State<Ctx>,
    Session(u, _): Session,
    Path(id): Path<String>,
    Json(b): Json<EnabledBody>,
) -> ApiResult {
    write(
        &ctx,
        &u,
        Action::ListToggle {
            id,
            enabled: b.enabled,
        },
    )
    .await
}

#[derive(Deserialize)]
struct RuleBody {
    kind: String,
    domain: String,
    minutes: Option<u32>,
}

async fn rule_add(
    State(ctx): State<Ctx>,
    Session(u, _): Session,
    Json(b): Json<RuleBody>,
) -> ApiResult {
    write(
        &ctx,
        &u,
        Action::RuleAdd {
            kind: b.kind,
            domain: b.domain.trim().to_lowercase(),
            minutes: b.minutes,
        },
    )
    .await
}

#[derive(Deserialize, Default)]
struct LogParams {
    device: Option<String>,
    status: Option<String>,
    q: Option<String>,
    #[serde(rename = "type")]
    kind: Option<String>,
    list: Option<String>,
    after: Option<u64>,
    before: Option<u64>,
    limit: Option<usize>,
}

impl LogParams {
    fn filter(self) -> QueryFilter {
        let some = |s: Option<String>| s.filter(|s| !s.is_empty() && s != "all");
        QueryFilter {
            device: some(self.device),
            status: some(self.status),
            text: some(self.q),
            kind: some(self.kind),
            list: some(self.list),
            after: self.after,
            before: self.before,
            limit: self.limit.unwrap_or(100).clamp(1, 500),
        }
    }
}

async fn query_log(
    State(ctx): State<Ctx>,
    Session(u, _): Session,
    UrlQuery(p): UrlQuery<LogParams>,
) -> ApiResult {
    read(&ctx, &u, Query::QueryLog(p.filter())).await
}

/// The live DNS log: one server-sent-events stream that follows the log while the screen is open.
async fn query_stream(
    State(ctx): State<Ctx>,
    Session(u, token): Session,
    UrlQuery(p): UrlQuery<LogParams>,
) -> Result<Response, ApiError> {
    let mut f = p.filter();
    let first = Query::QueryLog(f.clone());
    if !first.allowed_for(u.role) {
        return Err(ApiError::forbidden());
    }
    first.validate()?;
    f.limit = 100;
    let last = f.after.unwrap_or(0);
    let stream = futures_util::stream::unfold(
        (ctx, token, f, last, true),
        |(ctx, token, mut f, mut last, first)| async move {
            if !first {
                tokio::time::sleep(Duration::from_millis(1500)).await;
            }
            // The sign-in is checked on every tick: a sign-out, a password change, a lower
            // role or an expiry ends the stream. Peeking does not keep an idle session alive.
            let still_allowed = ctx
                .s
                .auth
                .session_peek(&token, auth::unix_now())
                .is_some_and(|u| Query::QueryLog(f.clone()).allowed_for(u.role));
            if !still_allowed {
                return None;
            }
            f.after = Some(last);
            let (b, q) = (ctx.s.backend.clone(), Query::QueryLog(f.clone()));
            let rows = tokio::task::spawn_blocking(move || b.query(&q))
                .await
                .ok()
                .and_then(Result::ok);
            let mut payload = json!([]);
            if let Some(v) = rows {
                if let Some(max) = v["rows"]
                    .as_array()
                    .and_then(|r| r.iter().filter_map(|x| x["id"].as_u64()).max())
                {
                    last = last.max(max);
                }
                payload = v["rows"].clone();
            }
            // Nothing new: a comment keeps the connection warm without waking the page.
            let ev = if payload.as_array().is_some_and(Vec::is_empty) {
                Event::default().comment("idle")
            } else {
                Event::default().event("rows").data(payload.to_string())
            };
            Some((
                Ok::<_, std::convert::Infallible>(ev),
                (ctx, token, f, last, false),
            ))
        },
    );
    Ok(Sse::new(stream)
        .keep_alive(KeepAlive::default())
        .into_response())
}

#[derive(Deserialize)]
struct StatsParams {
    range: Option<String>,
    device: Option<String>,
}

async fn stats(
    State(ctx): State<Ctx>,
    Session(u, _): Session,
    UrlQuery(p): UrlQuery<StatsParams>,
) -> ApiResult {
    let range = p
        .range
        .filter(|r| matches!(r.as_str(), "24h" | "7d" | "30d"))
        .unwrap_or_else(|| "24h".into());
    read(
        &ctx,
        &u,
        Query::Stats {
            range,
            device: p.device.filter(|d| !d.is_empty()),
        },
    )
    .await
}

#[derive(Deserialize)]
struct WhyParams {
    domain: String,
    device: Option<String>,
}

async fn why(
    State(ctx): State<Ctx>,
    Session(u, _): Session,
    UrlQuery(p): UrlQuery<WhyParams>,
) -> ApiResult {
    crate::backend::check_domain(p.domain.trim()).map_err(ApiError::from)?;
    let device = p.device.filter(|d| !d.is_empty());
    if let Some(d) = &device {
        crate::backend::check_id(d).map_err(ApiError::from)?;
    }
    read(
        &ctx,
        &u,
        Query::Why {
            domain: p.domain.trim().to_lowercase(),
            device,
        },
    )
    .await
}

// ---- Security -----------------------------------------------------------------------------------

#[derive(Deserialize)]
struct OpenBody {
    open: bool,
}

async fn exposure_set(
    State(ctx): State<Ctx>,
    Session(u, _): Session,
    Path(id): Path<String>,
    Json(b): Json<OpenBody>,
) -> ApiResult {
    write(&ctx, &u, Action::ExposureSet { id, open: b.open }).await
}

#[derive(Deserialize)]
struct BanBody {
    address: String,
    minutes: Option<u32>,
    reason: Option<String>,
}

async fn ban_add(
    State(ctx): State<Ctx>,
    Session(u, _): Session,
    Json(b): Json<BanBody>,
) -> ApiResult {
    write(
        &ctx,
        &u,
        Action::BanAdd {
            address: b.address.trim().into(),
            minutes: b.minutes.unwrap_or(1440),
            reason: b.reason,
        },
    )
    .await
}

#[derive(Deserialize)]
struct AddressBody {
    address: String,
}

async fn ban_remove(
    State(ctx): State<Ctx>,
    Session(u, _): Session,
    Json(b): Json<AddressBody>,
) -> ApiResult {
    write(&ctx, &u, Action::BanRemove { address: b.address }).await
}

#[derive(Deserialize)]
struct TrustBody {
    address: String,
    reason: Option<String>,
    days: Option<u32>,
}

async fn trust_add(
    State(ctx): State<Ctx>,
    Session(u, _): Session,
    Json(b): Json<TrustBody>,
) -> ApiResult {
    write(
        &ctx,
        &u,
        Action::TrustAdd {
            address: b.address.trim().into(),
            reason: b.reason,
            days: b.days,
        },
    )
    .await
}

async fn trust_remove(
    State(ctx): State<Ctx>,
    Session(u, _): Session,
    Json(b): Json<AddressBody>,
) -> ApiResult {
    write(&ctx, &u, Action::TrustRemove { address: b.address }).await
}

async fn check_fix(
    State(ctx): State<Ctx>,
    Session(u, _): Session,
    Path(id): Path<String>,
) -> ApiResult {
    write(&ctx, &u, Action::CheckFix { id }).await
}

// ---- System -------------------------------------------------------------------------------------

async fn update_verb(
    State(ctx): State<Ctx>,
    Session(u, _): Session,
    Path((c, verb)): Path<(String, String)>,
) -> ApiResult {
    let action = match verb.as_str() {
        "apply" => Action::UpdateApply { component: c },
        "rollback" => Action::UpdateRollback { component: c },
        _ => {
            return Err(ApiError::new(
                StatusCode::NOT_FOUND,
                "not_found",
                "No such action.",
            ))
        }
    };
    write(&ctx, &u, action).await
}

#[derive(Deserialize, Default)]
struct BackupBody {
    target: Option<String>,
}

async fn backup_now(
    State(ctx): State<Ctx>,
    Session(u, _): Session,
    body: Option<Json<BackupBody>>,
) -> ApiResult {
    write(
        &ctx,
        &u,
        Action::BackupNow {
            target: body.and_then(|b| b.0.target),
        },
    )
    .await
}

#[derive(Deserialize)]
struct QuietBody {
    from: String,
    to: String,
}

async fn alert_quiet(
    State(ctx): State<Ctx>,
    Session(u, _): Session,
    Json(b): Json<QuietBody>,
) -> ApiResult {
    write(
        &ctx,
        &u,
        Action::AlertQuiet {
            from: b.from,
            to: b.to,
        },
    )
    .await
}

#[derive(Deserialize)]
struct ProfileBody {
    profile: String,
}

async fn profile_set(
    State(ctx): State<Ctx>,
    Session(u, _): Session,
    Json(b): Json<ProfileBody>,
) -> ApiResult {
    write(&ctx, &u, Action::ProfileSet { profile: b.profile }).await
}

// ---- users, audit, search, undo --------------------------------------------------------------------

fn owner_only(u: &User) -> Result<(), ApiError> {
    (u.role == Role::Owner)
        .then_some(())
        .ok_or_else(ApiError::forbidden)
}

async fn users_list(State(ctx): State<Ctx>, Session(u, _): Session) -> ApiResult {
    owner_only(&u)?;
    let users: Vec<Value> = ctx
        .s
        .auth
        .users()
        .iter()
        .map(|x| json!({"name": x.name, "role": x.role, "grants": x.grants, "created_at": x.created_at}))
        .collect();
    ok(json!({"users": users}))
}

#[derive(Deserialize)]
struct InviteBody {
    username: String,
    role: String,
    #[serde(default)]
    grants: Vec<String>,
}

async fn user_invite(
    State(ctx): State<Ctx>,
    Session(u, _): Session,
    Json(b): Json<InviteBody>,
) -> ApiResult {
    owner_only(&u)?;
    let role = Role::parse(&b.role)
        .ok_or_else(|| ApiError::invalid("The role is owner, deployer or viewer."))?;
    let name = b.username.trim().to_lowercase();
    auth::check_username(&name).map_err(auth_error)?;
    if ctx.s.auth.user(&name).is_some() {
        return Err(ApiError::invalid("That name is taken."));
    }
    for g in &b.grants {
        if g != "*" {
            crate::backend::check_name(g).map_err(ApiError::from)?;
        }
    }
    let token = ctx
        .s
        .auth
        .create_enrolment(role, Some(&name), &b.grants, auth::unix_now());
    ctx.s
        .audit
        .record(&u.name, &format!("user.invite {name} ({})", b.role), "ok");
    ok(json!({"token": token, "username": name, "expires_in": 24 * 3600}))
}

#[derive(Deserialize)]
struct RoleBody {
    role: String,
    #[serde(default)]
    grants: Vec<String>,
}

async fn user_update(
    State(ctx): State<Ctx>,
    Session(u, _): Session,
    Path(name): Path<String>,
    Json(b): Json<RoleBody>,
) -> ApiResult {
    owner_only(&u)?;
    let role = Role::parse(&b.role)
        .ok_or_else(|| ApiError::invalid("The role is owner, deployer or viewer."))?;
    for g in &b.grants {
        if g != "*" {
            crate::backend::check_name(g).map_err(ApiError::from)?;
        }
    }
    match ctx.s.auth.change_role(&name, role, b.grants) {
        RoleChange::Done => {}
        RoleChange::NoSuchUser => {
            return Err(ApiError::new(
                StatusCode::NOT_FOUND,
                "not_found",
                "No such user.",
            ))
        }
        RoleChange::LastOwner => {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "refused",
                "The last owner keeps the owner role.",
            ))
        }
    }
    ctx.s
        .audit
        .record(&u.name, &format!("user.role {name} {}", b.role), "ok");
    ok(json!({"ok": true}))
}

async fn user_remove(
    State(ctx): State<Ctx>,
    Session(u, _): Session,
    Path(name): Path<String>,
) -> ApiResult {
    owner_only(&u)?;
    ctx.s
        .auth
        .remove_user(&name)
        .map_err(|m| ApiError::new(StatusCode::CONFLICT, "refused", m))?;
    ctx.s
        .audit
        .record(&u.name, &format!("user.remove {name}"), "ok");
    ok(json!({"ok": true}))
}

async fn audit_log(State(ctx): State<Ctx>, Session(u, _): Session) -> ApiResult {
    owner_only(&u)?;
    ok(json!({"entries": ctx.s.audit.recent(200)}))
}

#[derive(Deserialize)]
struct SearchParams {
    q: Option<String>,
}

/// The command palette: apps, devices, domains and addresses that match.
async fn search(
    State(ctx): State<Ctx>,
    Session(u, _): Session,
    UrlQuery(p): UrlQuery<SearchParams>,
) -> ApiResult {
    let needle = p.q.unwrap_or_default().trim().to_lowercase();
    if needle.is_empty() {
        return ok(json!({"items": []}));
    }
    let mut items: Vec<Value> = Vec::new();
    let hit = |s: &str| s.to_lowercase().contains(&needle);
    let apps = run_query(&ctx, &u, Query::Apps).await?;
    for a in apps["apps"].as_array().into_iter().flatten() {
        let (name, domain) = (
            a["name"].as_str().unwrap_or(""),
            a["domain"].as_str().unwrap_or(""),
        );
        if u.role == Role::Deployer && !has_grant(&u, name) {
            continue;
        }
        if hit(name) || hit(domain) {
            items.push(
                json!({"kind": "app", "label": name, "sub": domain, "to": format!("/apps/{name}")}),
            );
        }
    }
    if Query::Devices.allowed_for(u.role) {
        let devices = run_query(&ctx, &u, Query::Devices).await?;
        for d in devices["devices"].as_array().into_iter().flatten() {
            let (name, addr) = (
                d["name"].as_str().unwrap_or(""),
                d["address"].as_str().unwrap_or(""),
            );
            if hit(name) || hit(addr) {
                items.push(json!({"kind": "device", "label": name, "sub": addr, "to": "/network"}));
            }
        }
        let blocking = run_query(&ctx, &u, Query::Blocking).await?;
        for r in blocking["rules"].as_array().into_iter().flatten() {
            let domain = r["domain"].as_str().unwrap_or("");
            if hit(domain) {
                items.push(json!({"kind": "domain", "label": domain, "sub": r["kind"], "to": "/network/ad-blocking"}));
            }
        }
        for (query, key, field) in [
            (Query::Blocked, "bans", "address"),
            (Query::Trusted, "trusted", "address"),
        ] {
            let v = run_query(&ctx, &u, query).await?;
            for x in v[key].as_array().into_iter().flatten() {
                let addr = x[field].as_str().unwrap_or("");
                if hit(addr) {
                    items.push(json!({"kind": "address", "label": addr, "sub": key, "to": "/security/addresses"}));
                }
            }
        }
    }
    items.truncate(12);
    ok(json!({"items": items}))
}

#[derive(Deserialize)]
struct UndoBody {
    id: u64,
}

async fn undo(
    State(ctx): State<Ctx>,
    Session(u, _): Session,
    Json(b): Json<UndoBody>,
) -> ApiResult {
    let inverse = {
        let mut slot = ctx.s.undo.lock().unwrap_or_else(|e| e.into_inner());
        let valid = slot.1.as_ref().is_some_and(|s| {
            s.id == b.id
                && s.expires >= auth::unix_now()
                && (s.by == u.name || u.role == Role::Owner)
        });
        match slot.1.take_if(|_| valid) {
            Some(s) => s.inverse,
            None => {
                return Err(ApiError::new(
                    StatusCode::GONE,
                    "expired",
                    "It is too late to undo that.",
                ))
            }
        }
    };
    let line = format!("undo {}", inverse.describe());
    inverse.validate()?;
    let backend = ctx.s.backend.clone();
    match blocking(move || backend.act(&inverse)).await? {
        Ok(_) => ctx.s.audit.record(&u.name, &line, "ok"),
        Err(e) => {
            ctx.s.audit.record(&u.name, &line, "failed");
            return Err(e.into());
        }
    }
    ok(json!({"ok": true}))
}

// ---- middleware and router ---------------------------------------------------------------------------

/// Host check, before anything else looks at the request: the `Host` header (and, from the
/// proxy only, `X-Forwarded-Host`) must be a name this panel is served under.
async fn host_guard(State(ctx): State<Ctx>, req: Request, next: Next) -> Response {
    let Some(policy) = &ctx.s.hosts else {
        return next.run(req).await;
    };
    let h = req.headers();
    let text =
        |n: &str| -> Vec<Option<&str>> { h.get_all(n).iter().map(|v| v.to_str().ok()).collect() };
    let mut hosts = text("host");
    if hosts.is_empty() {
        hosts.push(req.uri().authority().map(|a| a.as_str()));
    }
    let mut fine = hosts.len() == 1;
    if ctx.proxied {
        // A list is a chain of proxies: every name in it has to be ours.
        for v in text("x-forwarded-host") {
            fine &= v.is_some_and(|v| v.split(',').all(|x| policy.permits(x)));
        }
    }
    fine &= hosts.iter().all(|v| v.is_some_and(|v| policy.permits(v)));
    if !fine {
        return ApiError::new(
            StatusCode::MISDIRECTED_REQUEST,
            "bad_host",
            "This panel does not answer to that name.",
        )
        .into_response();
    }
    next.run(req).await
}

/// CSRF: a change must come from this site. The `Origin` header (or, for older clients,
/// `Sec-Fetch-Site`) has to name the host the request was sent to. `X-Forwarded-Host` counts
/// only when the request came through the proxy on the Unix socket.
async fn csrf(State(ctx): State<Ctx>, req: Request, next: Next) -> Response {
    if !matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS) {
        let h = req.headers();
        let text = |n: &str| {
            h.get(n)
                .and_then(|v| v.to_str().ok())
                .map(str::to_lowercase)
        };
        let hosts = [
            text("host"),
            if ctx.proxied {
                text("x-forwarded-host")
            } else {
                None
            },
        ];
        let same = match text("origin") {
            Some(o) => {
                let authority = o.split_once("://").map(|(_, a)| a).unwrap_or("null");
                hosts.iter().flatten().any(|host| host == authority)
            }
            None => matches!(
                text("sec-fetch-site").as_deref(),
                Some("same-origin") | Some("none")
            ),
        };
        if !same {
            ctx.s.audit.record(
                "-",
                &format!("csrf {} {}", req.method(), req.uri().path()),
                "denied",
            );
            return ApiError::new(
                StatusCode::FORBIDDEN,
                "csrf",
                "That request did not come from this panel.",
            )
            .into_response();
        }
    }
    next.run(req).await
}

const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; \
connect-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

async fn security_headers(req: Request, next: Next) -> Response {
    let api = req.uri().path().starts_with("/api/");
    let mut r = next.run(req).await;
    let h = r.headers_mut();
    let set = |h: &mut HeaderMap, n: &'static str, v: &'static str| {
        h.insert(HeaderName::from_static(n), HeaderValue::from_static(v));
    };
    set(h, "content-security-policy", CSP);
    set(h, "x-content-type-options", "nosniff");
    set(h, "x-frame-options", "DENY");
    set(h, "referrer-policy", "no-referrer");
    set(
        h,
        "permissions-policy",
        "camera=(), microphone=(), geolocation=()",
    );
    set(h, "cross-origin-opener-policy", "same-origin");
    if api {
        set(h, "cache-control", "no-store");
    }
    r
}

async fn not_found_api() -> ApiError {
    ApiError::new(StatusCode::NOT_FOUND, "not_found", "No such endpoint.")
}

async fn static_files(req: Request<Body>) -> Response {
    if req.method() != Method::GET && req.method() != Method::HEAD {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    crate::assets::serve(req.uri().path(), req.headers())
}

/// `proxied` is true for the Unix socket (nginx in front), false for the development port.
pub fn router(state: Arc<AppState>, proxied: bool) -> Router {
    let ctx = Ctx { s: state, proxied };
    let api = Router::new()
        .route("/session", get(session_info))
        .route("/auth/login", post(login))
        .route("/auth/logout", post(logout))
        .route("/auth/password", post(change_password))
        .route("/setup/begin", post(setup_begin))
        .route("/setup/finish", post(setup_finish))
        .route("/me/mode", put(set_mode))
        .route("/home", get(home))
        .route("/apps", get(apps).post(deploy))
        .route("/apps/{name}", get(app_detail))
        .route("/apps/{name}/logs", get(app_logs))
        .route("/apps/{name}/{verb}", post(app_verb))
        .route("/catalogue", get(|State(c): State<Ctx>, Session(u, _): Session| async move { read(&c, &u, Query::Catalogue).await }))
        .route("/network/devices", get(|State(c): State<Ctx>, Session(u, _): Session| async move { read(&c, &u, Query::Devices).await }).post(device_add))
        .route("/network/devices/{id}/activity", get(|State(c): State<Ctx>, Session(u, _): Session, Path(id): Path<String>| async move { read(&c, &u, Query::DeviceActivity { id }).await }))
        .route("/network/devices/{id}/revoke", post(|State(c): State<Ctx>, Session(u, _): Session, Path(id): Path<String>| async move { write(&c, &u, Action::DeviceRevoke { id }).await }))
        .route("/network/devices/{id}/level", put(device_level))
        .route("/network/blocking", get(|State(c): State<Ctx>, Session(u, _): Session| async move { read(&c, &u, Query::Blocking).await }))
        .route("/network/blocking/pause", post(blocking_pause))
        .route("/network/blocking/resume", post(|State(c): State<Ctx>, Session(u, _): Session| async move { write(&c, &u, Action::BlockingResume).await }))
        .route("/network/blocking/refresh", post(|State(c): State<Ctx>, Session(u, _): Session| async move { write(&c, &u, Action::ListsRefresh).await }))
        .route("/network/lists", post(list_add))
        .route("/network/lists/{id}/toggle", post(list_toggle))
        .route("/network/lists/{id}", delete(|State(c): State<Ctx>, Session(u, _): Session, Path(id): Path<String>| async move { write(&c, &u, Action::ListRemove { id }).await }))
        .route("/network/rules", post(rule_add))
        .route("/network/rules/{id}", delete(|State(c): State<Ctx>, Session(u, _): Session, Path(id): Path<String>| async move { write(&c, &u, Action::RuleRemove { id }).await }))
        .route("/network/queries", get(query_log))
        .route("/network/queries/stream", get(query_stream))
        .route("/network/stats", get(stats))
        .route("/network/why", get(why))
        .route("/security/exposure", get(|State(c): State<Ctx>, Session(u, _): Session| async move { read(&c, &u, Query::Exposure).await }))
        .route("/security/exposure/{id}", post(exposure_set))
        .route("/security/blocked", get(|State(c): State<Ctx>, Session(u, _): Session| async move { read(&c, &u, Query::Blocked).await }).post(ban_add))
        .route("/security/blocked/remove", post(ban_remove))
        .route("/security/trusted", get(|State(c): State<Ctx>, Session(u, _): Session| async move { read(&c, &u, Query::Trusted).await }).post(trust_add))
        .route("/security/trusted/remove", post(trust_remove))
        .route("/security/check", get(|State(c): State<Ctx>, Session(u, _): Session| async move { read(&c, &u, Query::Check).await }))
        .route("/security/check/{id}/fix", post(check_fix))
        .route("/system/updates", get(|State(c): State<Ctx>, Session(u, _): Session| async move { read(&c, &u, Query::Updates).await }))
        .route("/system/updates/check", post(|State(c): State<Ctx>, Session(u, _): Session| async move { write(&c, &u, Action::UpdateCheck).await }))
        .route("/system/updates/{component}/{verb}", post(update_verb))
        .route("/system/backups", get(|State(c): State<Ctx>, Session(u, _): Session| async move { read(&c, &u, Query::Backups).await }))
        .route("/system/backups/now", post(backup_now))
        .route("/system/backups/{target}/test", post(|State(c): State<Ctx>, Session(u, _): Session, Path(target): Path<String>| async move { write(&c, &u, Action::BackupTest { target }).await }))
        .route("/system/alerts", get(|State(c): State<Ctx>, Session(u, _): Session| async move { read(&c, &u, Query::Alerts).await }))
        .route("/system/alerts/quiet", put(alert_quiet))
        .route("/system/alerts/{channel}/test", post(|State(c): State<Ctx>, Session(u, _): Session, Path(channel): Path<String>| async move { write(&c, &u, Action::AlertTest { channel }).await }))
        .route("/system/profile", get(|State(c): State<Ctx>, Session(u, _): Session| async move { read(&c, &u, Query::Profile).await }).post(profile_set))
        .route("/system/mcp", get(|State(c): State<Ctx>, Session(u, _): Session| async move { read(&c, &u, Query::McpClients).await }))
        .route("/system/mcp/{id}/revoke", post(|State(c): State<Ctx>, Session(u, _): Session, Path(id): Path<String>| async move { write(&c, &u, Action::McpRevoke { id }).await }))
        .route("/system/users", get(users_list).post(user_invite))
        .route("/system/users/{name}", put(user_update).delete(user_remove))
        .route("/system/audit", get(audit_log))
        .route("/search", get(search))
        .route("/undo", post(undo))
        .fallback(not_found_api);

    Router::new()
        .nest("/api", api)
        .fallback(static_files)
        .layer(middleware::from_fn_with_state(ctx.clone(), csrf))
        .layer(middleware::from_fn_with_state(ctx.clone(), host_guard))
        .layer(middleware::from_fn(security_headers))
        .with_state(ctx)
}
