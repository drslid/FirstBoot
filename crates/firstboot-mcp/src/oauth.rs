//! The OAuth 2.1 authorization server and the protected-resource metadata.
//!
//! Routes: `/.well-known/oauth-protected-resource[/mcp]` (RFC 9728), `/.well-known/oauth-authorization-server`
//! (RFC 8414), `/register` (RFC 7591, redirect URIs restricted to an allowlist), `/authorize` (consent
//! page: the owner signs in with the panel's password and a TOTP code), `/token` (authorization code
//! with PKCE S256, refresh with rotation and reuse detection) and `/revoke` (RFC 7009).

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::{json, Value};
use url::Url;

use crate::cimd::{self, CimdError};
use crate::config::{Scope, ScopeSet};
use crate::jwt::Claims;
use crate::standing::{self, Refusal};
use crate::state::{AppState, ClientInfo, CodeRecord, PendingAuth};
use crate::store::{ClientRecord, GrantRecord, RefreshError};
use crate::users::AuthError;
use crate::{redirect, util};

type St = State<Arc<AppState>>;

const PENDING_TTL: Duration = Duration::from_secs(600);
const PENDING_MAX: usize = 500;
const BODY_LIMIT: usize = 8 * 1024;

pub fn client_ip(h: &HeaderMap) -> String {
    h.get("x-real-ip")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<std::net::IpAddr>().ok())
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "local".into())
}

/// How a user name appears in the audit log. A name that is not a user may be a password pasted
/// into the wrong field, so only a short hash of it is written.
fn audit_user(st: &AppState, submitted: &str) -> String {
    match st.users.lookup(submitted) {
        Ok(Some(_)) => util::truncate_chars(submitted, 64),
        _ => format!(
            "unknown:{}",
            &util::sha256_hex(submitted.to_lowercase().as_bytes())[..12]
        ),
    }
}

/// "3 minutes ago", "2 days ago".
fn ago(secs: u64) -> String {
    let (n, unit) = match secs {
        0..=59 => return "just now".to_string(),
        60..=3599 => (secs / 60, "minute"),
        3600..=86_399 => (secs / 3600, "hour"),
        _ => (secs / 86_400, "day"),
    };
    format!("{n} {unit}{} ago", if n == 1 { "" } else { "s" })
}

fn json_response(status: StatusCode, body: Value) -> Response {
    let mut r = (status, body.to_string()).into_response();
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    r
}

fn oauth_error(status: StatusCode, code: &str, description: &str) -> Response {
    json_response(
        status,
        json!({"error": code, "error_description": description}),
    )
}

// ---------------------------------------------------------------- metadata

pub async fn protected_resource(State(st): St) -> Response {
    let mut scopes: Vec<&str> = Scope::ALL.iter().map(|s| s.as_str()).collect();
    scopes.sort();
    let body = json!({
        "resource": st.cfg.resource(),
        "authorization_servers": [st.cfg.issuer()],
        "scopes_supported": Scope::ALL.iter().map(|s| s.as_str()).collect::<Vec<_>>(),
        "bearer_methods_supported": ["header"],
        "resource_name": "FirstBoot",
    });
    cacheable(json_response(StatusCode::OK, body))
}

fn cacheable(mut r: Response) -> Response {
    let h = r.headers_mut();
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=300"),
    );
    h.remove(header::PRAGMA);
    r
}

pub async fn authorization_server(State(st): St) -> Response {
    let iss = st.cfg.issuer();
    let mut scopes: Vec<&str> = Scope::ALL.iter().map(|s| s.as_str()).collect();
    scopes.push("offline_access");
    let body = json!({
        "issuer": iss,
        "authorization_endpoint": format!("{iss}/authorize"),
        "token_endpoint": format!("{iss}/token"),
        "registration_endpoint": format!("{iss}/register"),
        "revocation_endpoint": format!("{iss}/revoke"),
        "scopes_supported": scopes,
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "token_endpoint_auth_methods_supported": ["none"],
        "revocation_endpoint_auth_methods_supported": ["none"],
        "code_challenge_methods_supported": ["S256"],
        "client_id_metadata_document_supported": true,
        "authorization_response_iss_parameter_supported": true,
    });
    cacheable(json_response(StatusCode::OK, body))
}

// ---------------------------------------------------------------- clients

/// Find a client by id: a registered one, or one described by a metadata document.
pub async fn resolve_client(st: &AppState, client_id: &str) -> Result<ClientInfo, &'static str> {
    if client_id.starts_with("https://") {
        let url = cimd::validate_client_id_url(&st.cfg, client_id)
            .map_err(|_| "unacceptable client_id URL")?;
        if let Some((at, info)) = st.cimd_cache.lock().unwrap().get(client_id) {
            if at.elapsed() < cimd::CACHE_TTL {
                return Ok(info.clone());
            }
        }
        let body = st.fetcher.fetch(&url).await.map_err(|e| match e {
            CimdError::Blocked => "the client_id host is not reachable",
            _ => "the client metadata document could not be fetched",
        })?;
        let info = cimd::parse_document(&st.cfg, &url, &body)
            .map_err(|_| "the client metadata document is not acceptable")?;
        let mut cache = st.cimd_cache.lock().unwrap();
        cache.retain(|_, (at, _)| at.elapsed() < cimd::CACHE_TTL);
        if cache.len() >= cimd::CACHE_MAX {
            cache.clear();
        }
        cache.insert(client_id.to_string(), (Instant::now(), info.clone()));
        Ok(info)
    } else {
        match st.clients.client(client_id) {
            Some(c) if !c.disabled => Ok(ClientInfo {
                client_id: c.client_id,
                name: c.client_name,
                redirect_uris: c.redirect_uris,
                created_at: Some(c.created_at),
            }),
            _ => Err("unknown client"),
        }
    }
}

pub async fn register(State(st): St, headers: HeaderMap, body: Bytes) -> Response {
    let ip = client_ip(&headers);
    if !st.reg_limiter.allow(&ip) || !st.reg_global_limiter.allow("all") {
        return oauth_error(
            StatusCode::TOO_MANY_REQUESTS,
            "temporarily_unavailable",
            "too many registrations",
        );
    }
    if body.len() > BODY_LIMIT {
        return oauth_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "invalid_client_metadata",
            "the request is too large",
        );
    }
    let bad = |m: &str| oauth_error(StatusCode::BAD_REQUEST, "invalid_client_metadata", m);
    let Ok(Value::Object(doc)) = serde_json::from_slice::<Value>(&body) else {
        return bad("the body must be a JSON object");
    };
    let Some(uris) = doc
        .get("redirect_uris")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty() && a.len() <= 10)
    else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            "redirect_uris needs 1 to 10 entries",
        );
    };
    let mut redirect_uris = vec![];
    for u in uris {
        match u.as_str() {
            Some(s) if redirect::allowed(&st.cfg, s) => redirect_uris.push(s.to_string()),
            Some(s) if redirect::is_chatgpt_callback_uri(s) => {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_redirect_uri",
                    "this ChatGPT callback address is not enabled on this server: use https://chatgpt.com/connector_platform_oauth_redirect, or ask the owner to allow this exact address",
                )
            }
            _ => {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_redirect_uri",
                    "this redirect URI is not accepted by this server",
                )
            }
        }
    }
    if let Some(m) = doc
        .get("token_endpoint_auth_method")
        .and_then(Value::as_str)
    {
        if m != "none" {
            return bad("only token_endpoint_auth_method \"none\" is supported");
        }
    }
    for (key, allowed) in [
        ("grant_types", ["authorization_code", "refresh_token"]),
        ("response_types", ["code", "code"]),
    ] {
        if let Some(v) = doc.get(key) {
            let ok = v.as_array().is_some_and(|a| {
                a.iter()
                    .all(|x| x.as_str().is_some_and(|s| allowed.contains(&s)))
            });
            if !ok {
                return bad(&format!("unsupported {key}"));
            }
        }
    }
    let name = doc
        .get("client_name")
        .and_then(Value::as_str)
        .map(cimd::sanitize_name)
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| "Unnamed client".to_string());
    // The same assistant registering again gets the same client back.
    let existing = st.clients.read(|f| {
        f.clients
            .iter()
            .find(|c| {
                c.kind == "dcr"
                    && !c.disabled
                    && c.client_name == name
                    && c.redirect_uris == redirect_uris
            })
            .cloned()
    });
    let rec = match existing {
        Some(r) => r,
        None => {
            let rec = ClientRecord {
                client_id: util::random_token::<16>("fbc_"),
                client_name: name.clone(),
                redirect_uris: redirect_uris.clone(),
                kind: "dcr".into(),
                created_at: util::now(),
                disabled: false,
            };
            if st
                .clients
                .add_client(rec.clone(), st.cfg.max_clients)
                .is_err()
            {
                return oauth_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "server_error",
                    "could not store the client",
                );
            }
            st.audit.log_public("client_registered", &ip, json!({"client_id": rec.client_id, "client": name, "ip": ip, "redirect_uris": redirect_uris}));
            rec
        }
    };
    json_response(
        StatusCode::CREATED,
        json!({
            "client_id": rec.client_id,
            "client_id_issued_at": rec.created_at,
            "client_name": rec.client_name,
            "redirect_uris": rec.redirect_uris,
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
        }),
    )
}

// ---------------------------------------------------------------- authorize

fn parse_params(raw: &str) -> Result<HashMap<String, String>, ()> {
    let mut m = HashMap::new();
    for (k, v) in url::form_urlencoded::parse(raw.as_bytes()) {
        if m.insert(k.into_owned(), v.into_owned()).is_some() {
            return Err(());
        }
    }
    Ok(m)
}

fn page(status: StatusCode, nonce: &str, body_html: &str) -> Response {
    let html = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<meta name=\"robots\" content=\"noindex\"><title>FirstBoot</title><style nonce=\"{nonce}\">{CSS}</style></head><body><main>{body_html}</main></body></html>"
    );
    let mut r = (status, html).into_response();
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert("x-frame-options", HeaderValue::from_static("DENY"));
    let csp = format!(
        "default-src 'none'; style-src 'nonce-{nonce}'; frame-ancestors 'none'; base-uri 'none'"
    );
    if let Ok(v) = HeaderValue::from_str(&csp) {
        h.insert("content-security-policy", v);
    }
    r
}

fn error_page(status: StatusCode, message: &str) -> Response {
    let nonce = util::random_token::<12>("");
    page(
        status,
        &nonce,
        &format!(
            "<p class=\"boot\"><span class=\"tag fail\">[FAIL]</span> FirstBoot</p><h1>This connection cannot continue</h1><p>{}</p><p class=\"muted\">Nothing was shared. You can close this page.</p>",
            util::html_escape(message)
        ),
    )
}

fn redirect_with(redirect_uri: &str, params: &[(&str, &str)]) -> Response {
    let Ok(mut u) = Url::parse(redirect_uri) else {
        return error_page(
            StatusCode::BAD_REQUEST,
            "The redirect address is not valid.",
        );
    };
    {
        let mut q = u.query_pairs_mut();
        for (k, v) in params {
            q.append_pair(k, v);
        }
    }
    let mut r = StatusCode::SEE_OTHER.into_response();
    if let Ok(v) = HeaderValue::from_str(u.as_str()) {
        r.headers_mut().insert(header::LOCATION, v);
    }
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    r
}

fn error_redirect(
    st: &AppState,
    redirect_uri: &str,
    state: Option<&str>,
    code: &str,
    description: &str,
) -> Response {
    let iss = st.cfg.issuer();
    let mut p = vec![
        ("error", code),
        ("error_description", description),
        ("iss", iss.as_str()),
    ];
    if let Some(s) = state {
        p.push(("state", s));
    }
    redirect_with(redirect_uri, &p)
}

fn valid_challenge(s: &str) -> bool {
    (43..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

pub async fn authorize_get(State(st): St, headers: HeaderMap, uri: axum::http::Uri) -> Response {
    let ip = client_ip(&headers);
    if !st.ip_limiter.allow(&format!("authz:{ip}")) {
        return error_page(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many requests. Wait a minute.",
        );
    }
    let Ok(q) = parse_params(uri.query().unwrap_or("")) else {
        return error_page(StatusCode::BAD_REQUEST, "The request repeats a parameter.");
    };
    // Until the client and its redirect address are checked, errors are shown, never redirected.
    let Some(client_id) = q.get("client_id") else {
        return error_page(StatusCode::BAD_REQUEST, "The request has no client_id.");
    };
    let client = match resolve_client(&st, client_id).await {
        Ok(c) => c,
        Err(m) => {
            st.audit.log_public(
                "authorize_refused",
                &ip,
                json!({"why": m, "client_id": client_id, "ip": ip}),
            );
            return error_page(
                StatusCode::BAD_REQUEST,
                "This client is not known to this server.",
            );
        }
    };
    let Some(redirect_uri) = q
        .get("redirect_uri")
        .filter(|r| redirect::matches(&client.redirect_uris, r))
    else {
        st.audit.log_public(
            "authorize_refused",
            &ip,
            json!({"why": "redirect_uri", "client_id": client_id, "ip": ip}),
        );
        return error_page(
            StatusCode::BAD_REQUEST,
            "The redirect address does not match the one registered for this client.",
        );
    };
    let state = q
        .get("state")
        .map(String::as_str)
        .filter(|s| s.len() <= 512);
    let fail = |code: &str, d: &str| error_redirect(&st, redirect_uri, state, code, d);
    if q.get("response_type").map(String::as_str) != Some("code") {
        return fail(
            "unsupported_response_type",
            "only response_type=code is supported",
        );
    }
    let Some(challenge) = q.get("code_challenge").filter(|c| valid_challenge(c)) else {
        return fail("invalid_request", "a PKCE code_challenge is required");
    };
    if q.get("code_challenge_method").map(String::as_str) != Some("S256") {
        return fail("invalid_request", "code_challenge_method must be S256");
    }
    if let Some(r) = q.get("resource") {
        if *r != st.cfg.resource() {
            return fail("invalid_target", "the resource is not this server");
        }
    }
    let requested_raw = q.get("scope").map(String::as_str).unwrap_or("");
    let requested = ScopeSet::parse(requested_raw);
    let offline = requested_raw
        .split_whitespace()
        .any(|s| s == "offline_access");

    let id = util::random_token::<24>("");
    // Shown on the page. It is a hint, not a proof: a client that registers with the same name and
    // addresses is given the same client ID, and the vendors' metadata documents are shared by every
    // customer, so a known client is not trusted more: the owner confirms every request.
    let known_client = st.clients.has_grant(&client.client_id);
    {
        let mut m = st.pending.lock().unwrap();
        m.retain(|_, p| p.created.elapsed() < PENDING_TTL);
        if m.len() >= PENDING_MAX {
            return error_page(
                StatusCode::SERVICE_UNAVAILABLE,
                "The server is busy. Try again in a few minutes.",
            );
        }
        m.insert(
            id.clone(),
            PendingAuth {
                client: client.clone(),
                redirect_uri: redirect_uri.clone(),
                state: state.map(str::to_string),
                challenge: challenge.clone(),
                requested,
                offline,
                created: Instant::now(),
                started_at: util::now(),
                known_client,
            },
        );
    }
    st.audit.log_public(
        "authorize_started",
        &ip,
        json!({"client_id": client.client_id, "client": client.name, "redirect_uri": redirect_uri, "known_client": known_client, "ip": ip}),
    );
    let p = st.pending.lock().unwrap();
    let pending = p.get(&id).expect("just inserted");
    consent(&st, &id, pending, None, StatusCode::OK)
}

fn consent(
    st: &AppState,
    id: &str,
    p: &PendingAuth,
    error: Option<&str>,
    status: StatusCode,
) -> Response {
    let nonce = util::random_token::<12>("");
    let now = util::now();
    let registered = match p.client.created_at {
        Some(t) => format!("{} ({})", util::rfc3339(t), ago(now.saturating_sub(t))),
        None => "not registered here: described by the document at its client ID".to_string(),
    };
    let history = if p.known_client {
        "You approved an app with this client ID before."
    } else {
        "Nothing with this client ID was ever approved on this server: it is new."
    };
    let mut boxes = String::new();
    for s in Scope::ALL {
        let checked = if s == Scope::Read {
            " checked disabled"
        } else {
            ""
        };
        let hint = if p.requested.allows(s) && s != Scope::Read && !p.requested.is_empty() {
            " <span class=\"muted\">(asked for)</span>"
        } else {
            ""
        };
        boxes.push_str(&format!(
            "<label class=\"scope\"><input type=\"checkbox\" name=\"scope\" value=\"{0}\"{checked}> <b>{0}</b>{hint}<span class=\"muted\">{1}</span></label>",
            s.as_str(),
            util::html_escape(s.describe())
        ));
    }
    let err = error
        .map(|e| {
            format!(
                "<p class=\"boot\" role=\"alert\"><span class=\"tag fail\">[FAIL]</span> {}</p>",
                util::html_escape(e)
            )
        })
        .unwrap_or_default();
    let body = format!(
        "<p class=\"boot\"><span class=\"tag ok\">[ OK ]</span> FirstBoot<span class=\"cursor\">▍</span></p>\
<h1>Connect \"{name}\" to your server</h1>\
<p>An app that calls itself \"{name}\" (it chose that name, FirstBoot cannot check it) asks to use the FirstBoot server at <b>{issuer}</b>.</p>\
<dl>\
<dt>After you allow it, the code goes to</dt><dd class=\"mono\">{redirect}</dd>\
<dt>Client ID</dt><dd class=\"mono\">{client_id}</dd>\
<dt>Registered</dt><dd>{registered}</dd>\
<dt>History</dt><dd>{history}</dd>\
<dt>This request reached the server</dt><dd>{started} ({started_ago})</dd>\
</dl>\
{err}\
<form method=\"post\" action=\"/authorize\" autocomplete=\"off\">\
<input type=\"hidden\" name=\"req\" value=\"{id}\">\
<fieldset class=\"warn\"><legend>Check before you allow</legend>\
<p>Allow this only if you started it yourself, just now, from the assistant you use (for example by adding FirstBoot as a connector). If someone sent you this page, or you did not click anything, press Deny: whoever controls that app would get access to this server.</p>\
<label><input type=\"checkbox\" name=\"confirm\" value=\"yes\" required> I started this connection myself, just now, and I recognise the address above.</label></fieldset>\
<fieldset><legend>What it may do</legend>{boxes}<p class=\"muted\">Reading is always included. Pick more only if you want the assistant to change things. Changes to access and the firewall still need your approval each time.</p></fieldset>\
<fieldset><legend>Sign in with your FirstBoot panel account</legend>\
<label>User name<input name=\"username\" type=\"text\" autocomplete=\"username\" required maxlength=\"64\"></label>\
<label>Password<input name=\"password\" type=\"password\" autocomplete=\"current-password\" required maxlength=\"256\"></label>\
<label>Authenticator code<input name=\"totp\" type=\"text\" inputmode=\"numeric\" autocomplete=\"one-time-code\" pattern=\"[0-9 ]{{6,7}}\" required maxlength=\"7\"></label>\
</fieldset>\
<div class=\"row\"><button type=\"submit\" name=\"action\" value=\"approve\" class=\"primary\">Allow</button><button type=\"submit\" name=\"action\" value=\"deny\" formnovalidate>Deny</button></div>\
</form>\
<p class=\"muted\">You can end this access at any time: <span class=\"mono\">firstboot mcp clients</span> and <span class=\"mono\">firstboot mcp revoke</span>, or in the panel.</p>",
        name = util::html_escape(&p.client.name),
        issuer = util::html_escape(&st.cfg.issuer()),
        redirect = util::html_escape(&p.redirect_uri),
        client_id = util::html_escape(&p.client.client_id),
        registered = util::html_escape(&registered),
        started = util::rfc3339(p.started_at),
        started_ago = ago(now.saturating_sub(p.started_at)),
    );
    page(status, &nonce, &body)
}

pub async fn authorize_post(State(st): St, headers: HeaderMap, body: Bytes) -> Response {
    let ip = client_ip(&headers);
    if body.len() > BODY_LIMIT {
        return error_page(StatusCode::PAYLOAD_TOO_LARGE, "The request is too large.");
    }
    if !st.ip_limiter.allow(&format!("authz:{ip}")) {
        return error_page(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many requests. Wait a minute.",
        );
    }
    let pairs: Vec<(String, String)> = url::form_urlencoded::parse(&body).into_owned().collect();
    let get = |k: &str| pairs.iter().find(|(a, _)| a == k).map(|(_, v)| v.as_str());
    let Some(req) = get("req") else {
        return error_page(
            StatusCode::BAD_REQUEST,
            "This sign-in page expired. Start again from the assistant.",
        );
    };
    let (redirect_uri, state_param, client_name, client_id) = {
        let m = st.pending.lock().unwrap();
        match m.get(req).filter(|p| p.created.elapsed() < PENDING_TTL) {
            Some(p) => (
                p.redirect_uri.clone(),
                p.state.clone(),
                p.client.name.clone(),
                p.client.client_id.clone(),
            ),
            None => {
                return error_page(
                    StatusCode::BAD_REQUEST,
                    "This sign-in page expired. Start again from the assistant.",
                )
            }
        }
    };
    if get("action") == Some("deny") {
        st.pending.lock().unwrap().remove(req);
        st.audit.log_public(
            "authorize_denied",
            &ip,
            json!({"client_id": client_id, "client": client_name, "ip": ip}),
        );
        return error_redirect(
            &st,
            &redirect_uri,
            state_param.as_deref(),
            "access_denied",
            "the owner denied the request",
        );
    }
    let username = get("username").unwrap_or("").to_string();
    let attempt = |msg: &str, status: StatusCode| {
        let m = st.pending.lock().unwrap();
        match m.get(req) {
            Some(p) => consent(&st, req, p, Some(msg), status),
            None => error_page(
                StatusCode::BAD_REQUEST,
                "This sign-in page expired. Start again from the assistant.",
            ),
        }
    };
    // Whoever approves says that they started this connection. This costs no sign-in attempt.
    if get("confirm") != Some("yes") {
        return attempt(
            "Tick the box to confirm that you started this connection yourself, or press Deny.",
            StatusCode::BAD_REQUEST,
        );
    }
    // Sign-in attempts are limited per address, per user name and overall, whatever the outcome.
    let (ip_key, user_key) = (
        format!("ip:{ip}"),
        format!("user:{}", username.to_lowercase()),
    );
    let throttled = !st.login_global_limiter.allow("all")
        || !st.login_limiter.allow(&ip_key)
        || !st.login_limiter.allow(&user_key);
    if throttled {
        st.audit.log_public(
            "login_throttled",
            &ip,
            json!({"user": audit_user(&st, &username), "ip": ip}),
        );
        return attempt(
            "Too many attempts. Try again later.",
            StatusCode::TOO_MANY_REQUESTS,
        );
    }
    // Hashing a password takes tens of milliseconds and some memory: keep it off the async workers.
    let verified = {
        let (st2, user_name) = (st.clone(), username.clone());
        let (password, totp) = (
            get("password").unwrap_or("").to_string(),
            get("totp").unwrap_or("").to_string(),
        );
        tokio::task::spawn_blocking(move || {
            st2.users.verify(&user_name, &password, &totp, util::now())
        })
        .await
        .unwrap_or(Err(AuthError::Unavailable))
    };
    let user = match verified {
        Ok(u) => {
            // A sign-in that worked is no guessing: give back what it took from the limits.
            st.login_global_limiter.refund("all");
            st.login_limiter.refund(&ip_key);
            st.login_limiter.refund(&user_key);
            u
        }
        Err(AuthError::Locked { retry_after }) => {
            st.audit.log_public(
                "login_throttled",
                &ip,
                json!({"user": audit_user(&st, &username), "client_id": client_id, "ip": ip, "locked_seconds": retry_after}),
            );
            return attempt(
                "Too many attempts. Try again later.",
                StatusCode::TOO_MANY_REQUESTS,
            );
        }
        Err(AuthError::Unavailable) => {
            return attempt(
                "Sign-in is not available right now. Try again later.",
                StatusCode::SERVICE_UNAVAILABLE,
            );
        }
        Err(AuthError::Invalid) => {
            st.audit.log_public(
                "login_failed",
                &ip,
                json!({"user": audit_user(&st, &username), "client_id": client_id, "ip": ip}),
            );
            st.note_denied();
            return attempt(
                "Sign-in failed. Check the user name, the password and the code.",
                StatusCode::UNAUTHORIZED,
            );
        }
    };
    let pending = match st.pending.lock().unwrap().remove(req) {
        Some(p) => p,
        None => {
            return error_page(
                StatusCode::BAD_REQUEST,
                "This sign-in page expired. Start again from the assistant.",
            )
        }
    };
    let chosen: Vec<Scope> = pairs
        .iter()
        .filter(|(k, _)| k == "scope")
        .filter_map(|(_, v)| v.parse().ok())
        .collect();
    let mut scopes = ScopeSet(chosen).intersect(&user.role.max_scopes());
    if !scopes.allows(Scope::Read) {
        scopes.0.push(Scope::Read);
        scopes.0.sort();
    }
    let code = util::random_token::<32>("");
    st.codes.lock().unwrap().insert(
        code.clone(),
        CodeRecord {
            client_id: pending.client.client_id.clone(),
            client_name: pending.client.name.clone(),
            redirect_uri: pending.redirect_uri.clone(),
            challenge: pending.challenge.clone(),
            scopes: scopes.clone(),
            user: user.username.clone(),
            role: user.role,
            cred_version: user.cred_version.clone(),
            expires: util::now() + st.cfg.code_ttl,
        },
    );
    st.audit.log(
        "authorize_approved",
        json!({"client_id": pending.client.client_id, "client": pending.client.name, "user": user.username, "role": user.role.as_str(), "scopes": scopes.to_param(), "ip": ip}),
    );
    let iss = st.cfg.issuer();
    let mut p = vec![("code", code.as_str()), ("iss", iss.as_str())];
    if let Some(s) = pending.state.as_deref() {
        p.push(("state", s));
    }
    redirect_with(&pending.redirect_uri, &p)
}

// ---------------------------------------------------------------- token

fn token_response(access: &str, refresh: &str, ttl: u64, scope: &str) -> Response {
    json_response(
        StatusCode::OK,
        json!({"access_token": access, "token_type": "Bearer", "expires_in": ttl, "refresh_token": refresh, "scope": scope}),
    )
}

fn mint(st: &AppState, user: &str, client_id: &str, grant_id: &str, scopes: &ScopeSet) -> String {
    let now = util::now();
    st.signer.sign(&Claims {
        iss: st.cfg.issuer(),
        sub: user.to_string(),
        aud: st.cfg.resource(),
        exp: now + st.cfg.access_ttl,
        iat: now,
        nbf: now,
        jti: util::random_token::<12>(""),
        scope: scopes.to_param(),
        client_id: client_id.to_string(),
        grant: grant_id.to_string(),
    })
}

pub async fn token(State(st): St, headers: HeaderMap, body: Bytes) -> Response {
    let ip = client_ip(&headers);
    if !st.ip_limiter.allow(&format!("token:{ip}")) {
        return oauth_error(
            StatusCode::TOO_MANY_REQUESTS,
            "temporarily_unavailable",
            "too many requests",
        );
    }
    let is_form = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("application/x-www-form-urlencoded"));
    if !is_form || body.len() > BODY_LIMIT {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "send application/x-www-form-urlencoded, at most 8 KB",
        );
    }
    let Ok(p) = parse_params(&String::from_utf8_lossy(&body)) else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "a parameter is repeated",
        );
    };
    let Some(client_id) = p.get("client_id") else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_client",
            "client_id is required (public clients only)",
        );
    };
    if p.contains_key("client_secret") || p.contains_key("client_assertion") {
        return oauth_error(
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            "this server has public clients only: use PKCE",
        );
    }
    if let Some(r) = p.get("resource") {
        if *r != st.cfg.resource() {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_target",
                "the resource is not this server",
            );
        }
    }
    // A client that was disabled by the owner cannot get tokens any more.
    if let Some(c) = st.clients.client(client_id) {
        if c.disabled {
            return oauth_error(
                StatusCode::UNAUTHORIZED,
                "invalid_client",
                "this client is disabled",
            );
        }
    }
    match p.get("grant_type").map(String::as_str) {
        Some("authorization_code") => code_grant(&st, &p, client_id, &ip),
        Some("refresh_token") => refresh_grant(&st, &p, client_id, &ip),
        _ => oauth_error(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "use authorization_code or refresh_token",
        ),
    }
}

fn code_grant(st: &AppState, p: &HashMap<String, String>, client_id: &str, ip: &str) -> Response {
    let invalid = |d: &str| oauth_error(StatusCode::BAD_REQUEST, "invalid_grant", d);
    let (Some(code), Some(redirect_uri), Some(verifier)) =
        (p.get("code"), p.get("redirect_uri"), p.get("code_verifier"))
    else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "code, redirect_uri and code_verifier are required",
        );
    };
    let now = util::now();
    let rec = st.codes.lock().unwrap().remove(code.as_str());
    let Some(rec) = rec else {
        // A code that was already used: revoke what it produced.
        let reused = st
            .used_codes
            .lock()
            .unwrap()
            .get(code.as_str())
            .map(|(g, _)| g.clone());
        if let Some(g) = reused {
            if st.clients.revoke_grant(&g) {
                st.audit.log("code_reuse", json!({"grant": g, "ip": ip}));
            }
        }
        return invalid("the code is not valid");
    };
    if rec.expires < now || rec.client_id != client_id || rec.redirect_uri != *redirect_uri {
        return invalid("the code is not valid for this request");
    }
    if !valid_challenge(verifier)
        || !util::ct_eq(
            util::b64(&sha2_digest(verifier)).as_bytes(),
            rec.challenge.as_bytes(),
        )
    {
        st.audit
            .log_public("pkce_failed", ip, json!({"client_id": client_id, "ip": ip}));
        return invalid("the code_verifier does not match");
    }
    let grant = GrantRecord {
        grant_id: util::random_token::<12>("g_"),
        client_id: rec.client_id.clone(),
        client_name: rec.client_name.clone(),
        user: rec.user.clone(),
        role: rec.role,
        scopes: rec.scopes.0.clone(),
        apps: vec![],
        created_at: now,
        last_used_at: Some(now),
        revoked_at: None,
        refresh_current: None,
        refresh_previous: vec![],
        refresh_expires_at: 0,
        cred_version: Some(rec.cred_version.clone()),
    };
    let grant_id = grant.grant_id.clone();
    let refresh = match st.clients.create_grant(grant, st.cfg.refresh_ttl) {
        Ok(t) => t,
        Err(_) => {
            return oauth_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "could not store the grant",
            )
        }
    };
    {
        let mut u = st.used_codes.lock().unwrap();
        u.retain(|_, (_, exp)| *exp > now);
        u.insert(code.clone(), (grant_id.clone(), now + 600));
    }
    st.audit.log(
        "token_issued",
        json!({"grant": grant_id, "client_id": rec.client_id, "client": rec.client_name, "user": rec.user, "scopes": rec.scopes.to_param(), "ip": ip}),
    );
    let access = mint(st, &rec.user, &rec.client_id, &grant_id, &rec.scopes);
    token_response(&access, &refresh, st.cfg.access_ttl, &rec.scopes.to_param())
}

fn sha2_digest(s: &str) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(s.as_bytes()).into()
}

fn refresh_grant(
    st: &AppState,
    p: &HashMap<String, String>,
    client_id: &str,
    ip: &str,
) -> Response {
    let Some(presented) = p.get("refresh_token") else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "refresh_token is required",
        );
    };
    // Same check as on every request, before the token is rotated: a refresh must not outlive the
    // standing of the user (and a refusal because users.json is unreadable must not cost the
    // client its token).
    if let Some(grant) = st.clients.grant_for_refresh(presented, client_id) {
        match standing::enforce(st, &grant, ip) {
            Ok(()) => {}
            Err(Refusal::Revoked(_)) => {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "the refresh token is not valid",
                )
            }
            Err(Refusal::Unavailable) => {
                return oauth_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "temporarily_unavailable",
                    "try again later",
                )
            }
        }
    }
    match st
        .clients
        .rotate_refresh(presented, client_id, st.cfg.refresh_ttl)
    {
        Ok((grant, new_refresh)) => {
            let granted = grant.effective_scopes();
            let scopes = match p.get("scope") {
                None => granted,
                Some(s) => {
                    let asked = ScopeSet::parse(s);
                    if asked.0.iter().any(|x| !granted.allows(*x)) {
                        return oauth_error(
                            StatusCode::BAD_REQUEST,
                            "invalid_scope",
                            "the scope is wider than the grant",
                        );
                    }
                    asked
                }
            };
            st.audit.log(
                "token_refreshed",
                json!({"grant": grant.grant_id, "client_id": client_id, "ip": ip}),
            );
            let access = mint(st, &grant.user, &grant.client_id, &grant.grant_id, &scopes);
            token_response(&access, &new_refresh, st.cfg.access_ttl, &scopes.to_param())
        }
        Err(RefreshError::Reuse { grant_id }) => {
            st.audit.log(
                "refresh_reuse_detected",
                json!({"grant": grant_id, "client_id": client_id, "ip": ip}),
            );
            st.note_denied();
            oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                "the refresh token is not valid",
            )
        }
        Err(RefreshError::Invalid) => oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "the refresh token is not valid",
        ),
    }
}

// ---------------------------------------------------------------- revoke

pub async fn revoke(State(st): St, headers: HeaderMap, body: Bytes) -> Response {
    let ip = client_ip(&headers);
    if !st.ip_limiter.allow(&format!("token:{ip}")) {
        return oauth_error(
            StatusCode::TOO_MANY_REQUESTS,
            "temporarily_unavailable",
            "too many requests",
        );
    }
    if body.len() <= BODY_LIMIT {
        if let Ok(p) = parse_params(&String::from_utf8_lossy(&body)) {
            if let (Some(token), Some(client_id)) = (p.get("token"), p.get("client_id")) {
                let hash = util::sha256_hex(token.as_bytes());
                let by_refresh = st.clients.read(|f| {
                    f.grants
                        .iter()
                        .find(|g| {
                            g.client_id == *client_id
                                && (g.refresh_current.as_deref() == Some(hash.as_str())
                                    || g.refresh_previous.contains(&hash))
                        })
                        .map(|g| g.grant_id.clone())
                });
                let by_access = st
                    .verifier
                    .verify(token, &st.cfg.issuer(), &st.cfg.resource(), util::now())
                    .ok()
                    .filter(|c| c.client_id == *client_id)
                    .map(|c| c.grant);
                if let Some(g) = by_refresh.or(by_access) {
                    if st.clients.revoke_grant(&g) {
                        st.audit.log(
                            "grant_revoked",
                            json!({"grant": g, "client_id": client_id, "by": "client", "ip": ip}),
                        );
                    }
                }
            }
        }
    }
    // RFC 7009: the answer is the same whether or not the token existed.
    json_response(StatusCode::OK, json!({}))
}

// ---------------------------------------------------------------- consent page style

const CSS: &str = ":root{color-scheme:dark}body{margin:0;background:#0A100D;color:#E7F0EA;font:16px/1.5 system-ui,-apple-system,'Segoe UI',sans-serif}\
main{max-width:34rem;margin:0 auto;padding:2rem 1.25rem}h1{font-size:1.35rem;margin:.5rem 0 1rem}\
.boot{font-family:ui-monospace,Menlo,Consolas,monospace;margin:0}.tag{margin-right:.5rem}.ok{color:#4FE3A1}.fail{color:#FF6B6B}.cursor{color:#4FE3A1;margin-left:.25rem}\
.muted{color:#8FA398;font-size:.9rem;display:block}.mono{font-family:ui-monospace,Menlo,Consolas,monospace}\
fieldset{border:1px solid #22312A;background:#101814;border-radius:10px;margin:1rem 0;padding:1rem}legend{padding:0 .4rem;color:#8FA398}\
label{display:block;margin:.6rem 0}label.scope{margin:.5rem 0}input[type=text],input[type=password]{display:block;width:100%;box-sizing:border-box;margin-top:.25rem;padding:.6rem;background:#16201B;color:#E7F0EA;border:1px solid #22312A;border-radius:8px;font:inherit}\
input:focus-visible,button:focus-visible{outline:2px solid #5CC8F0;outline-offset:2px}.row{display:flex;gap:.75rem}\
button{flex:1;padding:.7rem 1rem;border-radius:8px;border:1px solid #22312A;background:#16201B;color:#E7F0EA;font:inherit;cursor:pointer}button.primary{background:#4FE3A1;color:#0A100D;border-color:#4FE3A1;font-weight:600}\
dl{margin:1rem 0;padding:.75rem 1rem;border:1px solid #22312A;border-radius:10px;background:#101814}dt{color:#8FA398;font-size:.85rem;margin-top:.6rem}dt:first-child{margin-top:0}dd{margin:0;overflow-wrap:anywhere}\
fieldset.warn{border-color:#FFB454}fieldset.warn legend{color:#FFB454}input[type=checkbox]{margin-right:.4rem}";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_parameters_are_refused() {
        assert!(parse_params("a=1&b=2").is_ok());
        assert!(parse_params("client_id=a&client_id=b").is_err());
    }

    #[test]
    fn pkce_challenge_shape() {
        assert!(valid_challenge(&"a".repeat(43)));
        assert!(!valid_challenge(&"a".repeat(42)));
        assert!(!valid_challenge(&format!("{}!", "a".repeat(43))));
    }

    #[test]
    fn ip_header_is_parsed_not_trusted_blindly() {
        let mut h = HeaderMap::new();
        h.insert("x-real-ip", HeaderValue::from_static("203.0.113.9"));
        assert_eq!(client_ip(&h), "203.0.113.9");
        h.insert("x-real-ip", HeaderValue::from_static("evil\"; drop"));
        assert_eq!(client_ip(&h), "local");
    }
}
