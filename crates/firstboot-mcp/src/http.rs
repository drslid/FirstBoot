//! The HTTP surface: the router, the gate in front of every route and the MCP entry point.
//!
//! Only these routes exist: `/mcp`, the two metadata documents, `/authorize`, `/token`,
//! `/register` and `/revoke`. Everything else answers 404 with an empty body.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::Router;
use rmcp::transport::streamable_http_server::session::never::NeverSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use serde_json::{json, Value};

use crate::config::{Scope, ScopeSet};
use crate::handler::McpHandler;
use crate::oauth::{self, client_ip};
use crate::state::{AppState, Principal};
use crate::{tools, util};

/// Largest JSON-RPC request body.
pub const MAX_BODY: usize = 64 * 1024;

const ROUTES: &[&str] = &[
    "/mcp",
    "/.well-known/oauth-protected-resource",
    "/.well-known/oauth-protected-resource/mcp",
    "/.well-known/oauth-authorization-server",
    "/authorize",
    "/token",
    "/register",
    "/revoke",
];

type McpService = StreamableHttpService<McpHandler, NeverSessionManager>;

#[derive(Clone)]
struct Shared {
    st: Arc<AppState>,
    mcp: McpService,
}

pub fn router(st: Arc<AppState>) -> Router {
    let mut hosts = vec![st.cfg.host_authority()];
    hosts.extend(st.cfg.extra_hosts.iter().cloned());
    let config = StreamableHttpServerConfig::default()
        .with_legacy_session_mode(false)
        .with_json_response(true)
        .with_sse_keep_alive(None)
        .with_allowed_hosts(hosts)
        .with_max_request_body_bytes(MAX_BODY);
    let handler_state = st.clone();
    let mcp = StreamableHttpService::new(
        move || {
            Ok(McpHandler {
                state: handler_state.clone(),
            })
        },
        Arc::new(NeverSessionManager::default()),
        config,
    );

    let oauth_routes: Router = Router::new()
        .route(
            "/.well-known/oauth-protected-resource",
            get(oauth::protected_resource),
        )
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            get(oauth::protected_resource),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(oauth::authorization_server),
        )
        .route(
            "/authorize",
            get(oauth::authorize_get).post(oauth::authorize_post),
        )
        .route("/token", post(oauth::token))
        .route("/register", post(oauth::register))
        .route("/revoke", post(oauth::revoke))
        .with_state(st.clone());
    let mcp_routes: Router = Router::new()
        .route("/mcp", any(mcp_entry))
        .with_state(Shared {
            st: st.clone(),
            mcp,
        });

    oauth_routes
        .merge(mcp_routes)
        .fallback(|| async { StatusCode::NOT_FOUND })
        .layer(middleware::from_fn_with_state(st, gate))
}

fn host_ok(st: &AppState, headers: &HeaderMap) -> bool {
    let Some(host) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let host = host.to_ascii_lowercase();
    host == st.cfg.host_authority()
        || st
            .cfg
            .extra_hosts
            .iter()
            .any(|h| h.eq_ignore_ascii_case(&host))
}

/// Host and Origin checks, the panic switch and the security headers, for every request.
async fn gate(State(st): State<Arc<AppState>>, req: Request, next: Next) -> Response {
    let path = req.uri().path().to_string();
    let known = ROUTES.contains(&path.as_str());
    let mut resp = if !known || !host_ok(&st, req.headers()) {
        StatusCode::NOT_FOUND.into_response()
    } else if req
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|o| o != st.cfg.issuer())
    {
        // No cross-origin use: assistants call from servers and send no Origin.
        StatusCode::FORBIDDEN.into_response()
    } else if st.is_disabled() {
        let mut r = (
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error": "temporarily_unavailable"}).to_string(),
        )
            .into_response();
        r.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        r.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("300"));
        r
    } else {
        next.run(req).await
    };
    let h = resp.headers_mut();
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.entry(header::CACHE_CONTROL)
        .or_insert(HeaderValue::from_static("no-store"));
    h.insert(
        header::STRICT_TRANSPORT_SECURITY,
        HeaderValue::from_static("max-age=63072000; includeSubDomains"),
    );
    resp
}

fn challenge(st: &AppState, error: Option<(&str, &str)>, scope: Option<&str>) -> String {
    let mut parts = vec!["Bearer realm=\"firstboot\"".to_string()];
    if let Some((e, d)) = error {
        parts.push(format!("error=\"{e}\""));
        parts.push(format!("error_description=\"{d}\""));
    }
    if let Some(s) = scope {
        parts.push(format!("scope=\"{s}\""));
    }
    parts.push(format!(
        "resource_metadata=\"{}/.well-known/oauth-protected-resource/mcp\"",
        st.cfg.issuer()
    ));
    parts.join(", ")
}

fn deny(st: &AppState, status: StatusCode, www: String, message: &str) -> Response {
    st.note_denied();
    let mut r = (status, json!({"error": message}).to_string()).into_response();
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    if let Ok(v) = HeaderValue::from_str(&www) {
        r.headers_mut().insert(header::WWW_AUTHENTICATE, v);
    }
    r
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    let v = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = v.split_once(' ')?;
    (scheme.eq_ignore_ascii_case("bearer") && !token.trim().is_empty()).then_some(token.trim())
}

/// The first `tools/call` in the body whose tool needs a scope the caller does not have.
fn missing_scope(p: &Principal, body: &Value) -> Option<Scope> {
    let one = |m: &Value| -> Option<Scope> {
        if m.get("method").and_then(Value::as_str) != Some("tools/call") {
            return None;
        }
        let name = m.pointer("/params/name").and_then(Value::as_str)?;
        let def = tools::find(name)?;
        (!p.scopes.allows(def.scope)).then_some(def.scope)
    };
    match body {
        Value::Array(a) => a.iter().find_map(one),
        other => one(other),
    }
}

async fn mcp_entry(State(sh): State<Shared>, req: Request) -> Response {
    let st = &sh.st;
    let ip = client_ip(req.headers());
    let Some(token) = bearer(req.headers()).map(str::to_string) else {
        return deny(
            st,
            StatusCode::UNAUTHORIZED,
            challenge(st, None, Some("read")),
            "unauthorized",
        );
    };
    let principal = match authenticate(st, &token, &ip) {
        Ok(p) => p,
        Err(resp) => return resp,
    };

    let (mut parts, body) = req.into_parts();
    let body = if parts.method == Method::POST {
        let bytes = match axum::body::to_bytes(body, MAX_BODY).await {
            Ok(b) => b,
            Err(_) => return (StatusCode::PAYLOAD_TOO_LARGE, "").into_response(),
        };
        if let Ok(v) = serde_json::from_slice::<Value>(&bytes) {
            if let Some(needed) = missing_scope(&principal, &v) {
                st.audit.log("scope_denied", json!({"grant": principal.grant_id, "client": principal.client_name, "needed": needed.as_str(), "ip": ip}));
                return deny(
                    st,
                    StatusCode::FORBIDDEN,
                    challenge(
                        st,
                        Some((
                            "insufficient_scope",
                            "this tool needs a scope that was not granted",
                        )),
                        Some(needed.as_str()),
                    ),
                    "insufficient_scope",
                );
            }
        }
        Body::from(bytes)
    } else {
        body
    };
    st.clients.touch(&principal.grant_id);
    parts.extensions.insert(principal);
    let resp = sh.mcp.handle(Request::from_parts(parts, body)).await;
    resp.map(Body::new)
}

/// Turn a bearer token into the caller, or the 401/403 answer to send.
fn authenticate(st: &AppState, token: &str, ip: &str) -> Result<Principal, Response> {
    let invalid = |why: &str| {
        deny(
            st,
            StatusCode::UNAUTHORIZED,
            challenge(st, Some(("invalid_token", why)), None),
            "invalid_token",
        )
    };
    if token.starts_with(crate::statics::TOKEN_PREFIX) {
        let found = st
            .cfg
            .static_tokens
            .then(|| st.statics.authenticate(token, util::now()))
            .flatten();
        let Some(c) = found else {
            st.audit
                .log("auth_failed", json!({"why": "static token", "ip": ip}));
            return Err(invalid("the token is not valid"));
        };
        if c.scopes.is_empty() {
            return Err(deny(
                st,
                StatusCode::FORBIDDEN,
                challenge(
                    st,
                    Some(("insufficient_scope", "no usable scope")),
                    Some("read"),
                ),
                "insufficient_scope",
            ));
        }
        return Ok(Principal {
            grant_id: format!("static:{}", c.id),
            client_id: format!("static:{}", c.id),
            client_name: c.name,
            user: "static-token".into(),
            role: crate::config::Role::Owner,
            scopes: c.scopes,
            apps: vec![],
            ip: ip.to_string(),
        });
    }
    let claims = match st
        .verifier
        .verify(token, &st.cfg.issuer(), &st.cfg.resource(), util::now())
    {
        Ok(c) => c,
        Err(e) => {
            st.audit
                .log("auth_failed", json!({"why": e.to_string(), "ip": ip}));
            return Err(invalid("the access token is not valid"));
        }
    };
    // The grant on disk has the last word: a revoked grant stops working at once.
    let Some(grant) = st
        .clients
        .grant(&claims.grant)
        .filter(|g| g.is_active() && g.client_id == claims.client_id)
    else {
        st.audit.log(
            "auth_failed",
            json!({"why": "grant revoked or unknown", "grant": claims.grant, "ip": ip}),
        );
        return Err(invalid("the grant was revoked"));
    };
    if st
        .clients
        .client(&grant.client_id)
        .is_some_and(|c| c.disabled)
    {
        return Err(invalid("the client was disabled"));
    }
    let scopes = ScopeSet::parse(&claims.scope).intersect(&grant.effective_scopes());
    if scopes.is_empty() {
        return Err(deny(
            st,
            StatusCode::FORBIDDEN,
            challenge(
                st,
                Some(("insufficient_scope", "no usable scope")),
                Some("read"),
            ),
            "insufficient_scope",
        ));
    }
    Ok(Principal {
        grant_id: grant.grant_id,
        client_id: grant.client_id,
        client_name: grant.client_name,
        user: grant.user,
        role: grant.role,
        scopes,
        apps: grant.apps,
        ip: ip.to_string(),
    })
}

/// Serve on a loopback TCP address. Any other address is refused.
pub async fn serve_tcp(
    st: Arc<AppState>,
    addr: SocketAddr,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> anyhow::Result<()> {
    anyhow::ensure!(addr.ip().is_loopback(), "refusing to listen on {addr}: only 127.0.0.1 or ::1 are allowed (nginx fronts the public side)");
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, router(st))
        .with_graceful_shutdown(shutdown)
        .await?;
    Ok(())
}

/// Serve on a Unix socket (mode 0660).
#[cfg(unix)]
pub async fn serve_unix(
    st: Arc<AppState>,
    path: &Path,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::remove_file(path);
    let listener = tokio::net::UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
    axum::serve(listener, router(st))
        .with_graceful_shutdown(shutdown)
        .await?;
    Ok(())
}
