//! The panel's API, driven through the router with the demo backend: sign-in, lockout, CSRF,
//! roles and the handlers behind each screen.

use argon2::Params;
use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use axum::Router;
use firstboot_server::api::{router, seed_demo_users, AppState, HostPolicy, DEMO_ACCOUNTS};
use firstboot_server::audit::Audit;
use firstboot_server::auth::{totp_code, unix_now, Auth, Role, Store, MAX_FAILURES, TOTP_PERIOD};
use firstboot_server::backend::DemoBackend;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use std::sync::Arc;
use tower::ServiceExt;

const HOST: &str = "panel.test";

fn state() -> Arc<AppState> {
    let auth = Auth::with_params(
        Store::memory(),
        "test",
        Params::new(256, 1, 1, None).unwrap(),
    );
    seed_demo_users(&auth);
    Arc::new(AppState::new(
        auth,
        Audit::memory(),
        Box::new(DemoBackend::new()),
        false,
        true,
    ))
}

struct Client {
    app: Router,
    cookie: Option<String>,
}

struct Reply {
    status: StatusCode,
    headers: axum::http::HeaderMap,
    body: Value,
}

impl Client {
    fn new(state: &Arc<AppState>) -> Self {
        Self {
            app: router(state.clone(), false),
            cookie: None,
        }
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
        origin: Option<&str>,
    ) -> Reply {
        let mut req = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, HOST);
        if let Some(o) = origin {
            req = req.header(header::ORIGIN, o);
        }
        if let Some(c) = &self.cookie {
            req = req.header(header::COOKIE, c);
        }
        let req = match body {
            Some(b) => req
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(b.to_string())),
            None => req.body(Body::empty()),
        }
        .unwrap();
        let res = self.app.clone().oneshot(req).await.unwrap();
        let (parts, body) = res.into_parts();
        let bytes = body.collect().await.unwrap().to_bytes();
        let body = serde_json::from_slice(&bytes)
            .unwrap_or(Value::String(String::from_utf8_lossy(&bytes).into()));
        Reply {
            status: parts.status,
            headers: parts.headers,
            body,
        }
    }

    async fn get(&self, path: &str) -> Reply {
        self.send(Method::GET, path, None, None).await
    }

    async fn post(&self, path: &str, body: Value) -> Reply {
        self.send(
            Method::POST,
            path,
            Some(body),
            Some(&format!("http://{HOST}")),
        )
        .await
    }

    async fn login(&mut self, user: &str, step_offset: u64) -> Reply {
        let (_, _, password, secret) = *DEMO_ACCOUNTS.iter().find(|a| a.0 == user).unwrap();
        let code = totp_code(secret.as_bytes(), unix_now() + step_offset * TOTP_PERIOD);
        let r = self
            .post(
                "/api/auth/login",
                json!({"username": user, "password": password, "code": code}),
            )
            .await;
        if let Some(c) = r.headers.get(header::SET_COOKIE) {
            self.cookie = Some(c.to_str().unwrap().split(';').next().unwrap().to_string());
        }
        r
    }
}

async fn signed_in(state: &Arc<AppState>, user: &str) -> Client {
    let mut c = Client::new(state);
    assert_eq!(c.login(user, 0).await.status, StatusCode::OK);
    c
}

#[tokio::test]
async fn the_api_is_closed_until_you_sign_in() {
    let c = Client::new(&state());
    for path in [
        "/api/home",
        "/api/apps",
        "/api/network/devices",
        "/api/system/users",
    ] {
        assert_eq!(c.get(path).await.status, StatusCode::UNAUTHORIZED, "{path}");
    }
    let s = c.get("/api/session").await;
    assert_eq!(s.body["authenticated"], false);
    assert_eq!(s.body["needs_setup"], false);
}

#[tokio::test]
async fn sign_in_needs_password_and_totp_and_sets_a_strict_cookie() {
    let st = state();
    let mut c = Client::new(&st);
    let bad = c
        .post(
            "/api/auth/login",
            json!({"username": "owner", "password": "demo-owner-password", "code": "000000"}),
        )
        .await;
    assert_eq!(bad.status, StatusCode::UNAUTHORIZED);
    assert_eq!(bad.body["error"], "bad_credentials");

    let ok = c.login("owner", 0).await;
    assert_eq!(ok.status, StatusCode::OK);
    let cookie = ok
        .headers
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(
        cookie.contains("HttpOnly") && cookie.contains("SameSite=Strict"),
        "{cookie}"
    );
    assert!(
        !cookie.contains("Secure"),
        "plain HTTP on the development port: {cookie}"
    );
    assert_eq!(c.get("/api/session").await.body["user"]["role"], "owner");

    // the same code twice is a replay
    let mut again = Client::new(&st);
    assert_eq!(
        again.login("owner", 0).await.status,
        StatusCode::UNAUTHORIZED
    );
    // the next step is fine: one step of drift is allowed
    assert_eq!(again.login("owner", 1).await.status, StatusCode::OK);
}

#[tokio::test]
async fn the_cookie_is_secure_behind_tls() {
    let st = state();
    let app = router(st, true);
    let (_, _, password, secret) = DEMO_ACCOUNTS[0];
    let code = totp_code(secret.as_bytes(), unix_now());
    let req = Request::builder()
        .method(Method::POST)
        .uri("/api/auth/login")
        .header(header::HOST, HOST)
        .header(header::ORIGIN, format!("https://{HOST}"))
        .header("x-forwarded-proto", "https")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({"username": "owner", "password": password, "code": code}).to_string(),
        ))
        .unwrap();
    let res = app.oneshot(req).await.unwrap();
    // behind nginx the Origin names the public host, which the proxy forwards as the Host
    assert_eq!(res.status(), StatusCode::OK);
    assert!(res
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .contains("Secure"));
}

#[tokio::test]
async fn five_wrong_codes_lock_the_account_even_for_the_right_one() {
    let st = state();
    let mut c = Client::new(&st);
    for _ in 0..MAX_FAILURES {
        let r = c
            .post(
                "/api/auth/login",
                json!({"username": "viewer", "password": "demo-viewer-password", "code": "111111"}),
            )
            .await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    }
    let r = c.login("viewer", 0).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(r.body["error"], "locked");
    assert!(r.headers.contains_key(header::RETRY_AFTER));
    assert!(c.get("/api/home").await.status == StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_change_must_come_from_this_site() {
    let st = state();
    let c = signed_in(&st, "owner").await;
    let body = json!({"minutes": 5});
    let path = "/api/network/blocking/pause";

    let foreign = c
        .send(
            Method::POST,
            path,
            Some(body.clone()),
            Some("https://evil.example"),
        )
        .await;
    assert_eq!(foreign.status, StatusCode::FORBIDDEN);
    assert_eq!(foreign.body["error"], "csrf");
    let null = c
        .send(Method::POST, path, Some(body.clone()), Some("null"))
        .await;
    assert_eq!(null.status, StatusCode::FORBIDDEN);
    let none = c.send(Method::POST, path, Some(body.clone()), None).await;
    assert_eq!(none.status, StatusCode::FORBIDDEN);
    let same = c
        .send(
            Method::POST,
            path,
            Some(body),
            Some(&format!("http://{HOST}")),
        )
        .await;
    assert_eq!(same.status, StatusCode::OK);
    // nothing changed behind the rejected requests: only one pause is on record
    let audit = c.get("/api/system/audit").await;
    let pauses = audit.body["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["action"].as_str().unwrap().starts_with("block.pause"))
        .count();
    assert_eq!(pauses, 1);
}

#[tokio::test]
async fn roles_limit_what_each_person_can_do() {
    let st = state();
    let viewer = signed_in(&st, "viewer").await;
    assert_eq!(
        viewer.get("/api/network/devices").await.status,
        StatusCode::OK
    );
    assert_eq!(
        viewer
            .post("/api/network/devices/phone/revoke", json!({}))
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        viewer
            .post("/api/apps/shop/restart", json!({}))
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        viewer.get("/api/system/users").await.status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        viewer.get("/api/system/audit").await.status,
        StatusCode::FORBIDDEN
    );

    let dev = signed_in(&st, "dev").await;
    // a deployer works on the apps it is given...
    assert_eq!(
        dev.post("/api/apps/shop/restart", json!({})).await.status,
        StatusCode::OK
    );
    // ...not on the others, not on exposure, not on devices or defence
    assert_eq!(
        dev.post("/api/apps/n8n/restart", json!({})).await.status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        dev.post("/api/apps/shop/hide", json!({})).await.status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        dev.get("/api/network/devices").await.status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        dev.get("/api/security/blocked").await.status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        dev.post("/api/security/blocked", json!({"address": "203.0.113.9"}))
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    let apps = dev.get("/api/apps").await;
    let names: Vec<&str> = apps.body["apps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["uptime-kuma", "shop"]);
    let home = dev.get("/api/home").await;
    assert_eq!(home.body["devices"], json!([]));

    let owner = signed_in(&st, "owner").await;
    assert_eq!(
        owner.post("/api/apps/n8n/restart", json!({})).await.status,
        StatusCode::OK
    );
    // denials are on the record
    let audit = owner.get("/api/system/audit").await;
    assert!(audit.body["entries"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["result"] == "denied" && e["user"] == "dev"));
}

#[tokio::test]
async fn home_tells_the_story_of_the_demo_server() {
    let st = state();
    let c = signed_in(&st, "owner").await;
    let h = c.get("/api/home").await.body;
    assert_eq!(h["host"], "srv-paris-01");
    assert_eq!(h["apps"].as_array().unwrap().len(), 3);
    let kinds: Vec<&str> = h["attention"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["kind"].as_str().unwrap())
        .collect();
    assert_eq!(kinds, ["backup_failed", "updates_waiting"]);
    assert_eq!(h["updates_waiting"], 2);
    assert_eq!(h["memory"]["used_mb"], 214 + 142 + 318 + 226 + 284);

    // retrying the backup clears the first line
    let r = c
        .post("/api/system/backups/now", json!({"target": "drive"}))
        .await;
    assert_eq!(r.status, StatusCode::OK);
    let h = c.get("/api/home").await.body;
    assert_eq!(h["attention"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn undo_runs_the_opposite_action_and_only_once() {
    let st = state();
    let c = signed_in(&st, "owner").await;
    let count = |v: &Value| v["bans"].as_array().unwrap().len();
    let before = count(&c.get("/api/security/blocked").await.body);
    let r = c
        .post(
            "/api/security/blocked",
            json!({"address": "203.0.113.77", "minutes": 60}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body["undo"]["label"], "ban_added");
    assert_eq!(
        count(&c.get("/api/security/blocked").await.body),
        before + 1
    );

    let wrong = c.post("/api/undo", json!({"id": 999})).await;
    assert_eq!(wrong.status, StatusCode::GONE);
    let id = r.body["undo"]["id"].clone();
    assert_eq!(
        c.post("/api/undo", json!({"id": id})).await.status,
        StatusCode::OK
    );
    assert_eq!(count(&c.get("/api/security/blocked").await.body), before);
    assert_eq!(
        c.post("/api/undo", json!({"id": id})).await.status,
        StatusCode::GONE
    );
    let audit = c.get("/api/system/audit").await;
    assert!(audit.body["entries"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["action"] == "undo ban.remove 203.0.113.77" && e["result"] == "ok"));
}

#[tokio::test]
async fn what_has_no_clean_opposite_offers_no_undo() {
    let st = state();
    let c = signed_in(&st, "owner").await;
    let r = c.post("/api/network/devices/phone/revoke", json!({})).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body["undo"].is_null(), "{:?}", r.body);
    let count = |v: &Value| v["devices"].as_array().unwrap().len();
    assert_eq!(count(&c.get("/api/network/devices").await.body), 3);
    // an older offer does not survive a change that offers none
    let ban = c
        .post("/api/security/blocked", json!({"address": "203.0.113.78"}))
        .await;
    let id = ban.body["undo"]["id"].clone();
    c.post("/api/network/devices/laptop/revoke", json!({}))
        .await;
    assert_eq!(
        c.post("/api/undo", json!({"id": id})).await.status,
        StatusCode::GONE
    );
}

#[tokio::test]
async fn bans_and_trust_stop_at_a_24_or_a_64() {
    let st = state();
    let c = signed_in(&st, "owner").await;
    for (path, address, status) in [
        ("/api/security/blocked", "203.0.113.0/24", StatusCode::OK),
        ("/api/security/blocked", "2001:db8:1:2::/64", StatusCode::OK),
        (
            "/api/security/blocked",
            "203.0.0.0/16",
            StatusCode::BAD_REQUEST,
        ),
        (
            "/api/security/blocked",
            "2001:db8::/48",
            StatusCode::BAD_REQUEST,
        ),
        ("/api/security/blocked", "0.0.0.0", StatusCode::BAD_REQUEST),
        ("/api/security/trusted", "203.0.113.0/25", StatusCode::OK),
        (
            "/api/security/trusted",
            "10.0.0.0/8",
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let r = c.post(path, json!({"address": address})).await;
        assert_eq!(r.status, status, "{address}: {:?}", r.body);
    }
}

#[tokio::test]
async fn a_new_device_comes_with_its_file_and_a_qr_code() {
    let st = state();
    let c = signed_in(&st, "owner").await;
    let r = c
        .post(
            "/api/network/devices",
            json!({"name": "Work laptop", "tunnel": "full", "guest_hours": 24}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    let data = &r.body["data"];
    assert!(data["config"]
        .as_str()
        .unwrap()
        .contains("AllowedIPs = 0.0.0.0/0, ::/0"));
    assert!(
        data["qr_svg"].as_str().unwrap().starts_with("<?xml")
            || data["qr_svg"].as_str().unwrap().contains("<svg")
    );
    assert!(data["device"]["guest_ends_at"].as_u64().is_some());
    // the private key is shown once: the audit line carries the name only
    let audit = c.get("/api/system/audit").await;
    let text = audit.body.to_string();
    assert!(text.contains("vpn.add Work laptop") && !text.contains("PrivateKey"));
}

#[tokio::test]
async fn deploying_validates_and_warns() {
    let st = state();
    let c = signed_in(&st, "owner").await;
    let bad = c
        .post(
            "/api/apps",
            json!({"source": "image", "name": "Bad Name", "image": "nginx"}),
        )
        .await;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);
    let bad = c
        .post(
            "/api/apps",
            json!({"source": "image", "name": "site", "image": "nginx; rm -rf /"}),
        )
        .await;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);
    let bad = c.post("/api/apps", json!({"source": "image", "name": "site", "image": "nginx", "public": true, "domain": "not a domain"})).await;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);

    let ok = c
        .post(
            "/api/apps",
            json!({"source": "image", "name": "site", "image": "nginx"}),
        )
        .await;
    assert_eq!(ok.status, StatusCode::OK);
    let kinds: Vec<&str> = ok.body["data"]["steps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["kind"].as_str().unwrap())
        .collect();
    assert!(kinds.contains(&"latest_tag"), "{kinds:?}");
    assert_eq!(
        c.post(
            "/api/apps",
            json!({"source": "image", "name": "site", "image": "nginx:1"})
        )
        .await
        .status,
        StatusCode::CONFLICT
    );

    let compose = "services:\n  web:\n    image: ghcr.io/x/y:1\n    privileged: true\n";
    let ok = c
        .post(
            "/api/apps",
            json!({"source": "compose", "name": "stack", "compose": compose}),
        )
        .await;
    let kinds: Vec<&str> = ok.body["data"]["steps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["kind"].as_str().unwrap())
        .collect();
    assert!(kinds.contains(&"privileged"));
}

#[tokio::test]
async fn the_dns_log_filters_and_the_stats_add_up() {
    let st = state();
    let c = signed_in(&st, "owner").await;
    let blocked = c
        .get("/api/network/queries?status=blocked&limit=500")
        .await
        .body;
    let rows = blocked["rows"].as_array().unwrap();
    assert!(
        !rows.is_empty()
            && rows
                .iter()
                .all(|r| r["status"] == "blocked" && r["list"].is_string())
    );
    let search = c.get("/api/network/queries?q=github&limit=50").await.body;
    assert!(search["rows"]
        .as_array()
        .unwrap()
        .iter()
        .all(|r| r["domain"].as_str().unwrap().contains("github")));
    let phone = c
        .get("/api/network/queries?device=phone&limit=500")
        .await
        .body;
    assert!(phone["rows"]
        .as_array()
        .unwrap()
        .iter()
        .all(|r| r["device"] == "phone"));

    let s = c.get("/api/network/stats?range=24h").await.body;
    let from_series: u64 = s["series"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["allowed"].as_u64().unwrap() + p["blocked"].as_u64().unwrap())
        .sum();
    assert_eq!(from_series, s["total"].as_u64().unwrap());
    assert!(s["top_blocked"].as_array().unwrap().len() >= 3);

    let why = c.get("/api/network/why?domain=doubleclick.net").await.body;
    assert_eq!(why["blocked"], true);
    assert_eq!(
        c.get("/api/network/why?domain=not%20a%20domain")
            .await
            .status,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn safety_rules_say_no() {
    let st = state();
    let c = signed_in(&st, "owner").await;
    // the VPN port cannot be closed from the panel: it is how you get back in
    let r = c
        .post("/api/security/exposure/wireguard", json!({"open": false}))
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert_eq!(r.body["error"], "refused");
    // your own address stays trusted
    let r = c
        .post(
            "/api/security/trusted/remove",
            json!({"address": "198.51.100.23"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    // malformed addresses never reach the backend
    assert_eq!(
        c.post("/api/security/blocked", json!({"address": "example.com"}))
            .await
            .status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        c.post(
            "/api/security/blocked",
            json!({"address": "203.0.113.0/40"})
        )
        .await
        .status,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn the_palette_search_finds_apps_devices_and_addresses() {
    let st = state();
    let c = signed_in(&st, "owner").await;
    let r = c.get("/api/search?q=sho").await.body;
    assert_eq!(r["items"][0]["kind"], "app");
    let r = c.get("/api/search?q=10.8.0.5").await.body;
    assert_eq!(r["items"][0]["label"], "Guest · Léa");
    let r = c.get("/api/search?q=185.220").await.body;
    assert_eq!(r["items"][0]["kind"], "address");
    assert_eq!(c.get("/api/search?q=").await.body["items"], json!([]));
}

#[tokio::test]
async fn owners_invite_people_and_the_last_owner_stays() {
    let st = state();
    let owner = signed_in(&st, "owner").await;
    let inv = owner
        .post(
            "/api/system/users",
            json!({"username": "alex", "role": "deployer", "grants": ["shop"]}),
        )
        .await;
    assert_eq!(inv.status, StatusCode::OK);
    let token = inv.body["token"].as_str().unwrap().to_string();

    // the invitation is a one-time enrolment: password, then an authenticator code
    let anon = Client::new(&st);
    let begin = anon
        .post(
            "/api/setup/begin",
            json!({"token": token, "username": "ignored", "password": "a long enough passphrase"}),
        )
        .await;
    assert_eq!(begin.status, StatusCode::OK, "{:?}", begin.body);
    let secret =
        firstboot_server::auth::base32_decode(begin.body["secret"].as_str().unwrap()).unwrap();
    let code = totp_code(&secret, unix_now());
    let done = anon
        .post(
            "/api/setup/finish",
            json!({"id": begin.body["id"], "code": code}),
        )
        .await;
    assert_eq!(done.status, StatusCode::OK);
    assert_eq!(done.body["user"]["name"], "alex");
    assert_eq!(done.body["user"]["role"], "deployer");
    assert_eq!(done.body["recovery_codes"].as_array().unwrap().len(), 8);
    let reuse = anon
        .post(
            "/api/setup/begin",
            json!({"token": token, "username": "x", "password": "a long enough passphrase"}),
        )
        .await;
    assert_eq!(reuse.status, StatusCode::UNAUTHORIZED);

    let only_owner = state();
    let o = signed_in(&only_owner, "owner").await;
    let demote = o
        .send(
            Method::PUT,
            "/api/system/users/owner",
            Some(json!({"role": "viewer"})),
            Some(&format!("http://{HOST}")),
        )
        .await;
    assert_eq!(demote.status, StatusCode::CONFLICT);
    let remove = o
        .send(
            Method::DELETE,
            "/api/system/users/owner",
            None,
            Some(&format!("http://{HOST}")),
        )
        .await;
    assert_eq!(remove.status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn pages_and_headers() {
    let st = state();
    let c = Client::new(&st);
    for path in ["/", "/apps/shop", "/network/activity"] {
        let r = c.get(path).await;
        assert_eq!(r.status, StatusCode::OK, "{path}");
        let csp = r
            .headers
            .get("content-security-policy")
            .unwrap()
            .to_str()
            .unwrap();
        assert!(
            csp.contains("script-src 'self'")
                && csp.contains("frame-ancestors 'none'")
                && !csp.contains("unsafe-inline")
        );
        assert_eq!(r.headers.get("x-content-type-options").unwrap(), "nosniff");
    }
    let r = c.get("/api/nothing").await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert_eq!(r.headers.get(header::CACHE_CONTROL).unwrap(), "no-store");
    assert_eq!(
        c.get("/assets/does-not-exist.js").await.status,
        StatusCode::NOT_FOUND
    );
}

#[test]
fn the_panel_never_listens_on_every_address() {
    assert!(firstboot_server::validate_listen(&"127.0.0.1:8480".parse().unwrap()).is_ok());
    assert!(firstboot_server::validate_listen(&"[::1]:8480".parse().unwrap()).is_ok());
    assert!(firstboot_server::validate_listen(&"0.0.0.0:8480".parse().unwrap()).is_err());
    assert!(firstboot_server::validate_listen(&"10.8.0.1:8480".parse().unwrap()).is_err());
}

#[test]
fn roles_parse() {
    assert_eq!(Role::parse("deployer"), Some(Role::Deployer));
    assert_eq!(Role::parse("root"), None);
}

#[tokio::test]
async fn the_setup_token_is_printed_once_and_deleted_with_the_first_owner() {
    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("setup-token-test");
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("setup-token");
    let _ = std::fs::remove_file(&file);

    let auth = Auth::with_params(
        Store::memory(),
        "test",
        Params::new(256, 1, 1, None).unwrap(),
    );
    assert!(auth.needs_setup());
    let token = auth
        .setup_token_file(&file, unix_now())
        .unwrap()
        .expect("made on the first call");
    assert_eq!(std::fs::read_to_string(&file).unwrap().trim(), token);
    // a restart finds the file and prints nothing new
    assert!(auth.setup_token_file(&file, unix_now()).unwrap().is_none());
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let st = Arc::new(
        AppState::new(
            auth,
            Audit::memory(),
            Box::new(DemoBackend::new()),
            false,
            false,
        )
        .with_setup_token(file.clone()),
    );
    let c = Client::new(&st);
    assert_eq!(c.get("/api/session").await.body["needs_setup"], true);
    let begin = c
        .post(
            "/api/setup/begin",
            json!({"token": token, "username": "boss", "password": "a long enough passphrase"}),
        )
        .await;
    assert_eq!(begin.status, StatusCode::OK);
    let secret =
        firstboot_server::auth::base32_decode(begin.body["secret"].as_str().unwrap()).unwrap();
    let done = c
        .post(
            "/api/setup/finish",
            json!({"id": begin.body["id"], "code": totp_code(&secret, unix_now())}),
        )
        .await;
    assert_eq!(done.status, StatusCode::OK);
    assert!(!file.exists(), "the token must not outlive the setup");
    assert_eq!(c.get("/api/session").await.body["needs_setup"], false);
    let _ = std::fs::remove_dir_all(&dir);
}

async fn deployer_with_all_grants(st: &Arc<AppState>) -> Client {
    st.auth.change_role("dev", Role::Deployer, vec!["*".into()]);
    signed_in(st, "dev").await
}

#[tokio::test]
async fn a_deployer_cannot_publish_an_app_claim_a_domain_or_paste_compose() {
    let st = state();
    let dev = deployer_with_all_grants(&st).await;
    for body in [
        json!({"source": "image", "name": "site", "image": "nginx:1", "public": true}),
        json!({"source": "image", "name": "site", "image": "nginx:1", "domain": "site.example.com"}),
        json!({"source": "compose", "name": "site", "compose": "services:\n  web:\n    image: nginx:1\n"}),
    ] {
        let r = dev.post("/api/apps", body.clone()).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{body}");
        assert!(r.body["message"].as_str().unwrap().contains("for owners"));
    }
    // plain deployments stay open to the deployer
    for body in [
        json!({"source": "image", "name": "site", "image": "nginx:1", "public": false, "domain": ""}),
        json!({"source": "catalogue", "name": "flows", "catalogue_id": "n8n"}),
    ] {
        let r = dev.post("/api/apps", body.clone()).await;
        assert_eq!(r.status, StatusCode::OK, "{body} {:?}", r.body);
    }
    // the owner keeps every option
    let owner = signed_in(&st, "owner").await;
    let r = owner
        .post(
            "/api/apps",
            json!({"source": "image", "name": "pub", "image": "nginx:1", "public": true, "domain": "pub.example.com"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
}

#[tokio::test]
async fn a_deployer_reads_only_the_apps_it_holds() {
    let st = state();
    let dev = signed_in(&st, "dev").await;
    for path in ["/api/apps/shop", "/api/apps/shop/logs"] {
        assert_eq!(dev.get(path).await.status, StatusCode::OK, "{path}");
    }
    for path in ["/api/apps/n8n", "/api/apps/n8n/logs?lines=5"] {
        assert_eq!(dev.get(path).await.status, StatusCode::NOT_FOUND, "{path}");
    }
    let home = dev.get("/api/home").await;
    let names: Vec<&str> = home.body["apps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["name"].as_str().unwrap())
        .collect();
    assert!(!names.is_empty() && names.iter().all(|n| ["shop", "uptime-kuma"].contains(n)));
    let owner = signed_in(&st, "owner").await;
    assert_eq!(owner.get("/api/apps/n8n").await.status, StatusCode::OK);
}

#[tokio::test]
async fn reads_refuse_what_the_schema_refuses() {
    let st = state();
    let owner = signed_in(&st, "owner").await;
    for path in [
        "/api/network/devices/--help/activity",
        "/api/network/stats?device=a%20b",
        "/api/network/queries?device=-x",
        "/api/network/queries?status=a%3Bb",
    ] {
        assert_eq!(
            owner.get(path).await.status,
            StatusCode::BAD_REQUEST,
            "{path}"
        );
    }
    assert_eq!(
        owner.get("/api/apps/Shop%20x").await.status,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn changing_the_password_signs_out_the_other_sessions() {
    let st = state();
    let a = signed_in(&st, "owner").await;
    let mut b = Client::new(&st);
    assert_eq!(b.login("owner", 1).await.status, StatusCode::OK);
    assert_eq!(b.get("/api/home").await.status, StatusCode::OK);
    let r = a
        .post(
            "/api/auth/password",
            json!({"current": "demo-owner-password", "new": "a brand new passphrase"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(a.get("/api/home").await.status, StatusCode::OK);
    assert_eq!(b.get("/api/home").await.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn the_live_dns_stream_ends_when_the_session_does() {
    use std::time::Duration;
    let st = state();
    let c = signed_in(&st, "owner").await;
    let cookie = c.cookie.clone().unwrap();
    let req = Request::builder()
        .uri("/api/network/queries/stream")
        .header(header::HOST, HOST)
        .header(header::COOKIE, &cookie)
        .body(Body::empty())
        .unwrap();
    let res = c.app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let mut body = res.into_body();
    assert!(body.frame().await.is_some());
    st.auth.logout(cookie.strip_prefix("fb_session=").unwrap());
    let next = tokio::time::timeout(Duration::from_secs(5), body.frame())
        .await
        .expect("the stream should end within a tick");
    assert!(next.is_none());
}

#[tokio::test]
async fn demoting_an_owner_ends_their_sessions_and_the_last_owner_stays() {
    let st = state();
    let owner = signed_in(&st, "owner").await;
    st.auth.insert_user(st.auth.make_user(
        "second",
        Role::Owner,
        "another long passphrase",
        b"12345678901234567890",
        &[],
    ));
    let put = |name: &'static str, role: &'static str| {
        let (owner, path) = (&owner, format!("/api/system/users/{name}"));
        async move {
            owner
                .send(
                    Method::PUT,
                    &path,
                    Some(json!({"role": role})),
                    Some(&format!("http://{HOST}")),
                )
                .await
        }
    };
    assert_eq!(put("second", "viewer").await.status, StatusCode::OK);
    assert_eq!(put("owner", "viewer").await.status, StatusCode::CONFLICT);
    assert_eq!(put("nobody", "viewer").await.status, StatusCode::NOT_FOUND);
}

// ---- Host allowlist ---------------------------------------------------------------------------

fn guarded(allowed: &[&str]) -> Arc<AppState> {
    let auth = Auth::with_params(
        Store::memory(),
        "test",
        Params::new(256, 1, 1, None).unwrap(),
    );
    seed_demo_users(&auth);
    let allowed: Vec<String> = allowed.iter().map(|s| s.to_string()).collect();
    Arc::new(
        AppState::new(
            auth,
            Audit::memory(),
            Box::new(DemoBackend::new()),
            false,
            true,
        )
        .with_host_policy(HostPolicy::new(&allowed, "srv-paris-01")),
    )
}

async fn status_for(app: &Router, headers: &[(&str, &str)]) -> StatusCode {
    let mut req = Request::builder().uri("/api/session");
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    app.clone()
        .oneshot(req.body(Body::empty()).unwrap())
        .await
        .unwrap()
        .status()
}

#[tokio::test]
async fn only_known_hosts_reach_the_panel() {
    let st = guarded(&["10.8.0.1", "panel.example.com"]);
    for proxied in [true, false] {
        let app = router(st.clone(), proxied);
        for good in [
            "10.8.0.1",
            "10.8.0.1:80",
            "panel.example.com",
            "PANEL.example.com:8443",
            "srv-paris-01",
            "localhost:8480",
            "127.0.0.1:8480",
            "[::1]:8480",
        ] {
            assert_eq!(
                status_for(&app, &[("host", good)]).await,
                StatusCode::OK,
                "{good}"
            );
        }
        for bad in [
            "evil.example",
            "10.8.0.2",
            "10.8.0.1.evil.example",
            "evil.example:80@10.8.0.1",
            "",
        ] {
            assert_eq!(
                status_for(&app, &[("host", bad)]).await,
                StatusCode::MISDIRECTED_REQUEST,
                "{bad:?}"
            );
        }
        assert_eq!(
            status_for(&app, &[]).await,
            StatusCode::MISDIRECTED_REQUEST,
            "no Host at all"
        );
    }
    // the proxy's X-Forwarded-Host is checked too, and ignored when it cannot be the proxy
    let behind = router(st.clone(), true);
    assert_eq!(
        status_for(
            &behind,
            &[("host", "10.8.0.1"), ("x-forwarded-host", "evil.example")]
        )
        .await,
        StatusCode::MISDIRECTED_REQUEST
    );
    assert_eq!(
        status_for(
            &behind,
            &[
                ("host", "10.8.0.1"),
                ("x-forwarded-host", "10.8.0.1, evil.example")
            ]
        )
        .await,
        StatusCode::MISDIRECTED_REQUEST
    );
    assert_eq!(
        status_for(
            &behind,
            &[
                ("host", "10.8.0.1"),
                ("x-forwarded-host", "panel.example.com")
            ]
        )
        .await,
        StatusCode::OK
    );
    let direct = router(st, false);
    assert_eq!(
        status_for(
            &direct,
            &[("host", "10.8.0.1"), ("x-forwarded-host", "evil.example")]
        )
        .await,
        StatusCode::OK
    );
}

#[tokio::test]
async fn without_allowed_hosts_an_address_passes_but_a_name_does_not() {
    let app = router(guarded(&[]), true);
    assert_eq!(
        status_for(&app, &[("host", "10.8.0.1")]).await,
        StatusCode::OK
    );
    assert_eq!(
        status_for(&app, &[("host", "[fd00::1]:80")]).await,
        StatusCode::OK
    );
    assert_eq!(
        status_for(&app, &[("host", "evil.example")]).await,
        StatusCode::MISDIRECTED_REQUEST
    );
}

#[tokio::test]
async fn forwarded_host_counts_for_csrf_only_behind_the_proxy() {
    let st = state();
    let post = |proxied: bool| {
        let app = router(st.clone(), proxied);
        async move {
            let req = Request::builder()
                .method(Method::POST)
                .uri("/api/auth/logout")
                .header(header::HOST, HOST)
                .header("x-forwarded-host", "evil.example")
                .header(header::ORIGIN, "http://evil.example")
                .body(Body::empty())
                .unwrap();
            let res = app.oneshot(req).await.unwrap();
            res.status()
        }
    };
    // from a direct connection the header is just a header: the origin does not match Host
    assert_eq!(post(false).await, StatusCode::FORBIDDEN);
    // the proxy on the socket vouches for it
    assert_ne!(post(true).await, StatusCode::FORBIDDEN);
}
