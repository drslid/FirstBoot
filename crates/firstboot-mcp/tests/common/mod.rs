//! Test harness: a real firstboot-mcp server on a loopback port, with a fake backend,
//! a fake metadata fetcher and a real file-based user store, plus an OAuth client.
#![allow(dead_code)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use firstboot_mcp::backend::FakeBackend;
use firstboot_mcp::cimd::{CimdError, MetadataFetcher};
use firstboot_mcp::config::{Config, Role};
use firstboot_mcp::state::AppState;
use firstboot_mcp::users::{base32_encode, hash_password_cheap, totp_code, FileUserStore};
use firstboot_mcp::{build_state, http, util};
use reqwest::{redirect::Policy, Client, StatusCode};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use url::Url;

pub const CHATGPT_REDIRECT: &str = "https://chatgpt.com/connector_platform_oauth_redirect";
pub const CLAUDE_REDIRECT: &str = "https://claude.ai/api/mcp/auth_callback";
pub const TOTP_SECRET: &[u8] = b"12345678901234567890";
pub const PASSWORD: &str = "correct horse battery";

#[derive(Default)]
pub struct FakeFetcher {
    pub docs: Mutex<HashMap<String, Vec<u8>>>,
    pub calls: Mutex<Vec<String>>,
}

#[async_trait]
impl MetadataFetcher for FakeFetcher {
    async fn fetch(&self, url: &Url) -> Result<Vec<u8>, CimdError> {
        self.calls.lock().unwrap().push(url.to_string());
        self.docs
            .lock()
            .unwrap()
            .get(url.as_str())
            .cloned()
            .ok_or(CimdError::Fetch)
    }
}

pub struct Creds {
    pub username: String,
    pub totp: String,
}

pub struct Tokens {
    pub access: String,
    pub refresh: String,
    pub scope: String,
    pub client_id: String,
}

pub struct Env {
    pub dir: tempfile::TempDir,
    pub st: Arc<AppState>,
    pub base: String,
    pub backend: Arc<FakeBackend>,
    pub fetcher: Arc<FakeFetcher>,
    pub http: Client,
    next_user: Mutex<u32>,
}

pub struct Pkce {
    pub verifier: String,
    pub challenge: String,
}

pub fn pkce() -> Pkce {
    let verifier = util::random_token::<32>("");
    let challenge = util::b64(&Sha256::digest(verifier.as_bytes()));
    Pkce {
        verifier,
        challenge,
    }
}

impl Env {
    pub async fn start() -> Env {
        Self::start_with(|_| {}).await
    }

    pub async fn start_with(tweak: impl FnOnce(&mut Config)) -> Env {
        let dir = tempfile::tempdir().unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut cfg = Config::new("https://mcp.test.example").unwrap();
        cfg.config_dir = dir.path().join("etc");
        cfg.state_dir = dir.path().join("var");
        cfg.users_file = dir.path().join("users.json");
        cfg.extra_hosts = vec![format!("127.0.0.1:{port}")];
        tweak(&mut cfg);
        std::fs::write(
            &cfg.users_file,
            json!({"version": 1, "users": []}).to_string(),
        )
        .unwrap();
        let backend = Arc::new(FakeBackend::new());
        let fetcher = Arc::new(FakeFetcher::default());
        let users = Arc::new(FileUserStore::with_state_dir(
            &cfg.users_file,
            &cfg.state_dir,
        ));
        let st = build_state(cfg, backend.clone(), users, fetcher.clone()).unwrap();
        let app = http::router(st.clone());
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let http = Client::builder()
            .redirect(Policy::none())
            .no_proxy()
            .build()
            .unwrap();
        Env {
            dir,
            st,
            base: format!("http://127.0.0.1:{port}"),
            backend,
            fetcher,
            http,
            next_user: Mutex::new(0),
        }
    }

    pub fn issuer(&self) -> String {
        self.st.cfg.issuer()
    }

    pub fn resource(&self) -> String {
        self.st.cfg.resource()
    }

    /// A new panel user (each one has its own TOTP replay counter).
    pub fn new_user(&self, role: Role) -> Creds {
        let mut n = self.next_user.lock().unwrap();
        *n += 1;
        let username = format!("{}{}", role.as_str(), *n);
        let path = &self.st.cfg.users_file;
        let mut file: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        file["users"].as_array_mut().unwrap().push(json!({
            "username": username, "role": role.as_str(),
            "password_hash": hash_password_cheap(PASSWORD), "totp_secret": base32_encode(TOTP_SECRET),
        }));
        std::fs::write(path, file.to_string()).unwrap();
        Creds {
            username,
            totp: totp_code(TOTP_SECRET, util::now() / 30),
        }
    }

    pub fn url(&self, path: &str) -> String {
        format!("{}{}", self.base, path)
    }

    /// Change a user in `users.json` the way the panel would (role, disabled, new password or secret).
    pub fn edit_user(&self, username: &str, f: impl FnOnce(&mut Value)) {
        let path = &self.st.cfg.users_file;
        let mut file: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let user = file["users"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|u| u["username"] == username)
            .unwrap();
        f(user);
        // A file changes its time stamp, not only its content, as the cache of users keys on both.
        std::thread::sleep(std::time::Duration::from_millis(25));
        std::fs::write(path, file.to_string()).unwrap();
    }

    pub fn remove_user(&self, username: &str) {
        let path = &self.st.cfg.users_file;
        let mut file: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        file["users"]
            .as_array_mut()
            .unwrap()
            .retain(|u| u["username"] != username);
        std::thread::sleep(std::time::Duration::from_millis(25));
        std::fs::write(path, file.to_string()).unwrap();
    }

    pub async fn get_json(&self, path: &str) -> (StatusCode, Value) {
        let r = self.http.get(self.url(path)).send().await.unwrap();
        let s = r.status();
        (s, r.json().await.unwrap_or(Value::Null))
    }

    pub async fn register(&self, redirect_uris: &[&str], name: &str) -> (StatusCode, Value) {
        let r = self
            .http
            .post(self.url("/register"))
            .json(&json!({"redirect_uris": redirect_uris, "client_name": name, "token_endpoint_auth_method": "none",
                          "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"]}))
            .send()
            .await
            .unwrap();
        (r.status(), r.json().await.unwrap_or(Value::Null))
    }

    pub fn authorize_url(
        &self,
        client_id: &str,
        redirect_uri: &str,
        challenge: &str,
        scope: &str,
        extra: &[(&str, &str)],
    ) -> String {
        let mut u = Url::parse(&self.url("/authorize")).unwrap();
        {
            let mut q = u.query_pairs_mut();
            q.append_pair("response_type", "code")
                .append_pair("client_id", client_id)
                .append_pair("redirect_uri", redirect_uri)
                .append_pair("code_challenge", challenge)
                .append_pair("code_challenge_method", "S256")
                .append_pair("state", "xyz")
                .append_pair("resource", &self.resource());
            if !scope.is_empty() {
                q.append_pair("scope", scope);
            }
            for (k, v) in extra {
                q.append_pair(k, v);
            }
        }
        u.to_string()
    }

    pub async fn consent(
        &self,
        req: &str,
        c: &Creds,
        password: &str,
        scopes: &[&str],
        action: &str,
    ) -> reqwest::Response {
        let mut form: Vec<(&str, String)> = vec![
            ("req", req.into()),
            ("username", c.username.clone()),
            ("password", password.into()),
            ("totp", c.totp.clone()),
            ("action", action.into()),
            ("confirm", "yes".into()),
        ];
        for s in scopes {
            form.push(("scope", (*s).into()));
        }
        self.http
            .post(self.url("/authorize"))
            .form(&form)
            .send()
            .await
            .unwrap()
    }

    pub async fn token(&self, form: &[(&str, &str)]) -> (StatusCode, Value) {
        let r = self
            .http
            .post(self.url("/token"))
            .form(form)
            .send()
            .await
            .unwrap();
        (r.status(), r.json().await.unwrap_or(Value::Null))
    }

    /// The whole flow for a registered client: authorize, sign in, exchange the code.
    pub async fn login(
        &self,
        client_id: &str,
        redirect_uri: &str,
        scopes: &[&str],
        role: Role,
    ) -> Tokens {
        let p = pkce();
        let scope_param = scopes.join(" ");
        let r = self
            .http
            .get(self.authorize_url(
                client_id,
                redirect_uri,
                &p.challenge,
                &format!("{scope_param} offline_access"),
                &[],
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200, "authorize page");
        let html = r.text().await.unwrap();
        let req = extract_req(&html);
        let creds = self.new_user(role);
        let r = self
            .consent(&req, &creds, PASSWORD, scopes, "approve")
            .await;
        assert_eq!(r.status(), 303, "consent must redirect");
        let loc = Url::parse(r.headers()["location"].to_str().unwrap()).unwrap();
        let q: HashMap<String, String> = loc.query_pairs().into_owned().collect();
        assert_eq!(q["iss"], self.issuer());
        assert_eq!(q["state"], "xyz");
        let (st, body) = self
            .token(&[
                ("grant_type", "authorization_code"),
                ("code", &q["code"]),
                ("redirect_uri", redirect_uri),
                ("client_id", client_id),
                ("code_verifier", &p.verifier),
                ("resource", &self.resource()),
            ])
            .await;
        assert_eq!(st, 200, "{body}");
        Tokens {
            access: body["access_token"].as_str().unwrap().into(),
            refresh: body["refresh_token"].as_str().unwrap().into(),
            scope: body["scope"].as_str().unwrap().into(),
            client_id: client_id.into(),
        }
    }

    pub async fn dcr_login(&self, scopes: &[&str], role: Role) -> Tokens {
        let (s, c) = self.register(&[CHATGPT_REDIRECT], "ChatGPT").await;
        assert_eq!(s, 201, "{c}");
        self.login(
            c["client_id"].as_str().unwrap(),
            CHATGPT_REDIRECT,
            scopes,
            role,
        )
        .await
    }

    /// A raw JSON-RPC POST to /mcp.
    pub async fn rpc(
        &self,
        token: Option<&str>,
        body: Value,
    ) -> (StatusCode, reqwest::header::HeaderMap, Value) {
        self.rpc_raw(token, body.to_string()).await
    }

    pub async fn rpc_raw(
        &self,
        token: Option<&str>,
        body: String,
    ) -> (StatusCode, reqwest::header::HeaderMap, Value) {
        let mut rb = self
            .http
            .post(self.url("/mcp"))
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream")
            .header("mcp-protocol-version", "2025-06-18")
            .body(body);
        if let Some(t) = token {
            rb = rb.header("authorization", format!("Bearer {t}"));
        }
        let r = rb.send().await.unwrap();
        let (s, h) = (r.status(), r.headers().clone());
        let text = r.text().await.unwrap_or_default();
        (
            s,
            h,
            serde_json::from_str(&text).unwrap_or(Value::String(text)),
        )
    }

    pub async fn list_tools(&self, token: &str) -> Vec<Value> {
        let (s, _, v) = self
            .rpc(
                Some(token),
                json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
            )
            .await;
        assert_eq!(s, 200, "{v}");
        v["result"]["tools"]
            .as_array()
            .unwrap_or_else(|| panic!("{v}"))
            .clone()
    }

    /// Call a tool and return the parsed envelope (the JSON in the first text block) and isError.
    pub async fn call(&self, token: &str, name: &str, args: Value) -> (Value, bool) {
        let (s, _, v) = self.rpc(Some(token), json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":name,"arguments":args}})).await;
        assert_eq!(s, 200, "{name}: {v}");
        let result = &v["result"];
        let text = result["content"][0]["text"]
            .as_str()
            .unwrap_or_else(|| panic!("{name}: no text in {v}"));
        (
            serde_json::from_str(text).unwrap(),
            result["isError"].as_bool().unwrap_or(false),
        )
    }

    /// Forge an access token with the server's own key (for audience, expiry and scope tests).
    pub fn forge(&self, tweak: impl FnOnce(&mut firstboot_mcp::jwt::Claims)) -> String {
        let now = util::now();
        let mut c = firstboot_mcp::jwt::Claims {
            iss: self.issuer(),
            sub: "owner".into(),
            aud: self.resource(),
            exp: now + 600,
            iat: now,
            nbf: now,
            jti: "j".into(),
            scope: "read".into(),
            client_id: "c".into(),
            grant: "g".into(),
        };
        tweak(&mut c);
        self.st.signer.sign(&c)
    }
}

pub fn extract_req(html: &str) -> String {
    let marker = "name=\"req\" value=\"";
    let i = html
        .find(marker)
        .unwrap_or_else(|| panic!("no req field in page: {html}"))
        + marker.len();
    html[i..i + html[i..].find('"').unwrap()].to_string()
}

/// Both audit files: what signed-in owners and tokens did, and what anonymous requests caused.
pub fn audit_lines(env: &Env) -> Vec<Value> {
    [
        env.st.cfg.audit_file(),
        env.st.audit.public_file().to_path_buf(),
    ]
    .iter()
    .flat_map(|p| {
        std::fs::read_to_string(p)
            .unwrap_or_default()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect::<Vec<Value>>()
    })
    .collect()
}
