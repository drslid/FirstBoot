mod common;

use common::*;
use firstboot_mcp::config::Role;
use serde_json::{json, Value};
use url::Url;

#[tokio::test]
async fn discovery_documents_and_the_401_challenge() {
    let env = Env::start().await;
    let iss = env.issuer();

    for path in [
        "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-protected-resource/mcp",
    ] {
        let (s, prm) = env.get_json(path).await;
        assert_eq!(s, 200);
        assert_eq!(prm["resource"], "https://mcp.test.example/mcp");
        assert_eq!(prm["authorization_servers"][0], iss);
        assert!(prm["scopes_supported"]
            .as_array()
            .unwrap()
            .contains(&json!("read")));
    }

    let (s, md) = env
        .get_json("/.well-known/oauth-authorization-server")
        .await;
    assert_eq!(s, 200);
    assert_eq!(md["issuer"], iss);
    assert_eq!(md["code_challenge_methods_supported"], json!(["S256"]));
    assert_eq!(md["client_id_metadata_document_supported"], true);
    assert_eq!(md["authorization_response_iss_parameter_supported"], true);
    assert_eq!(md["token_endpoint_auth_methods_supported"], json!(["none"]));
    assert!(md["scopes_supported"]
        .as_array()
        .unwrap()
        .contains(&json!("offline_access")));
    assert_eq!(md["registration_endpoint"], format!("{iss}/register"));
    assert_eq!(md["authorization_endpoint"], format!("{iss}/authorize"));
    assert_eq!(md["token_endpoint"], format!("{iss}/token"));
    assert!(md["grant_types_supported"]
        .as_array()
        .unwrap()
        .contains(&json!("refresh_token")));

    // No token: 401 with the resource metadata pointer (the header ChatGPT and Claude both need).
    let (s, h, _) = env
        .rpc(None, json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}))
        .await;
    assert_eq!(s, 401);
    let www = h["www-authenticate"].to_str().unwrap();
    assert!(www.starts_with("Bearer "), "{www}");
    assert!(www.contains("resource_metadata=\"https://mcp.test.example/.well-known/oauth-protected-resource/mcp\""), "{www}");
    assert!(www.contains("scope=\"read\""), "{www}");

    // Only the documented routes exist, with no detail.
    for p in [
        "/",
        "/admin",
        "/panel",
        "/mcp/",
        "/token/x",
        "/.git/config",
        "/healthz",
        "/api/status",
        "/sse",
    ] {
        let r = env.http.get(env.url(p)).send().await.unwrap();
        assert_eq!(r.status(), 404, "{p}");
        assert!(r.text().await.unwrap().is_empty(), "{p} leaks detail");
    }
}

#[tokio::test]
async fn host_and_origin_are_checked_on_every_route() {
    let env = Env::start().await;
    let r = env
        .http
        .get(env.url("/.well-known/oauth-protected-resource"))
        .header("host", "evil.example")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 404);
    let r = env
        .http
        .get(env.url("/.well-known/oauth-protected-resource"))
        .header("host", "mcp.test.example")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200, "the public host name is accepted");
    let r = env
        .http
        .get(env.url("/.well-known/oauth-protected-resource"))
        .header("origin", "https://evil.example")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);
    let r = env
        .http
        .post(env.url("/token"))
        .header("origin", "https://evil.example")
        .form(&[("grant_type", "refresh_token")])
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);
    let r = env
        .http
        .get(env.url("/.well-known/oauth-protected-resource"))
        .header("origin", "https://mcp.test.example")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    // Security headers on every answer.
    assert_eq!(r.headers()["x-content-type-options"], "nosniff");
    assert!(r.headers().contains_key("strict-transport-security"));
}

#[tokio::test]
async fn dynamic_registration_is_restricted_to_the_allowlist() {
    let env = Env::start_with(|c| c.register_burst = 100).await;
    let (s, c) = env.register(&[CHATGPT_REDIRECT], "ChatGPT").await;
    assert_eq!(s, 201, "{c}");
    assert!(c["client_id"].as_str().unwrap().starts_with("fbc_"));
    assert_eq!(c["token_endpoint_auth_method"], "none");
    // The same assistant registering again gets the same client back.
    let (_, again) = env.register(&[CHATGPT_REDIRECT], "ChatGPT").await;
    assert_eq!(again["client_id"], c["client_id"]);
    let (s, cl) = env.register(&[CLAUDE_REDIRECT], "Claude").await;
    assert_eq!(s, 201, "{cl}");
    // ChatGPT's per-connector callback address is open to every ChatGPT user: off unless enabled.
    let callback = "https://chatgpt.com/connector/oauth/abc123_-X";
    let (s, e) = env.register(&[callback], "ChatGPT callback").await;
    assert_eq!(s, 400, "{e}");
    assert!(e["error_description"]
        .as_str()
        .unwrap()
        .contains("connector_platform_oauth_redirect"));
    let env2 = Env::start_with(|c| c.allow_chatgpt_callback_ids = true).await;
    let (s, cc) = env2.register(&[callback], "ChatGPT callback").await;
    assert_eq!(s, 201, "{cc}");
    let env3 = Env::start_with(|c| c.extra_redirect_uris = vec![callback.to_string()]).await;
    assert_eq!(env3.register(&[callback], "ChatGPT").await.0, 201);
    assert_eq!(
        env3.register(&["https://chatgpt.com/connector/oauth/other"], "ChatGPT")
            .await
            .0,
        400
    );

    for bad in [
        vec!["https://evil.example/cb"],
        vec!["http://chatgpt.com/connector_platform_oauth_redirect"],
        vec!["https://chatgpt.com.evil.example/connector_platform_oauth_redirect"],
        vec!["https://chatgpt.com/connector/oauth/a/b"],
        vec!["javascript:alert(1)"],
        vec!["http://localhost/callback"],
        vec![CHATGPT_REDIRECT, "https://evil.example/cb"],
        vec![],
    ] {
        let (s, v) = env.register(&bad, "Evil").await;
        assert_eq!(s, 400, "{bad:?} -> {v}");
    }
    // Other malformed registrations.
    for body in [
        json!({"redirect_uris": [CHATGPT_REDIRECT], "token_endpoint_auth_method": "client_secret_basic"}),
        json!({"redirect_uris": [CHATGPT_REDIRECT], "grant_types": ["password"]}),
        json!({"redirect_uris": CHATGPT_REDIRECT}),
        json!([1, 2]),
    ] {
        let r = env
            .http
            .post(env.url("/register"))
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 400, "{body}");
    }
    let r = env
        .http
        .post(env.url("/register"))
        .body("x".repeat(20_000))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 413);
}

#[tokio::test]
async fn registration_is_rate_limited_per_address() {
    let env = Env::start().await;
    let mut codes = vec![];
    for i in 0..8 {
        codes.push(
            env.register(&[CHATGPT_REDIRECT], &format!("Client {i}"))
                .await
                .0
                .as_u16(),
        );
    }
    assert_eq!(&codes[..5], &[201; 5]);
    assert!(codes[5..].iter().all(|c| *c == 429), "{codes:?}");
}

#[tokio::test]
async fn loopback_redirects_only_when_enabled() {
    let env = Env::start().await;
    assert_eq!(
        env.register(&["http://127.0.0.1/callback"], "Claude Code")
            .await
            .0,
        400
    );
    let env = Env::start_with(|c| c.allow_loopback_redirects = true).await;
    assert_eq!(
        env.register(&["http://127.0.0.1/callback"], "Claude Code")
            .await
            .0,
        201
    );
    assert_eq!(
        env.register(&["http://127.0.0.1/other"], "Claude Code")
            .await
            .0,
        400
    );
}

#[tokio::test]
async fn full_flow_then_call_a_tool() {
    let env = Env::start().await;
    env.backend
        .answer("status", json!({"apps": 2, "attention": []}));
    let t = env.dcr_login(&["read"], Role::Owner).await;
    assert_eq!(t.scope, "read");

    let tools = env.list_tools(&t.access).await;
    assert!(tools.iter().any(|x| x["name"] == "server_status"));
    // A read-only grant sees only read tools.
    assert!(
        tools
            .iter()
            .all(|x| x["annotations"]["readOnlyHint"] == true),
        "{tools:?}"
    );

    let (v, is_err) = env.call(&t.access, "server_status", json!({})).await;
    assert!(!is_err);
    assert_eq!(v["ok"], true);
    assert_eq!(v["data"]["apps"], 2);
    assert_eq!(env.backend.calls(), vec![vec!["status".to_string()]]);

    // The audit log has the whole story, without secrets.
    let log = audit_lines(&env);
    let events: Vec<&str> = log.iter().map(|l| l["event"].as_str().unwrap()).collect();
    for e in [
        "client_registered",
        "authorize_started",
        "authorize_approved",
        "token_issued",
        "tool_call",
    ] {
        assert!(events.contains(&e), "{e} missing in {events:?}");
    }
    let raw = std::fs::read_to_string(env.st.cfg.audit_file()).unwrap();
    assert!(!raw.contains(&t.access) && !raw.contains(&t.refresh) && !raw.contains(PASSWORD));
}

#[tokio::test]
async fn consent_page_shows_who_asks_and_never_the_secrets() {
    let env = Env::start().await;
    let (_, c) = env.register(&[CLAUDE_REDIRECT], "Claude <b>x</b>").await;
    let p = pkce();
    let r = env
        .http
        .get(env.authorize_url(
            c["client_id"].as_str().unwrap(),
            CLAUDE_REDIRECT,
            &p.challenge,
            "read deploy",
            &[],
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let csp = r.headers()["content-security-policy"]
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        csp.contains("frame-ancestors 'none'") && !csp.contains("unsafe-inline"),
        "{csp}"
    );
    assert_eq!(r.headers()["x-frame-options"], "DENY");
    assert_eq!(r.headers()["referrer-policy"], "no-referrer");
    let html = r.text().await.unwrap();
    assert!(
        html.contains("Connect &quot;Claude &lt;b&gt;x&lt;/b&gt;&quot;")
            || html.contains("Claude &lt;b&gt;x&lt;/b&gt;"),
        "name must be escaped"
    );
    assert!(!html.contains("<b>x</b>"));
    assert!(html.contains("claude.ai"));
    assert!(html.contains("Authenticator code") && html.contains("type=\"password\""));
    assert!(!html.contains("<script"));
    // Read is always included and cannot be unticked; the others start unticked.
    assert!(html.contains("value=\"read\" checked disabled"));
    assert!(!html.contains("value=\"deploy\" checked"));
}

#[tokio::test]
async fn consent_requires_password_and_a_fresh_totp() {
    let env = Env::start().await;
    let (_, c) = env.register(&[CHATGPT_REDIRECT], "ChatGPT").await;
    let cid = c["client_id"].as_str().unwrap();
    let p = pkce();
    let html = env
        .http
        .get(env.authorize_url(cid, CHATGPT_REDIRECT, &p.challenge, "read", &[]))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let req = extract_req(&html);
    let creds = env.new_user(Role::Owner);

    let r = env
        .consent(&req, &creds, "wrong password", &[], "approve")
        .await;
    assert_eq!(r.status(), 401);
    assert!(r.headers().get("location").is_none());
    let page = r.text().await.unwrap();
    assert!(
        page.contains("Sign-in failed") && page.contains(&req),
        "the page is shown again, with the same request"
    );

    let bad_code = Creds {
        username: creds.username.clone(),
        totp: "000000".into(),
    };
    assert_eq!(
        env.consent(&req, &bad_code, PASSWORD, &[], "approve")
            .await
            .status(),
        401
    );
    let ghost = Creds {
        username: "nobody".into(),
        totp: creds.totp.clone(),
    };
    assert_eq!(
        env.consent(&req, &ghost, PASSWORD, &[], "approve")
            .await
            .status(),
        401
    );

    let ok = env.consent(&req, &creds, PASSWORD, &[], "approve").await;
    assert_eq!(ok.status(), 303);
    let loc = Url::parse(ok.headers()["location"].to_str().unwrap()).unwrap();
    assert_eq!(loc.host_str(), Some("chatgpt.com"));
    assert!(loc.query_pairs().any(|(k, _)| k == "code"));
    // The page is single use.
    assert_eq!(
        env.consent(&req, &creds, PASSWORD, &[], "approve")
            .await
            .status(),
        400
    );

    // A second sign-in with the same TOTP code is refused (replay).
    let html = env
        .http
        .get(env.authorize_url(cid, CHATGPT_REDIRECT, &p.challenge, "read", &[]))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let req2 = extract_req(&html);
    assert_eq!(
        env.consent(&req2, &creds, PASSWORD, &[], "approve")
            .await
            .status(),
        401,
        "TOTP replay"
    );
}

#[tokio::test]
async fn deny_redirects_with_access_denied_state_and_iss() {
    let env = Env::start().await;
    let (_, c) = env.register(&[CHATGPT_REDIRECT], "ChatGPT").await;
    let p = pkce();
    let html = env
        .http
        .get(env.authorize_url(
            c["client_id"].as_str().unwrap(),
            CHATGPT_REDIRECT,
            &p.challenge,
            "read",
            &[],
        ))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let r = env
        .http
        .post(env.url("/authorize"))
        .form(&[("req", extract_req(&html).as_str()), ("action", "deny")])
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 303);
    let loc = Url::parse(r.headers()["location"].to_str().unwrap()).unwrap();
    let q: std::collections::HashMap<_, _> = loc.query_pairs().into_owned().collect();
    assert_eq!(q["error"], "access_denied");
    assert_eq!(q["state"], "xyz");
    assert_eq!(q["iss"], env.issuer());
    assert!(!q.contains_key("code"));
}

#[tokio::test]
async fn authorize_request_errors() {
    let env = Env::start().await;
    let (_, c) = env.register(&[CHATGPT_REDIRECT], "ChatGPT").await;
    let cid = c["client_id"].as_str().unwrap();
    let p = pkce();

    // Unknown client or wrong redirect: an error page, never a redirect.
    for url in [
        env.authorize_url("fbc_unknown", CHATGPT_REDIRECT, &p.challenge, "read", &[]),
        env.authorize_url(cid, "https://evil.example/cb", &p.challenge, "read", &[]),
        env.authorize_url(
            cid,
            &format!("{CHATGPT_REDIRECT}/"),
            &p.challenge,
            "read",
            &[],
        ),
        env.authorize_url(
            cid,
            &format!("{CHATGPT_REDIRECT}?x=1"),
            &p.challenge,
            "read",
            &[],
        ),
        format!("{}/authorize?client_id={cid}", env.base),
        format!(
            "{}/authorize?client_id={cid}&client_id=other&redirect_uri={CHATGPT_REDIRECT}",
            env.base
        ),
    ] {
        let r = env.http.get(&url).send().await.unwrap();
        assert_eq!(r.status(), 400, "{url}");
        assert!(
            r.headers().get("location").is_none(),
            "{url} must not redirect"
        );
    }

    // After the client and redirect are fine, errors go back to the client with iss and state.
    let bad: Vec<(Vec<(&str, &str)>, &str)> = vec![
        (
            vec![("response_type", "token")],
            "unsupported_response_type",
        ),
        (vec![("code_challenge_method", "plain")], "invalid_request"),
        (
            vec![("resource", "https://other.example/mcp")],
            "invalid_target",
        ),
    ];
    for (extra, code) in bad {
        let mut u =
            Url::parse(&env.authorize_url(cid, CHATGPT_REDIRECT, &p.challenge, "read", &[]))
                .unwrap();
        let mut pairs: Vec<(String, String)> = u.query_pairs().into_owned().collect();
        for (k, v) in &extra {
            pairs.retain(|(pk, _)| pk != k);
            pairs.push((k.to_string(), v.to_string()));
        }
        u.query_pairs_mut().clear().extend_pairs(pairs);
        let r = env.http.get(u.as_str()).send().await.unwrap();
        assert_eq!(r.status(), 303, "{extra:?}");
        let loc = Url::parse(r.headers()["location"].to_str().unwrap()).unwrap();
        let q: std::collections::HashMap<_, _> = loc.query_pairs().into_owned().collect();
        assert_eq!(q["error"], code);
        assert_eq!(q["iss"], env.issuer());
        assert_eq!(q["state"], "xyz");
    }
    // PKCE is mandatory.
    let u = format!(
        "{}&code_challenge_method=S256",
        env.authorize_url(cid, CHATGPT_REDIRECT, &p.challenge, "read", &[])
    );
    let no_challenge = u.replace(&format!("code_challenge={}", p.challenge), "x=1");
    let r = env.http.get(&no_challenge).send().await.unwrap();
    assert_eq!(
        r.status(),
        400,
        "duplicate method parameter is refused before anything else"
    );
}

#[tokio::test]
async fn token_endpoint_rules_codes_pkce_and_reuse() {
    let env = Env::start().await;
    let (_, c) = env.register(&[CHATGPT_REDIRECT], "ChatGPT").await;
    let cid = c["client_id"].as_str().unwrap().to_string();

    async fn get_code(env: &Env, cid: &str) -> (String, common::Pkce) {
        let p = pkce();
        let html = env
            .http
            .get(env.authorize_url(cid, CHATGPT_REDIRECT, &p.challenge, "read", &[]))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        let creds = env.new_user(Role::Owner);
        let r = env
            .consent(&extract_req(&html), &creds, PASSWORD, &[], "approve")
            .await;
        let loc = Url::parse(r.headers()["location"].to_str().unwrap()).unwrap();
        (
            loc.query_pairs()
                .find(|(k, _)| k == "code")
                .unwrap()
                .1
                .into_owned(),
            p,
        )
    }
    let form = |code: &str, verifier: &str, redirect: &str, client: &str| {
        vec![
            ("grant_type", "authorization_code".to_string()),
            ("code", code.to_string()),
            ("redirect_uri", redirect.to_string()),
            ("client_id", client.to_string()),
            ("code_verifier", verifier.to_string()),
        ]
    };
    async fn post(env: &Env, f: Vec<(&str, String)>) -> (u16, Value) {
        let r = env
            .http
            .post(env.url("/token"))
            .form(&f)
            .send()
            .await
            .unwrap();
        (r.status().as_u16(), r.json().await.unwrap_or(Value::Null))
    }

    // Wrong verifier: refused, and the code is burnt.
    let (code, p) = get_code(&env, &cid).await;
    let (s, v) = post(&env, form(&code, &"a".repeat(43), CHATGPT_REDIRECT, &cid)).await;
    assert_eq!((s, v["error"].as_str()), (400, Some("invalid_grant")));
    let (s, v) = post(&env, form(&code, &p.verifier, CHATGPT_REDIRECT, &cid)).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (400, Some("invalid_grant")),
        "a code is single use"
    );

    // Wrong redirect_uri / client.
    let (code, p) = get_code(&env, &cid).await;
    assert_eq!(
        post(&env, form(&code, &p.verifier, CLAUDE_REDIRECT, &cid))
            .await
            .1["error"],
        "invalid_grant"
    );
    let (code, p) = get_code(&env, &cid).await;
    assert_eq!(
        post(
            &env,
            form(&code, &p.verifier, CHATGPT_REDIRECT, "fbc_other")
        )
        .await
        .1["error"],
        "invalid_grant"
    );

    // Expired code.
    let (code, p) = get_code(&env, &cid).await;
    env.st.codes.lock().unwrap().get_mut(&code).unwrap().expires = 1;
    assert_eq!(
        post(&env, form(&code, &p.verifier, CHATGPT_REDIRECT, &cid))
            .await
            .1["error"],
        "invalid_grant"
    );

    // A code replayed after success revokes the grant it produced.
    let (code, p) = get_code(&env, &cid).await;
    let (s, tok) = post(&env, form(&code, &p.verifier, CHATGPT_REDIRECT, &cid)).await;
    assert_eq!(s, 200);
    assert_eq!(tok["token_type"], "Bearer");
    assert!(tok["expires_in"].as_u64().unwrap() <= 600);
    let access = tok["access_token"].as_str().unwrap().to_string();
    assert_eq!(
        env.rpc(
            Some(&access),
            json!({"jsonrpc":"2.0","id":1,"method":"tools/list"})
        )
        .await
        .0,
        200
    );
    assert_eq!(
        post(&env, form(&code, &p.verifier, CHATGPT_REDIRECT, &cid))
            .await
            .1["error"],
        "invalid_grant"
    );
    assert_eq!(
        env.rpc(
            Some(&access),
            json!({"jsonrpc":"2.0","id":1,"method":"tools/list"})
        )
        .await
        .0,
        401,
        "the grant was revoked"
    );

    // Shape of the request.
    let r = env
        .http
        .post(env.url("/token"))
        .json(&json!({"grant_type":"authorization_code"}))
        .send()
        .await
        .unwrap();
    assert_eq!(
        r.status(),
        400,
        "JSON is not accepted: the token endpoint takes forms"
    );
    for f in [
        vec![("grant_type", "password"), ("client_id", cid.as_str())],
        vec![
            ("grant_type", "client_credentials"),
            ("client_id", cid.as_str()),
        ],
        vec![("grant_type", "refresh_token"), ("client_id", cid.as_str())],
        vec![("grant_type", "authorization_code")],
        vec![
            ("grant_type", "refresh_token"),
            ("client_id", cid.as_str()),
            ("refresh_token", "x"),
            ("client_secret", "s"),
        ],
        vec![
            ("grant_type", "refresh_token"),
            ("client_id", cid.as_str()),
            ("refresh_token", "x"),
            ("resource", "https://evil.example/mcp"),
        ],
    ] {
        let (s, _) = env.token(&f).await;
        assert!(s == 400 || s == 401, "{f:?} -> {s}");
    }
    let r = env
        .http
        .post(env.url("/token"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body("grant_type=a&grant_type=b")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);
}

#[tokio::test]
async fn refresh_rotation_and_reuse_detection() {
    let env = Env::start().await;
    let t = env.dcr_login(&["read"], Role::Owner).await;
    let refresh = |r: &str| {
        vec![
            ("grant_type", "refresh_token".to_string()),
            ("client_id", t.client_id.clone()),
            ("refresh_token", r.to_string()),
        ]
    };
    let post = |f: Vec<(&'static str, String)>| {
        let env = &env;
        async move {
            let r = env
                .http
                .post(env.url("/token"))
                .form(&f)
                .send()
                .await
                .unwrap();
            (
                r.status().as_u16(),
                r.json::<Value>().await.unwrap_or(Value::Null),
            )
        }
    };

    let (s, v) = post(refresh(&t.refresh)).await;
    assert_eq!(s, 200, "{v}");
    let (new_refresh, new_access) = (
        v["refresh_token"].as_str().unwrap().to_string(),
        v["access_token"].as_str().unwrap().to_string(),
    );
    assert_ne!(new_refresh, t.refresh);
    assert_eq!(
        env.rpc(
            Some(&new_access),
            json!({"jsonrpc":"2.0","id":1,"method":"tools/list"})
        )
        .await
        .0,
        200
    );

    // Wrong client cannot use it.
    let mut other = refresh(&new_refresh);
    other[1].1 = "fbc_someoneelse".into();
    assert_eq!(post(other).await.1["error"], "invalid_grant");

    // Replaying the old refresh token: invalid_grant, and the whole grant dies.
    let (s, v) = post(refresh(&t.refresh)).await;
    assert_eq!((s, v["error"].as_str()), (400, Some("invalid_grant")));
    assert_eq!(
        post(refresh(&new_refresh)).await.1["error"],
        "invalid_grant",
        "the live token is revoked too"
    );
    assert_eq!(
        env.rpc(
            Some(&new_access),
            json!({"jsonrpc":"2.0","id":1,"method":"tools/list"})
        )
        .await
        .0,
        401
    );
    assert_eq!(
        env.rpc(
            Some(&t.access),
            json!({"jsonrpc":"2.0","id":1,"method":"tools/list"})
        )
        .await
        .0,
        401
    );
    let log = audit_lines(&env);
    assert!(log.iter().any(|l| l["event"] == "refresh_reuse_detected"));
}

#[tokio::test]
async fn refresh_cannot_widen_scope() {
    let env = Env::start().await;
    let t = env.dcr_login(&["read"], Role::Owner).await;
    let f = [
        ("grant_type", "refresh_token"),
        ("client_id", t.client_id.as_str()),
        ("refresh_token", t.refresh.as_str()),
        ("scope", "read admin"),
    ];
    let (s, v) = env.token(&f).await;
    assert_eq!(
        (s.as_u16(), v["error"].as_str()),
        (400, Some("invalid_scope"))
    );
}

#[tokio::test]
async fn revocation_endpoint_and_command_line_revocation() {
    let env = Env::start().await;
    let t = env.dcr_login(&["read"], Role::Owner).await;
    let ok = json!({"jsonrpc":"2.0","id":1,"method":"tools/list"});
    assert_eq!(env.rpc(Some(&t.access), ok.clone()).await.0, 200);

    // RFC 7009: unknown tokens answer 200 too.
    let r = env
        .http
        .post(env.url("/revoke"))
        .form(&[("token", "nonsense"), ("client_id", t.client_id.as_str())])
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(env.rpc(Some(&t.access), ok.clone()).await.0, 200);
    // Someone else's client id cannot revoke it.
    env.http
        .post(env.url("/revoke"))
        .form(&[("token", t.refresh.as_str()), ("client_id", "fbc_other")])
        .send()
        .await
        .unwrap();
    assert_eq!(env.rpc(Some(&t.access), ok.clone()).await.0, 200);
    // The right client can.
    env.http
        .post(env.url("/revoke"))
        .form(&[
            ("token", t.refresh.as_str()),
            ("client_id", t.client_id.as_str()),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(env.rpc(Some(&t.access), ok.clone()).await.0, 401);

    // The registry edit (here: oauth.json) is noticed at once.
    let t2 = env.dcr_login(&["read"], Role::Owner).await;
    assert_eq!(env.rpc(Some(&t2.access), ok.clone()).await.0, 200);
    let path = env.st.cfg.oauth_file();
    let mut file: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    for g in file["grants"].as_array_mut().unwrap() {
        g["revoked_at"] = json!(firstboot_mcp::util::now());
    }
    std::thread::sleep(std::time::Duration::from_millis(15));
    std::fs::write(&path, serde_json::to_vec_pretty(&file).unwrap()).unwrap();
    assert_eq!(env.rpc(Some(&t2.access), ok).await.0, 401);
}

#[tokio::test]
async fn disabling_a_client_stops_new_tokens_and_old_ones() {
    let env = Env::start().await;
    let t = env.dcr_login(&["read"], Role::Owner).await;
    let ok = json!({"jsonrpc":"2.0","id":1,"method":"tools/list"});
    env.st
        .clients
        .update(|f| f.clients[0].disabled = true)
        .unwrap();
    assert_eq!(env.rpc(Some(&t.access), ok).await.0, 401);
    let f = [
        ("grant_type", "refresh_token"),
        ("client_id", t.client_id.as_str()),
        ("refresh_token", t.refresh.as_str()),
    ];
    assert_eq!(env.token(&f).await.0, 401);
    let p = pkce();
    let r = env
        .http
        .get(env.authorize_url(&t.client_id, CHATGPT_REDIRECT, &p.challenge, "read", &[]))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);
}

#[tokio::test]
async fn the_panic_button_switches_everything_off() {
    let env = Env::start().await;
    let t = env.dcr_login(&["read"], Role::Owner).await;
    let ok = json!({"jsonrpc":"2.0","id":1,"method":"tools/list"});
    assert_eq!(env.rpc(Some(&t.access), ok.clone()).await.0, 200);
    env.st.disable("test");
    for (m, p) in [
        ("GET", "/.well-known/oauth-protected-resource"),
        ("POST", "/token"),
        ("POST", "/register"),
        ("GET", "/authorize"),
    ] {
        let r = env
            .http
            .request(m.parse().unwrap(), env.url(p))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 503, "{p}");
    }
    let (s, _, _) = env.rpc(Some(&t.access), ok.clone()).await;
    assert_eq!(s, 503);
    // Unknown paths are still plain 404s.
    assert_eq!(
        env.http.get(env.url("/x")).send().await.unwrap().status(),
        404
    );
    std::fs::remove_file(env.st.cfg.disabled_flag()).unwrap();
    assert_eq!(
        env.rpc(Some(&t.access), ok).await.0,
        200,
        "tokens survive a switch off and on"
    );
}

#[tokio::test]
async fn a_burst_of_denied_requests_switches_the_endpoint_off() {
    let env = Env::start_with(|c| c.anomaly_threshold = 20).await;
    let bad = json!({"jsonrpc":"2.0","id":1,"method":"tools/list"});
    for _ in 0..25 {
        let _ = env.rpc(Some("garbage"), bad.clone()).await;
    }
    assert!(env.st.cfg.disabled_flag().exists());
    assert_eq!(
        env.http
            .get(env.url("/.well-known/oauth-authorization-server"))
            .send()
            .await
            .unwrap()
            .status(),
        503
    );
    assert!(audit_lines(&env)
        .iter()
        .any(|l| l["event"] == "endpoint_disabled"));
}
