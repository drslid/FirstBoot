mod common;

use common::*;
use firstboot_mcp::config::Role;
use firstboot_mcp::jwt::TokenSigner;
use firstboot_mcp::util;
use serde_json::{json, Value};

fn list() -> Value {
    json!({"jsonrpc":"2.0","id":1,"method":"tools/list"})
}

async fn real_grant(env: &Env, scopes: &[&str]) -> (Tokens, firstboot_mcp::store::GrantRecord) {
    let t = env.dcr_login(scopes, Role::Owner).await;
    let g = env.st.clients.grants().pop().unwrap();
    (t, g)
}

#[tokio::test]
async fn every_request_validates_signature_issuer_audience_expiry() {
    let env = Env::start().await;
    let (t, g) = real_grant(&env, &["read"]).await;
    let mk = |tweak: &dyn Fn(&mut firstboot_mcp::jwt::Claims)| {
        env.forge(|c| {
            c.grant = g.grant_id.clone();
            c.client_id = g.client_id.clone();
            tweak(c);
        })
    };

    // The harness itself: a correctly forged token works, so the failures below are about the claim.
    assert_eq!(env.rpc(Some(&mk(&|_| {})), list()).await.0, 200);

    let now = util::now();
    let cases: Vec<(&str, String)> = vec![
        (
            "audience: another server",
            mk(&|c| c.aud = "https://other.example/mcp".into()),
        ),
        (
            "audience: the issuer without /mcp",
            mk(&|c| c.aud = c.iss.clone()),
        ),
        (
            "audience: a trailing slash",
            mk(&|c| c.aud = format!("{}/", c.aud)),
        ),
        ("issuer", mk(&|c| c.iss = "https://evil.example".into())),
        ("expired", mk(&|c| c.exp = now - 100)),
        ("not yet valid", mk(&|c| c.nbf = now + 3600)),
        ("signed by another key", {
            let other = TokenSigner::from_seed([9; 32]);
            let mut c = firstboot_mcp::jwt::Claims {
                iss: env.issuer(),
                sub: "owner".into(),
                aud: env.resource(),
                exp: now + 600,
                iat: now,
                nbf: now,
                jti: "j".into(),
                scope: "admin".into(),
                client_id: g.client_id.clone(),
                grant: g.grant_id.clone(),
            };
            c.scope = "read".into();
            other.sign(&c)
        }),
        ("unknown grant", mk(&|c| c.grant = "g_doesnotexist".into())),
        (
            "grant of another client",
            mk(&|c| c.client_id = "fbc_other".into()),
        ),
        ("alg none", {
            let h = util::b64(br#"{"alg":"none","typ":"JWT"}"#);
            let p = util::b64(json!({"iss":env.issuer(),"sub":"owner","aud":env.resource(),"exp":now+600,"iat":now,"nbf":now,"jti":"j","scope":"admin","client_id":g.client_id,"grant":g.grant_id}).to_string().as_bytes());
            format!("{h}.{p}.")
        }),
        ("alg HS256", {
            let h = util::b64(br#"{"alg":"HS256","typ":"JWT"}"#);
            let p = util::b64(json!({"iss":env.issuer(),"sub":"owner","aud":env.resource(),"exp":now+600,"iat":now,"nbf":now,"jti":"j","scope":"admin","client_id":g.client_id,"grant":g.grant_id}).to_string().as_bytes());
            format!("{h}.{p}.{}", util::b64(b"whatever"))
        }),
        ("a refresh token as bearer", t.refresh.clone()),
        ("garbage", "not-a-token".into()),
        ("empty-ish", "a.b.c".into()),
        ("huge", "x".repeat(20_000)),
    ];
    for (name, token) in cases {
        let (s, h, _) = env.rpc(Some(&token), list()).await;
        assert_eq!(s, 401, "{name}");
        let www = h["www-authenticate"].to_str().unwrap();
        assert!(
            www.contains("error=\"invalid_token\"") && www.contains("resource_metadata="),
            "{name}: {www}"
        );
    }

    // Other ways of presenting a token are not accepted.
    let r = env
        .http
        .post(env.url(&format!("/mcp?access_token={}", t.access)))
        .header("content-type", "application/json")
        .body(list().to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401, "tokens in the query string are ignored");
    for h in [
        "Basic dXNlcjpwYXNz",
        "Bearer",
        "bearer ",
        "Token abc",
        &format!("Bearer{}", t.access),
    ] {
        let r = env
            .http
            .post(env.url("/mcp"))
            .header("authorization", h)
            .header("content-type", "application/json")
            .body(list().to_string())
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 401, "{h}");
    }
    let r = env
        .http
        .post(env.url("/mcp"))
        .header("x-api-key", &t.access)
        .header("content-type", "application/json")
        .body(list().to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401, "no API keys: OAuth only");
}

#[tokio::test]
async fn a_missing_scope_is_a_403_with_the_scope_to_ask_for() {
    let env = Env::start().await;
    let t = env.dcr_login(&["read"], Role::Owner).await;
    let call = |name: &str, args: Value| json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":name,"arguments":args}});

    let (s, h, _) = env
        .rpc(
            Some(&t.access),
            call("deploy_app", json!({"app":"shop","image":"nginx:1"})),
        )
        .await;
    assert_eq!(s, 403);
    let www = h["www-authenticate"].to_str().unwrap();
    assert!(
        www.contains("error=\"insufficient_scope\"") && www.contains("scope=\"deploy\""),
        "{www}"
    );
    let (s, h, _) = env
        .rpc(
            Some(&t.access),
            call("ban_add", json!({"address":"8.8.8.8"})),
        )
        .await;
    assert_eq!(s, 403);
    assert!(h["www-authenticate"]
        .to_str()
        .unwrap()
        .contains("scope=\"security\""));
    // In a batch, one forbidden call is enough to refuse everything.
    let batch = json!([
        call("server_status", json!({})),
        call("vpn_add", json!({"name":"x"}))
    ]);
    assert_eq!(env.rpc(Some(&t.access), batch).await.0, 403);
    assert!(env.backend.calls().is_empty(), "nothing ran");

    // A token whose scope claim is wider than its grant gets the grant's scopes (the grant is the truth).
    let g = env.st.clients.grants().pop().unwrap();
    let wide = env.forge(|c| {
        c.grant = g.grant_id.clone();
        c.client_id = g.client_id.clone();
        c.scope = "admin".into();
    });
    assert_eq!(
        env.rpc(Some(&wide), call("restart_app", json!({"app":"shop"})))
            .await
            .0,
        403
    );

    // A token without any usable scope.
    let none = env.forge(|c| {
        c.grant = g.grant_id.clone();
        c.client_id = g.client_id.clone();
        c.scope = "nonsense".into();
    });
    let (s, h, _) = env.rpc(Some(&none), list()).await;
    assert_eq!(s, 403);
    assert!(h["www-authenticate"]
        .to_str()
        .unwrap()
        .contains("insufficient_scope"));

    // The audit log records the refusal.
    assert!(audit_lines(&env)
        .iter()
        .any(|l| l["event"] == "scope_denied" && l["needed"] == "deploy"));
}

#[tokio::test]
async fn the_role_of_the_signer_caps_the_scopes() {
    let env = Env::start().await;
    let viewer = env
        .dcr_login(
            &["read", "deploy", "network", "security", "admin"],
            Role::Viewer,
        )
        .await;
    assert_eq!(viewer.scope, "read");
    let deployer = env
        .dcr_login(&["read", "deploy", "network", "admin"], Role::Deployer)
        .await;
    assert_eq!(deployer.scope, "read operate deploy");
    let owner = env
        .dcr_login(&["read", "deploy", "network"], Role::Owner)
        .await;
    assert_eq!(owner.scope, "read operate deploy network");
    // Reading is always granted, even if the page was submitted with nothing ticked.
    let none = env.dcr_login(&[], Role::Owner).await;
    assert_eq!(none.scope, "read");

    // A role change on the panel (editing the grant) takes effect on the next call.
    let g = env
        .st
        .clients
        .grants()
        .into_iter()
        .find(|g| g.scopes.len() == 4)
        .unwrap();
    assert!(
        !env.call(&owner.access, "restart_app", json!({"app":"shop"}))
            .await
            .1
    );
    env.st
        .clients
        .update(|f| {
            f.grants
                .iter_mut()
                .find(|x| x.grant_id == g.grant_id)
                .unwrap()
                .role = Role::Viewer
        })
        .unwrap();
    let body = json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"restart_app","arguments":{"app":"shop"}}});
    assert_eq!(env.rpc(Some(&owner.access), body).await.0, 403);
}

#[tokio::test]
async fn client_metadata_documents_work_and_are_cached() {
    let env = Env::start().await;
    let id = "https://chatgpt.com/oauth/client.json";
    env.fetcher.docs.lock().unwrap().insert(
        id.into(),
        json!({"client_id": id, "client_name": "ChatGPT", "redirect_uris": [CHATGPT_REDIRECT], "token_endpoint_auth_method": "none",
               "grant_types": ["authorization_code", "refresh_token"]})
        .to_string()
        .into_bytes(),
    );
    let t = env
        .login(id, CHATGPT_REDIRECT, &["read"], Role::Owner)
        .await;
    assert_eq!(env.rpc(Some(&t.access), list()).await.0, 200);
    let t2 = env
        .login(id, CHATGPT_REDIRECT, &["read"], Role::Owner)
        .await;
    assert_eq!(env.rpc(Some(&t2.access), list()).await.0, 200);
    assert_eq!(
        env.fetcher.calls.lock().unwrap().len(),
        1,
        "the document is cached"
    );
    // Refresh works for a metadata-document client too.
    let (s, v) = env
        .token(&[
            ("grant_type", "refresh_token"),
            ("client_id", id),
            ("refresh_token", &t.refresh),
        ])
        .await;
    assert_eq!(s, 200, "{v}");
}

#[tokio::test]
async fn client_metadata_documents_cannot_be_used_for_ssrf() {
    let env = Env::start().await;
    let p = pkce();
    for hostile in [
        "https://127.0.0.1/client.json",
        "https://127.0.0.1:443/client.json",
        "https://[::1]/client.json",
        "https://[::ffff:127.0.0.1]/client.json",
        "https://169.254.169.254/latest/meta-data/",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://2130706433/client.json",
        "https://0x7f000001/client.json",
        "https://localhost/client.json",
        "https://10.0.0.1/client.json",
        "http://chatgpt.com/oauth/client.json",
        "https://chatgpt.com@evil.example/oauth/client.json",
        "https://evil.example/oauth/client.json",
        "https://chatgpt.com.evil.example/oauth/client.json",
        "https://chatgpt.com:8443/oauth/client.json",
        "https://chatgpt.com/",
        "file:///etc/passwd",
        "gopher://chatgpt.com/_x",
        "ftp://chatgpt.com/x",
    ] {
        let r = env
            .http
            .get(env.authorize_url(hostile, CHATGPT_REDIRECT, &p.challenge, "read", &[]))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 400, "{hostile}");
        assert!(r.headers().get("location").is_none());
    }
    assert!(
        env.fetcher.calls.lock().unwrap().is_empty(),
        "no hostile URL ever reached the fetcher: {:?}",
        env.fetcher.calls.lock().unwrap()
    );
    // And a hostile client_id cannot get tokens either.
    let (s, _) = env
        .token(&[
            ("grant_type", "refresh_token"),
            ("client_id", "https://127.0.0.1/c"),
            ("refresh_token", "x"),
        ])
        .await;
    assert_eq!(s, 400);
}

#[tokio::test]
async fn client_metadata_documents_are_validated() {
    let env = Env::start().await;
    let p = pkce();
    let id = "https://chatgpt.com/oauth/client.json";
    let docs = [
        json!({"client_id": id, "redirect_uris": ["https://evil.example/cb"]}),
        json!({"client_id": "https://chatgpt.com/other.json", "redirect_uris": [CHATGPT_REDIRECT]}),
        json!({"client_id": id, "redirect_uris": [CHATGPT_REDIRECT], "client_secret": "s3cret"}),
        json!({"client_id": id, "redirect_uris": [CHATGPT_REDIRECT], "token_endpoint_auth_method": "client_secret_basic"}),
        json!({"client_id": id, "redirect_uris": []}),
        json!([1]),
    ];
    for doc in docs {
        env.fetcher
            .docs
            .lock()
            .unwrap()
            .insert(id.into(), doc.to_string().into_bytes());
        env.st.cimd_cache.lock().unwrap().clear();
        let r = env
            .http
            .get(env.authorize_url(id, CHATGPT_REDIRECT, &p.challenge, "read", &[]))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 400, "{doc}");
    }
    // A document that cannot be fetched at all.
    env.fetcher.docs.lock().unwrap().clear();
    env.st.cimd_cache.lock().unwrap().clear();
    assert_eq!(
        env.http
            .get(env.authorize_url(id, CHATGPT_REDIRECT, &p.challenge, "read", &[]))
            .send()
            .await
            .unwrap()
            .status(),
        400
    );

    // Any host may publish one only when the owner says so, and private hosts never.
    let env = Env::start_with(|c| c.cimd_any_host = true).await;
    let other = "https://client.example.org/meta.json";
    env.fetcher.docs.lock().unwrap().insert(
        other.into(),
        json!({"client_id": other, "client_name": "Other", "redirect_uris": [CLAUDE_REDIRECT]})
            .to_string()
            .into_bytes(),
    );
    let r = env
        .http
        .get(env.authorize_url(other, CLAUDE_REDIRECT, &p.challenge, "read", &[]))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let r = env
        .http
        .get(env.authorize_url(
            "https://127.0.0.1/meta.json",
            CLAUDE_REDIRECT,
            &p.challenge,
            "read",
            &[],
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);
}

fn registry(env: &Env, token: &str, scopes: &[&str], revoked: bool, disabled: bool) {
    let body = json!({"disabled": disabled, "clients": [{
        "id": "a1b2c3d4", "name": "claude", "scopes": scopes, "created_at": util::now(),
        "expires_at": util::now() + 3600, "revoked": revoked, "token_sha256": util::sha256_hex(token.as_bytes())
    }]});
    std::thread::sleep(std::time::Duration::from_millis(15));
    std::fs::write(env.st.cfg.registry_file(), body.to_string()).unwrap();
}

#[tokio::test]
async fn static_tokens_from_the_command_line_work_within_their_scopes() {
    let env = Env::start().await;
    let token = "fbmcp_0123456789abcdef0123456789abcdef";
    registry(&env, token, &["read", "operate"], false, false);
    let call = |name: &str, args: Value| json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":name,"arguments":args}});

    assert_eq!(env.rpc(Some(token), list()).await.0, 200);
    let names: Vec<String> = env
        .list_tools(token)
        .await
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect();
    assert!(names.contains(&"restart_app".into()) && names.contains(&"backup_now".into()));
    assert!(!names.contains(&"deploy_app".into()) && !names.contains(&"vpn_add".into()));
    let (v, is_err) = env.call(token, "restart_app", json!({"app":"shop"})).await;
    assert!(!is_err, "{v}");
    let (s, h, _) = env
        .rpc(
            Some(token),
            call("deploy_app", json!({"app":"shop","image":"nginx:1"})),
        )
        .await;
    assert_eq!(s, 403);
    assert!(h["www-authenticate"]
        .to_str()
        .unwrap()
        .contains("scope=\"deploy\""));
    // Dangerous actions are never exempt: a static token needs the owner's approval like OAuth does.
    registry(&env, token, &["read", "network"], false, false);
    let (v, _) = env.call(token, "vpn_add", json!({"name":"Phone"})).await;
    assert_eq!(v["status"], "approval_required");

    // Wrong, revoked, expired-style and disabled.
    assert_eq!(env.rpc(Some("fbmcp_wrong0123456789"), list()).await.0, 401);
    registry(&env, token, &["read"], true, false);
    assert_eq!(
        env.rpc(Some(token), list()).await.0,
        401,
        "revoked by `firstboot mcp revoke`"
    );
    registry(&env, token, &["read"], false, true);
    assert_eq!(
        env.rpc(Some(token), list()).await.0,
        503,
        "`firstboot mcp disable` switches everything off, OAuth too"
    );
    let oauth = {
        std::fs::remove_file(env.st.cfg.registry_file()).unwrap();
        env.dcr_login(&["read"], Role::Owner).await
    };
    assert_eq!(env.rpc(Some(&oauth.access), list()).await.0, 200);
    registry(&env, token, &["read"], false, true);
    assert_eq!(
        env.rpc(Some(&oauth.access), list()).await.0,
        503,
        "the registry's switch covers the OAuth tokens as well"
    );
}

#[tokio::test]
async fn static_tokens_can_be_turned_off() {
    let env = Env::start_with(|c| c.static_tokens = false).await;
    let token = "fbmcp_0123456789abcdef0123456789abcdef";
    registry(&env, token, &["read"], false, false);
    assert_eq!(env.rpc(Some(token), list()).await.0, 401);
}
