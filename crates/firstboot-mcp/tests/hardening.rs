//! The fixes of the security audit: consent confirmation, grants that follow the user, the audit
//! files, the app filter of `server_status`, registration limits and the user name in the log.

mod common;

use common::*;
use firstboot_mcp::config::Role;
use firstboot_mcp::users::hash_password_cheap;
use serde_json::{json, Value};

fn ping() -> Value {
    json!({"jsonrpc":"2.0","id":1,"method":"tools/list"})
}

fn last_grant_user(env: &Env) -> String {
    env.st.clients.grants().pop().unwrap().user
}

async fn authorize_page(env: &Env, client_id: &str, redirect: &str) -> String {
    let p = pkce();
    let r = env
        .http
        .get(env.authorize_url(client_id, redirect, &p.challenge, "read", &[]))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    r.text().await.unwrap()
}

#[tokio::test]
async fn consent_needs_an_explicit_confirmation_and_shows_what_it_can() {
    let env = Env::start().await;
    let (_, c) = env.register(&[CHATGPT_REDIRECT], "ChatGPT").await;
    let cid = c["client_id"].as_str().unwrap();
    let html = authorize_page(&env, cid, CHATGPT_REDIRECT).await;
    // The whole redirect address, the client ID and when it registered, not only a host name.
    assert!(
        html.contains(CHATGPT_REDIRECT) && html.contains(cid),
        "{html}"
    );
    assert!(html.contains("Registered") && html.contains("just now"));
    assert!(html.contains("name=\"confirm\"") && html.contains("it is new"));
    let req = extract_req(&html);
    let creds = env.new_user(Role::Owner);

    // The right password and code, but no confirmation: the page again, and no attempt is spent.
    let form = [
        ("req", req.as_str()),
        ("username", creds.username.as_str()),
        ("password", PASSWORD),
        ("totp", creds.totp.as_str()),
        ("action", "approve"),
    ];
    let r = env
        .http
        .post(env.url("/authorize"))
        .form(&form)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);
    assert!(r.headers().get("location").is_none());
    assert!(r.text().await.unwrap().contains("Tick the box"));
    // With it, the same code still works: it was not used up.
    let ok = env.consent(&req, &creds, PASSWORD, &[], "approve").await;
    assert_eq!(ok.status(), 303);

    // Once the owner approved the client, the page says so, and still asks for the confirmation.
    env.login(cid, CHATGPT_REDIRECT, &["read"], Role::Owner)
        .await;
    let html = authorize_page(&env, cid, CHATGPT_REDIRECT).await;
    assert!(html.contains("You approved an app with this client ID before"));
    assert!(html.contains("name=\"confirm\""));
}

#[tokio::test]
async fn a_grant_ends_when_its_user_is_disabled_demoted_deleted_or_reset() {
    let env = Env::start().await;

    // Disabled in the panel.
    let t = env.dcr_login(&["read", "deploy"], Role::Owner).await;
    assert_eq!(env.rpc(Some(&t.access), ping()).await.0, 200);
    let user = last_grant_user(&env);
    env.edit_user(&user, |u| u["disabled"] = json!(true));
    assert_eq!(env.rpc(Some(&t.access), ping()).await.0, 401);
    assert!(!env.st.clients.grants().pop().unwrap().is_active());
    let (s, v) = env
        .token(&[
            ("grant_type", "refresh_token"),
            ("client_id", &t.client_id),
            ("refresh_token", &t.refresh),
        ])
        .await;
    assert_eq!(
        (s.as_u16(), v["error"].as_str()),
        (400, Some("invalid_grant"))
    );
    // Enabling the user again does not bring the grant back.
    env.edit_user(&user, |u| u["disabled"] = json!(false));
    assert_eq!(env.rpc(Some(&t.access), ping()).await.0, 401);
    assert!(audit_lines(&env)
        .iter()
        .any(|l| l["event"] == "grant_revoked" && l["why"] == "user_missing_or_disabled"));

    // Deleted: the refresh token is refused too, and does not rotate.
    let t = env.dcr_login(&["read"], Role::Owner).await;
    let user = last_grant_user(&env);
    env.remove_user(&user);
    let (s, v) = env
        .token(&[
            ("grant_type", "refresh_token"),
            ("client_id", &t.client_id),
            ("refresh_token", &t.refresh),
        ])
        .await;
    assert_eq!(
        (s.as_u16(), v["error"].as_str()),
        (400, Some("invalid_grant"))
    );
    assert_eq!(env.rpc(Some(&t.access), ping()).await.0, 401);

    // Demoted: an owner who becomes a deployer takes the owner's grants with them.
    let t = env.dcr_login(&["read", "network"], Role::Owner).await;
    let user = last_grant_user(&env);
    assert_eq!(env.rpc(Some(&t.access), ping()).await.0, 200);
    env.edit_user(&user, |u| u["role"] = json!("deployer"));
    assert_eq!(env.rpc(Some(&t.access), ping()).await.0, 401);
    assert!(audit_lines(&env)
        .iter()
        .any(|l| l["event"] == "grant_revoked" && l["why"] == "user_demoted"));

    // A new password (or authenticator secret) ends the grants made with the old one.
    let t = env.dcr_login(&["read"], Role::Owner).await;
    let user = last_grant_user(&env);
    assert_eq!(env.rpc(Some(&t.access), ping()).await.0, 200);
    env.edit_user(&user, |u| {
        u["password_hash"] = json!(hash_password_cheap("new"))
    });
    assert_eq!(env.rpc(Some(&t.access), ping()).await.0, 401);
    assert!(audit_lines(&env)
        .iter()
        .any(|l| l["event"] == "grant_revoked" && l["why"] == "credentials_changed"));
}

#[tokio::test]
async fn a_promotion_or_an_unrelated_edit_does_not_widen_or_end_a_grant() {
    let env = Env::start().await;
    let t = env
        .dcr_login(&["read", "deploy", "admin"], Role::Viewer)
        .await;
    let user = last_grant_user(&env);
    assert_eq!(t.scope, "read");
    env.edit_user(&user, |u| {
        u["role"] = json!("owner");
        u["note"] = json!("promoted");
    });
    assert_eq!(env.rpc(Some(&t.access), ping()).await.0, 200);
    let tools = env.list_tools(&t.access).await;
    assert!(
        tools
            .iter()
            .all(|x| x["annotations"]["readOnlyHint"] == true),
        "the grant keeps the role it was made with"
    );
    // The refresh token still works and the scope is still read.
    let (s, v) = env
        .token(&[
            ("grant_type", "refresh_token"),
            ("client_id", &t.client_id),
            ("refresh_token", &t.refresh),
        ])
        .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["scope"], "read");
}

#[tokio::test]
async fn bad_tokens_cannot_push_the_owners_log_out() {
    let env = Env::start().await;
    let t = env.dcr_login(&["read"], Role::Owner).await;
    let owner_log = std::fs::read_to_string(env.st.cfg.audit_file()).unwrap();
    for i in 0..60 {
        let (s, _, _) = env.rpc(Some(&format!("junk-{i}")), ping()).await;
        assert_eq!(s, 401);
    }
    // The signed-in owner's log did not move; the public one has one line for this source.
    assert_eq!(
        std::fs::read_to_string(env.st.cfg.audit_file()).unwrap(),
        owner_log
    );
    let public = std::fs::read_to_string(env.st.audit.public_file()).unwrap();
    let failed: Vec<Value> = public
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .filter(|l: &Value| l["event"] == "auth_failed")
        .collect();
    assert_eq!(failed.len(), 1, "{public}");
    assert_eq!(env.rpc(Some(&t.access), ping()).await.0, 200);
}

#[tokio::test]
async fn server_status_of_a_grant_limited_to_some_apps_shows_only_those_apps() {
    let env = Env::start().await;
    let t = env.dcr_login(&["read"], Role::Owner).await;
    let gid = env.st.clients.grants().pop().unwrap().grant_id;
    env.st
        .clients
        .update(|f| {
            f.grants
                .iter_mut()
                .find(|g| g.grant_id == gid)
                .unwrap()
                .apps = vec!["shop".into()]
        })
        .unwrap();
    env.backend.answer(
        "status",
        json!([
            {"kind":"app","name":"shop","message":"shop"},
            {"kind":"app","name":"secret-blog","message":"secret-blog"},
            {"kind":"summary","needs_attention":0}
        ]),
    );
    let (v, is_err) = env.call(&t.access, "server_status", json!({})).await;
    assert!(!is_err, "{v}");
    let text = v.to_string();
    assert!(
        text.contains("shop") && !text.contains("secret-blog"),
        "{text}"
    );
}

#[tokio::test]
async fn the_user_name_is_logged_only_when_it_is_a_user() {
    let env = Env::start().await;
    let (_, c) = env.register(&[CHATGPT_REDIRECT], "ChatGPT").await;
    let cid = c["client_id"].as_str().unwrap();
    let real = env.new_user(Role::Owner);
    let req = extract_req(&authorize_page(&env, cid, CHATGPT_REDIRECT).await);
    // A password pasted in the user name field.
    let pasted = Creds {
        username: "hunter2-my-real-password".into(),
        totp: real.totp.clone(),
    };
    assert_eq!(
        env.consent(&req, &pasted, PASSWORD, &[], "approve")
            .await
            .status(),
        401
    );
    // Another address, so that the once-a-minute limit of the public log does not hide this line.
    let r = env
        .http
        .post(env.url("/authorize"))
        .header("x-real-ip", "198.51.100.7")
        .form(&[
            ("req", req.as_str()),
            ("username", real.username.as_str()),
            ("password", PASSWORD),
            ("totp", "000000"),
            ("action", "approve"),
            ("confirm", "yes"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);
    let raw = std::fs::read_to_string(env.st.audit.public_file()).unwrap();
    assert!(!raw.contains("hunter2-my-real-password"), "{raw}");
    assert!(raw.contains("unknown:"));
    assert!(raw.contains(&real.username), "a real user is named");
}

#[tokio::test]
async fn registration_is_limited_over_all_addresses_too() {
    let env = Env::start_with(|c| {
        c.register_burst = 100;
        c.register_per_minute = 100;
        c.max_clients = 1000;
    })
    .await;
    let mut codes = vec![];
    // Every address is far below its own limit, but together they use up the global bucket.
    for i in 0..260 {
        let r = env
            .http
            .post(env.url("/register"))
            .header("x-real-ip", format!("203.0.{}.{}", i / 200, i % 200 + 1))
            .json(&json!({"redirect_uris": [CHATGPT_REDIRECT], "client_name": format!("C{i}")}))
            .send()
            .await
            .unwrap();
        codes.push(r.status().as_u16());
    }
    assert!(codes[..200].iter().all(|c| *c == 201), "{codes:?}");
    assert!(codes[200..].contains(&429), "{codes:?}");
}
