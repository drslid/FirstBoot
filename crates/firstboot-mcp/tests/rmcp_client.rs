//! A conformance check with a real MCP client: rmcp's own client library talks to the server
//! through the OAuth-protected endpoint, with a token obtained by the real OAuth flow.

mod common;

use common::*;
use firstboot_mcp::config::Role;
use rmcp::model::{CallToolRequestParams, ClientConfig, ProtocolVersion};
use rmcp::transport::streamable_http_client::StreamableHttpClientTransportConfig;
use rmcp::transport::StreamableHttpClientTransport;
use rmcp::{ClientLifecycleMode, ClientServiceExt, ServiceExt};
use serde_json::json;

fn transport(env: &Env, token: &str) -> StreamableHttpClientTransport<reqwest::Client> {
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    StreamableHttpClientTransport::with_client(
        client,
        StreamableHttpClientTransportConfig::with_uri(env.url("/mcp"))
            .auth_header(token.to_string()),
    )
}

#[tokio::test]
async fn rmcp_client_with_the_current_protocol_lists_and_calls() {
    let env = Env::start().await;
    env.backend.answer("status", json!({"apps": 4}));
    let t = env.dcr_login(&["read"], Role::Owner).await;
    let client = ClientConfig::default()
        .serve_with_lifecycle(
            transport(&env, &t.access),
            ClientLifecycleMode::Auto {
                preferred_versions: vec![ProtocolVersion::V_2026_07_28],
                legacy_version: Some(ProtocolVersion::V_2025_11_25),
            },
        )
        .await
        .expect("the client connects");
    let tools = client.list_tools(None).await.expect("list tools");
    assert!(tools.tools.iter().any(|t| t.name == "server_status"));
    assert!(tools
        .tools
        .iter()
        .all(|t| t.annotations.as_ref().is_some_and(|a| a.title.is_some()
            && a.read_only_hint == Some(true)
            && a.destructive_hint.is_some()
            && a.open_world_hint.is_some())));
    let r = client
        .call_tool(CallToolRequestParams::new("server_status"))
        .await
        .expect("call");
    let text = serde_json::to_string(&r).unwrap();
    assert!(
        text.contains("\\\"apps\\\":4") || text.contains("\"apps\":4"),
        "{text}"
    );
    let prompts = client.list_prompts(None).await.expect("prompts");
    assert!(prompts.prompts.len() >= 4);
    let resources = client.list_resources(None).await.expect("resources");
    assert!(resources
        .resources
        .iter()
        .any(|r| r.uri == "firstboot://status"));
    client.cancel().await.ok();
}

#[tokio::test]
async fn rmcp_client_with_the_initialize_handshake_works_too() {
    let env = Env::start().await;
    let t = env.dcr_login(&["read"], Role::Owner).await;
    let client = ClientConfig::default()
        .serve(transport(&env, &t.access))
        .await
        .expect("initialize handshake");
    let info = client.peer_info().expect("server info");
    assert_eq!(
        info.server_info.as_ref().map(|i| i.name.as_str()),
        Some("firstboot")
    );
    let tools = client.list_tools(None).await.expect("list tools");
    assert!(!tools.tools.is_empty());
    client.cancel().await.ok();
}

#[tokio::test]
async fn rmcp_client_without_a_token_is_refused() {
    let env = Env::start().await;
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let res = ClientConfig::default()
        .serve(StreamableHttpClientTransport::with_client(
            client,
            StreamableHttpClientTransportConfig::with_uri(env.url("/mcp")),
        ))
        .await;
    assert!(
        res.is_err(),
        "an unauthenticated client must not get a session"
    );
}
