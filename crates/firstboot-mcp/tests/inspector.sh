#!/bin/sh
# Conformance run with the official MCP Inspector CLI against a demo server (fake backend, made-up data).
#
#   sh crates/firstboot-mcp/tests/inspector.sh
#
# Needs: cargo, node/npx and network access for `npx` the first time. Not part of `cargo test`.
set -eu

PORT=${PORT:-8799}
DIR=$(mktemp -d "${TMPDIR:-.}/fb-mcp-inspector.XXXXXX")
trap 'kill "$SERVER" 2>/dev/null || true; rm -rf "$DIR"' EXIT

cargo build -q -p firstboot-mcp --example demo_server
TARGET=${CARGO_TARGET_DIR:-target}
"$TARGET/debug/examples/demo_server" "$PORT" "read deploy" "$DIR/state" >"$DIR/out" 2>&1 &
SERVER=$!
sleep 2
TOKEN=$(sed -n 's/^TOKEN=//p' "$DIR/out")
URL="http://127.0.0.1:$PORT/mcp"
export NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
inspect() { npx -y @modelcontextprotocol/inspector --cli "$URL" --transport http --header "Authorization: Bearer $TOKEN" "$@"; }

inspect --method tools/list | grep -q '"readOnlyHint": true'
echo "ok  tools/list through the OAuth-protected endpoint"
inspect --method tools/call --tool-name app_logs --tool-arg app=shop | grep -q 'DB_PASSWORD=\[redacted\]'
echo "ok  tools/call app_logs, secret redacted"
inspect --method tools/call --tool-name deploy_app --tool-arg app=shop --tool-arg image=nginx:1 --tool-arg domain=shop.example.com | grep -q approval_required
echo "ok  tools/call deploy_app to a public name needs approval"
inspect --method prompts/list | grep -q diagnose_site_down
echo "ok  prompts/list"
inspect --method resources/list | grep -q 'firstboot://status'
echo "ok  resources/list"
echo "ALL PASSED"
