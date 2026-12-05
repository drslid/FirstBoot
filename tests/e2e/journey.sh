#!/usr/bin/env bash
# End-to-end test: the real installer on a blank Ubuntu with systemd (Docker), a "phone" that connects to WireGuard,
# a local ACME test server (Pebble), then an app deployed on an HTTPS name.
#
#   tests/e2e/journey.sh [target] [last-step]      default: ubuntu-24, step 12
#
# Needs Docker, the Pebble images (pulled on first use) and a built firstboot (cargo build -p firstboot-cli).
# Everything is created under the names `fbe2e-*` and removed at the end (set KEEP=1 to keep the containers).
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TARGET="${1:-ubuntu-24}"
LAST="${2:-12}"
export FB_SANDBOX_PREFIX="${FB_SANDBOX_PREFIX:-fbe2e}" FB_SANDBOX_PORT_BASE="${FB_SANDBOX_PORT_BASE:-2370}"
SB="$HERE/scripts/sandbox"
C="$FB_SANDBOX_PREFIX-$TARGET"
NET="$FB_SANDBOX_PREFIX-net"
SUBNET="10.77.60"
# Pebble refuses names without a public suffix (.test), so the test name ends in .com; Pebble's DNS resolves it to the server
NAME="status.firstboot-e2e.com"
BIN="${FIRSTBOOT_BIN:-${CARGO_TARGET_DIR:-$HERE/target}/debug/firstboot}"
ok()   { printf '[ OK ] %s\n' "$*"; }
fail() { printf '[FAIL] %s\n' "$*" >&2; exit 1; }
sbx()  { "$SB" exec "$TARGET" env FIRSTBOOT_SANDBOX=1 "$@"; }

cleanup() {
  [ "${KEEP:-}" = 1 ] && return
  "$SB" down "$TARGET" >/dev/null 2>&1 || true
  docker rm -f "$FB_SANDBOX_PREFIX-pebble" "$FB_SANDBOX_PREFIX-challtestsrv" >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
  docker rmi "$FB_SANDBOX_PREFIX:$TARGET" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
WORK="$(mktemp -d)"
trap cleanup EXIT

[ -x "$BIN" ] || fail "no binary at $BIN: run cargo build first"

# 1. the blank server
"$SB" up "$TARGET" >/dev/null
ok "$TARGET is up with systemd as PID 1"
"$SB" push "$TARGET" >/dev/null
for extra in firstboot-server firstboot-mcp firstboot-helper; do
  f="$(dirname "$BIN")/$extra"
  [ -x "$f" ] && docker cp "$f" "$C:/usr/local/bin/$extra" >/dev/null
done

# 2. a local ACME server, on a network the server also joins; every name resolves to the server
docker network create --subnet "$SUBNET.0/24" "$NET" >/dev/null
docker run -d --name "$FB_SANDBOX_PREFIX-challtestsrv" --network "$NET" --ip "$SUBNET.3" \
  ghcr.io/letsencrypt/pebble-challtestsrv:latest -defaultIPv4 "$SUBNET.4" -defaultIPv6 "" -http01 "" -https01 "" -tlsalpn01 "" -doh "" >/dev/null
cat > "$WORK/pebble.json" <<'EOF'
{"pebble":{"listenAddress":"0.0.0.0:14000","managementListenAddress":"0.0.0.0:15000","certificate":"test/certs/localhost/cert.pem","privateKey":"test/certs/localhost/key.pem","httpPort":80,"tlsPort":443,"ocspResponderURL":"","externalAccountBindingRequired":false,"domainBlocklist":["blocked-domain.example"],"retryAfter":{"authz":3,"order":5},"keyAlgorithm":"ecdsa","profiles":{"default":{"description":"default","validityPeriod":7776000}}}}
EOF
docker run -d --name "$FB_SANDBOX_PREFIX-pebble" --network "$NET" --ip "$SUBNET.2" -e PEBBLE_VA_NOSLEEP=1 -e PEBBLE_AUTHZREUSE=0 \
  -v "$WORK/pebble.json:/test/config/pebble-config.json:ro" \
  ghcr.io/letsencrypt/pebble:latest -config /test/config/pebble-config.json -dnsserver "$SUBNET.3:8053" >/dev/null
docker network connect --ip "$SUBNET.4" "$NET" "$C"
sleep 3
docker cp "$FB_SANDBOX_PREFIX-pebble:/test/certs/pebble.minica.pem" "$WORK/minica.pem"
docker cp "$WORK/minica.pem" "$C:/root/minica.pem"
"$SB" exec "$TARGET" sh -c "echo '$SUBNET.2 pebble' >> /etc/hosts"
ok "Pebble (ACME test server) is up; $NAME resolves to the server"

# 3. the journey
KEY="$(cat "$HERE/.sandbox/keys/id_ed25519.pub")"
cat > "$WORK/answers.json" <<EOF
{"ssh_keys":["$KEY"],"extra":{"ssh_confirm":"unattended","domain_mode":"skip","unguarded_session":"true",
 "vpn_wait_seconds":"120","acme_directory":"https://pebble:14000/dir","acme_ca_file":"/root/minica.pem"}}
EOF
docker cp "$WORK/answers.json" "$C:/root/answers.json"
docker cp "$HERE/tests/e2e/phone.sh" "$C:/root/phone.sh"

sbx firstboot setup --plain --answers /root/answers.json --until "$LAST" > "$WORK/setup1.log" 2>&1 &
SETUP=$!
# step 09 waits for a first handshake: connect the "phone" as soon as wg0 is up
for _ in $(seq 1 900); do
  "$SB" exec "$TARGET" sh -c 'test -f /etc/firstboot/devices/phone.conf && ip link show wg0 >/dev/null 2>&1' 2>/dev/null && break
  sleep 1
done
sleep 3
"$SB" exec "$TARGET" sh /root/phone.sh phone >/dev/null
if ! wait "$SETUP"; then
  # the wait can end just before the handshake is seen: the documented way is to run setup again
  sbx firstboot setup --plain --answers /root/answers.json --until "$LAST" >> "$WORK/setup1.log" 2>&1 || { tail -30 "$WORK/setup1.log"; fail "setup did not finish"; }
fi
grep -E "^\[(OK|WARN|FAIL|SKIP)" "$WORK/setup1.log" | grep -v "check:" || true
ok "steps 00 to $LAST ran for real"

# 4. a second run changes nothing
snap='find /etc /var/lib/firstboot -type f -not -name state.json -not -name lock -not -path "/etc/ssl/*" -not -path "/etc/alternatives/*" -not -name exceptions.json -exec sha256sum {} + 2>/dev/null | sort'
before="$(sbx sh -c "$snap" | sha256sum)"
sbx firstboot setup --plain --answers /root/answers.json --until "$LAST" > "$WORK/setup2.log" 2>&1 || fail "second run failed"
after="$(sbx sh -c "$snap" | sha256sum)"
if [ "$before" = "$after" ]; then ok "a second run changed no file"; else fail "a second run changed files"; fi

# 5. an app on an HTTPS name
sbx firstboot app deploy uptime-kuma --domain "$NAME" --plain --yes --answers /root/answers.json > "$WORK/deploy.log" 2>&1 || { cat "$WORK/deploy.log"; fail "deploy failed"; }
grep -E "Healthy|certificate" "$WORK/deploy.log" || true
sbx sh -c "curl -s --noproxy '*' --cacert /root/minica.pem https://pebble:15000/roots/0 > /root/pebble-root.pem"
code="$(sbx sh -c "curl -s -o /dev/null -w '%{http_code}' --noproxy '*' --cacert /root/pebble-root.pem --resolve $NAME:443:127.0.0.1 https://$NAME/")"
case "$code" in 200|302) ok "https://$NAME answers $code with a certificate issued by the ACME server" ;; *) fail "https://$NAME answered $code" ;; esac
ok "end-to-end test passed"
