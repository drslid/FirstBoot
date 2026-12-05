#!/bin/sh
# FirstBoot installer: downloads the release binary, checks it, then starts the guided setup.
#
#   curl -fsSL https://github.com/drslid/FirstBoot/releases/latest/download/install.sh | sh
#
# Options (environment):
#   FIRSTBOOT_VERSION       a release such as 0.1.0 (default: the latest)
#   FIRSTBOOT_RELEASE_URL   where the archive and SHA256SUMS are (default: the GitHub release); used by the test sandbox
#   FIRSTBOOT_NO_SETUP=1    install the binary only, do not start the setup
# Arguments are passed to `firstboot setup`.
#
# Exit codes: 0 done, 1 failed, 4 refused (unsupported system).
set -eu

REPO="drslid/FirstBoot"

if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
  G='\033[38;2;79;227;161m'; A='\033[38;2;242;184;75m'; R='\033[38;2;255;107;107m'; D='\033[38;2;143;163;152m'; Z='\033[0m'
else
  G=''; A=''; R=''; D=''; Z=''
fi
say()  { printf '%b%s%b %s\n' "$1" "$2" "$Z" "$3"; }
ok()   { say "$G" "[ OK ]" "$1"; }
warn() { say "$A" "[WARN]" "$1"; }
fail() { say "$R" "[FAIL]" "$1" >&2; exit "${2:-1}"; }

# Everything runs inside main, called on the last line: a download cut short never runs half a script.
main() {
printf '\n%b▍%b firstboot installer\n\n' "$G" "$Z"

[ "$(uname -s)" = "Linux" ] || fail "FirstBoot runs on Linux servers only" 4
[ -d /run/systemd/system ] || fail "FirstBoot needs systemd as the init system" 4

case "$(uname -m)" in
  x86_64|amd64)  TARGET="x86_64-unknown-linux-musl" ;;
  aarch64|arm64) TARGET="aarch64-unknown-linux-musl" ;;
  *) fail "this processor is not supported: $(uname -m)" 4 ;;
esac
ok "Linux $(uname -m) with systemd"

if [ "$(id -u)" -eq 0 ]; then
  SUDO=""
elif command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
  SUDO="sudo"
else
  fail "run this as root, or as a user with passwordless sudo" 4
fi

command -v curl >/dev/null 2>&1 || fail "curl is needed: apt-get install -y curl ca-certificates" 1
if command -v sha256sum >/dev/null 2>&1; then SHA="sha256sum"; elif command -v shasum >/dev/null 2>&1; then SHA="shasum -a 256"; else fail "sha256sum is needed" 1; fi

if [ -n "${FIRSTBOOT_RELEASE_URL:-}" ]; then
  BASE="${FIRSTBOOT_RELEASE_URL%/}"
  # Plain http is only accepted towards this machine (test sandbox): never over the network.
  case "$BASE" in
    https://*|http://127.0.0.1[:/]*|http://localhost[:/]*) ;;
    *) fail "FIRSTBOOT_RELEASE_URL must start with https://" 4 ;;
  esac
elif [ -n "${FIRSTBOOT_VERSION:-}" ]; then
  BASE="https://github.com/$REPO/releases/download/v${FIRSTBOOT_VERSION#v}"
else
  BASE="https://github.com/$REPO/releases/latest/download"
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT INT TERM
ARCHIVE="firstboot-$TARGET.tar.gz"

case "$BASE" in https://*) PROTO='=https' ;; *) PROTO='=https,http' ;; esac
dl() { curl -fsSL --proto "$PROTO" --tlsv1.2 --retry 3 -o "$1" "$2"; }
dl "$TMP/$ARCHIVE" "$BASE/$ARCHIVE" || fail "could not download $BASE/$ARCHIVE" 1
dl "$TMP/SHA256SUMS" "$BASE/SHA256SUMS" || fail "could not download $BASE/SHA256SUMS" 1
ok "downloaded $ARCHIVE"

EXPECTED="$(grep " $ARCHIVE\$" "$TMP/SHA256SUMS" | cut -d ' ' -f 1)"
[ -n "$EXPECTED" ] || fail "$ARCHIVE is not listed in SHA256SUMS" 1
ACTUAL="$($SHA "$TMP/$ARCHIVE" | cut -d ' ' -f 1)"
[ "$EXPECTED" = "$ACTUAL" ] || fail "the checksum does not match: the download is damaged or was tampered with" 1
ok "checksum verified" 

mkdir "$TMP/bin"
tar -xzf "$TMP/$ARCHIVE" -C "$TMP/bin" || fail "the archive cannot be unpacked" 1
[ -f "$TMP/bin/firstboot" ] || fail "the archive does not contain the firstboot binary" 1
for bin in firstboot firstboot-server firstboot-mcp firstboot-helper; do
  [ -f "$TMP/bin/$bin" ] || continue
  $SUDO install -m 0755 "$TMP/bin/$bin" "/usr/local/bin/$bin"
done
ok "installed /usr/local/bin/firstboot $(/usr/local/bin/firstboot version 2>/dev/null | cut -d ' ' -f 2)"

if [ "${FIRSTBOOT_NO_SETUP:-}" = "1" ]; then
  printf '\n%bNext:%b firstboot setup\n' "$D" "$Z"
  exit 0
fi

printf '\n'
# No exec: the cleanup trap must still remove the temporary folder.
$SUDO /usr/local/bin/firstboot setup "$@"
}

main "$@"
