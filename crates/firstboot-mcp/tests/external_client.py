#!/usr/bin/env python3
"""An independent OAuth 2.1 + MCP client (standard library only) for a running firstboot-mcp demo server.

    cargo run --release -p firstboot-mcp --example demo_server -- 8799 "read deploy" ./demo-state &
    python3 crates/firstboot-mcp/tests/external_client.py 8799

It follows what ChatGPT and Claude do: discovery from the 401, dynamic client registration,
authorize with PKCE S256 and `resource`, the consent page (password and TOTP), the token
exchange, a refresh with rotation, then `tools/list` and `tools/call` with the bearer token.
Exit code 0 means every step passed.
"""
import base64, hashlib, hmac, json, os, re, struct, sys, time, urllib.error, urllib.parse, urllib.request

PORT = sys.argv[1] if len(sys.argv) > 1 else "8799"
BASE = f"http://127.0.0.1:{PORT}"
HOST = {"Host": f"127.0.0.1:{PORT}"}
REDIRECT = "https://chatgpt.com/connector_platform_oauth_redirect"
SECRET = base64.b32decode("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect)


def http(method, path, data=None, headers=None):
    req = urllib.request.Request(BASE + path, data=data, method=method, headers={**HOST, **(headers or {})})
    try:
        r = opener.open(req, timeout=20)
    except urllib.error.HTTPError as e:
        r = e
    return r.status if hasattr(r, "status") else r.code, dict(r.headers), r.read().decode()


def totp(at):
    c = hmac.new(SECRET, struct.pack(">Q", at // 30), hashlib.sha1).digest()
    o = c[19] & 15
    return f"{(struct.unpack('>I', c[o:o + 4])[0] & 0x7FFFFFFF) % 10**6:06d}"


def step(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name + (f"  {detail}" if detail and not ok else ""))
    if not ok:
        sys.exit(1)


# 1. The 401 and discovery.
s, h, _ = http("POST", "/mcp", b"{}", {"content-type": "application/json"})
m = re.search(r'resource_metadata="([^"]+)"', h.get("www-authenticate", ""))
step("401 carries resource_metadata", s == 401 and m)
prm_path = urllib.parse.urlparse(m.group(1)).path
s, _, body = http("GET", prm_path)
prm = json.loads(body)
step("protected resource metadata", s == 200 and prm["resource"].endswith("/mcp"))
s, _, body = http("GET", "/.well-known/oauth-authorization-server")
asm = json.loads(body)
step("AS metadata: S256 only, CIMD, iss", asm["code_challenge_methods_supported"] == ["S256"] and asm["client_id_metadata_document_supported"] and asm["authorization_response_iss_parameter_supported"])

# 2. Dynamic client registration.
s, _, body = http("POST", "/register", json.dumps({"redirect_uris": [REDIRECT], "client_name": "External test client", "token_endpoint_auth_method": "none"}).encode(), {"content-type": "application/json"})
client_id = json.loads(body)["client_id"]
step("registration", s == 201)
s, _, _ = http("POST", "/register", json.dumps({"redirect_uris": ["https://evil.example/cb"]}).encode(), {"content-type": "application/json"})
step("registration with a foreign redirect is refused", s == 400)

# 3. Authorize with PKCE, sign in on the consent page.
verifier = base64.urlsafe_b64encode(os.urandom(32)).rstrip(b"=").decode()
challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
q = urllib.parse.urlencode({"response_type": "code", "client_id": client_id, "redirect_uri": REDIRECT, "code_challenge": challenge, "code_challenge_method": "S256", "state": "s1", "scope": "read deploy offline_access", "resource": prm["resource"]})
s, _, page = http("GET", "/authorize?" + q)
req = re.search(r'name="req" value="([^"]+)"', page)
step("consent page", s == 200 and req and "Authenticator code" in page)
form = urllib.parse.urlencode([("req", req.group(1)), ("username", "owner"), ("password", "demo-password"), ("totp", totp(int(time.time()))), ("scope", "deploy"), ("action", "approve")]).encode()
s, h, _ = http("POST", "/authorize", form, {"content-type": "application/x-www-form-urlencoded"})
loc = urllib.parse.urlparse(h.get("location", ""))
params = dict(urllib.parse.parse_qsl(loc.query))
step("consent approves and redirects with code, state and iss", s == 303 and loc.netloc == "chatgpt.com" and "code" in params and params.get("iss") == asm["issuer"] and params.get("state") == "s1")

# 4. Token, then refresh with rotation.
def token(fields):
    return http("POST", "/token", urllib.parse.urlencode(fields).encode(), {"content-type": "application/x-www-form-urlencoded"})

s, _, body = token({"grant_type": "authorization_code", "code": params["code"], "redirect_uri": REDIRECT, "client_id": client_id, "code_verifier": verifier, "resource": prm["resource"]})
tok = json.loads(body)
step("token exchange", s == 200 and tok["scope"] == "read operate deploy" and tok["token_type"] == "Bearer")
s, _, body = token({"grant_type": "refresh_token", "refresh_token": tok["refresh_token"], "client_id": client_id})
tok2 = json.loads(body)
step("refresh rotates the refresh token", s == 200 and tok2["refresh_token"] != tok["refresh_token"])
s, _, body = token({"grant_type": "refresh_token", "refresh_token": tok["refresh_token"], "client_id": client_id})
step("old refresh token: invalid_grant", s == 400 and json.loads(body)["error"] == "invalid_grant")
s, _, body = token({"grant_type": "refresh_token", "refresh_token": tok2["refresh_token"], "client_id": client_id})
step("reuse revoked the whole grant", s == 400)

# 5. A fresh login is needed after the revocation: repeat quickly for the MCP calls.
verifier = base64.urlsafe_b64encode(os.urandom(32)).rstrip(b"=").decode()
challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
q = urllib.parse.urlencode({"response_type": "code", "client_id": client_id, "redirect_uri": REDIRECT, "code_challenge": challenge, "code_challenge_method": "S256", "state": "s2", "scope": "read", "resource": prm["resource"]})
s, _, page = http("GET", "/authorize?" + q)
req = re.search(r'name="req" value="([^"]+)"', page).group(1)
form = urllib.parse.urlencode([("req", req), ("username", "owner"), ("password", "demo-password"), ("totp", totp(int(time.time()) + 30)), ("action", "approve")]).encode()
s, h, _ = http("POST", "/authorize", form, {"content-type": "application/x-www-form-urlencoded"})
params = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(h["location"]).query))
s, _, body = token({"grant_type": "authorization_code", "code": params["code"], "redirect_uri": REDIRECT, "client_id": client_id, "code_verifier": verifier})
access = json.loads(body)["access_token"]

def rpc(method, params_=None, tok=access):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, **({"params": params_} if params_ is not None else {})}).encode()
    return http("POST", "/mcp", body, {"content-type": "application/json", "accept": "application/json, text/event-stream", "authorization": f"Bearer {tok}", "mcp-protocol-version": "2025-06-18"})

s, _, body = rpc("tools/list")
tools = json.loads(body)["result"]["tools"]
step("tools/list through the OAuth-protected endpoint", s == 200 and any(t["name"] == "server_status" for t in tools))
step("every tool has title, readOnlyHint, destructiveHint, openWorldHint", all(all(k in t["annotations"] for k in ("title", "readOnlyHint", "destructiveHint", "openWorldHint")) for t in tools))
s, _, body = rpc("tools/call", {"name": "server_status", "arguments": {}})
step("tools/call server_status", s == 200 and '"ok":true' in body.replace(" ", ""))
s, h, _ = rpc("tools/call", {"name": "deploy_app", "arguments": {"app": "shop", "image": "nginx:1"}})
step("a missing scope is a 403 insufficient_scope", s == 403 and "insufficient_scope" in h.get("www-authenticate", ""))
s, _, _ = rpc("tools/list", tok="x" * 40)
step("a bad token is a 401", s == 401)
print("ALL PASSED")
