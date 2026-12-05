---
title: "AI assistants (MCP)"
description: "Connect ChatGPT or Claude to your server through the MCP endpoint: switch it on, add the connector, sign in, approve dangerous actions, and switch it off again."
---

FirstBoot has a small MCP server. MCP is the way an AI assistant talks to a tool. When you connect it, you can write things like "why is my site down?" or "deploy this image on `shop.example.com`" in ChatGPT or Claude, and the assistant does it on your server.

You stay in control:

- The assistant starts with **read only** access. It can look, not touch.
- You choose, on a sign-in page, what more it may do.
- Anything that changes who can reach your server waits for **your OK with your authenticator code**.
- You can switch it all off with one command.

This guide shows how to add FirstBoot as a connector in ChatGPT and in Claude. The steps come from the vendors' documentation of 5 December 2026. Menu names can change a little; the idea stays the same. We could not click through the real products while writing this, so tell us if a label is different.

## Before you start

You need:

1. **A domain that already works with FirstBoot.** The assistant calls your server from the internet, so it needs a public address such as `mcp.example.com`. When your domain is verified (installer step 13), step 14 sets up the name `mcp.<your domain>` and its certificate. A name that only works inside your VPN is not enough. Read [Domains and certificates](/FirstBoot/operate/domains-and-certificates/) if you have none yet.
2. **Port 443 open** (FirstBoot does this) and an **`A` record** (IPv4) for the name. Claude does not accept an address that only has IPv6.
3. **Your FirstBoot panel account** with its password and authenticator app. You will sign in with them on the connect page.
4. **The right plan.** ChatGPT lets you add your own MCP server on the **Business**, **Enterprise** and **Edu** plans, from the web site (not the phone app). On **Pro** it can only read and search. Free, Plus and Go are not listed by OpenAI. Claude allows it on every plan (Free allows one custom connector). On a Team or Enterprise plan, an **owner** (or an admin with the right role) must add it.
5. **The endpoint switched on.** After the install it is **off**, so that no assistant can connect before you decide. Switch it on:

   ```bash
   sudo firstboot mcp enable
   ```

   Also, the public endpoint only lets in the address ranges of OpenAI and Anthropic, and the list starts empty ("nobody is allowed") until a timer has fetched it, which happens soon after the install and then every day. If the check below answers `403`, run `systemctl status firstboot-mcp-allowlist.service` and wait for it to finish. Installer answers `mcp_remote` set to `on` (switched on from the start) and `mcp_allow_any` set to `true` (no address list) change this, and they are explained in [Install on a VPS](/FirstBoot/getting-started/install/#the-answers-file).

The address you will paste is:

```text
https://mcp.example.com/mcp
```

Use your own name. Keep `/mcp` at the end and type it exactly. Do not add a slash after it.

Check that it answers (any computer):

```bash
curl -i https://mcp.example.com/mcp
```

You should see `401 Unauthorized`. That is correct: it means "sign in first". If you see anything else, see [If something goes wrong](#if-something-goes-wrong).

## Add FirstBoot in ChatGPT

1. Open **chatgpt.com** in a web browser and sign in.
2. Open the plugins and connectors area. Click **Plugins**, then **+**, then **Add custom MCP server**. If you are on Business or Enterprise and you do not see it, ask an admin or owner of the workspace to add it, or to give you the permission.
3. ChatGPT shows a box about risk. Read it and tick it. You are letting a service act on your server.
4. Fill in the form:
   - **Name:** `FirstBoot`
   - **MCP server URL:** `https://mcp.example.com/mcp`
   - **Authentication:** choose **OAuth**. Do not choose "No authentication".
5. Click **Create** (or **Connect**). ChatGPT finds the sign-in details by itself and opens the FirstBoot page in a new window or tab.
6. Do the sign-in page below.
7. Back in ChatGPT, open the new connector and click **Refresh** if you see no tools. You should see tools such as `server_status` and `list_apps`.
8. In a chat, turn the connector on and ask: "Use FirstBoot to show the status of my server."

Good to know: ChatGPT does not accept passwords or API keys for a connector. It only signs in with OAuth. That is why FirstBoot has a sign-in page.

## Add FirstBoot in Claude

1. Open **claude.ai** and sign in.
2. Click **Customize**, then **Connectors**.
3. Click **Add custom connector**.
4. Fill in the form:
   - **Name:** `FirstBoot`
   - **Remote MCP server URL:** `https://mcp.example.com/mcp`
   - Leave the advanced settings empty. Do not type a client ID or secret.
5. Click **Add**. Claude opens the FirstBoot sign-in page. Do the sign-in page below.
6. In a chat, click the tools button, make sure **FirstBoot** is on, and ask: "Use FirstBoot to list my apps."

If you change what FirstBoot offers later, remove the connector and add it again: Claude keeps the list of tools it saw first.

## The sign-in page (what you will see)

Both products open the same page, on **your** domain. It looks like a dark terminal page with a green `[ OK ] FirstBoot` line at the top.

It says:

> **Connect "ChatGPT" to your server**
> This assistant asks to use the FirstBoot server at `https://mcp.example.com`. After you allow it, it returns to `chatgpt.com`.

Check two things before you go on:

- The name of the server is yours.
- The place it returns to is `chatgpt.com` (for ChatGPT) or `claude.ai` (for Claude). If you see anything else, press **Deny**.

Then:

1. Under **What it may do**, you see six boxes: `read`, `operate`, `deploy`, `network`, `security`, `admin`. `read` is ticked and cannot be changed. **Leave the others empty at first.** You can connect again later with more.

   | Box | What the assistant can do |
   |---|---|
   | `read` | See the status, the apps, the logs, the VPN devices, the backups. Nothing can change. |
   | `operate` | Restart an app. Run a backup now. |
   | `deploy` | Deploy, update and roll back apps. Includes `operate`. |
   | `network` | Add and remove VPN devices. Allow or block websites. |
   | `security` | Ban one address for up to 24 hours. |
   | `admin` | Everything above, and update FirstBoot's components. |

2. Read the facts at the top of the page: the **address it sends you back to** (the whole address, not only the host name), the **client ID**, when the app **registered** and whether you approved it before. The name the app shows is chosen by the app and nobody checks it.
3. Tick **I started this connection myself, just now, and I recognise the address above.** Allow it only if you did start it, for example by adding FirstBoot as a connector in ChatGPT or Claude a moment ago. If someone sent you the link, or you clicked nothing, press **Deny**: a stranger could have started it from their own assistant, and the page would look the same. The box is asked every time, also for an app you approved before, because an app that registers with the same name gets the same client ID.
4. Under **Sign in**, type your FirstBoot **user name**, your **password** and the **6-digit code** from your authenticator app.
5. Click **Allow**. The page sends you back to ChatGPT or Claude, which is now connected.

Click **Deny** to stop without signing in. The assistant gets nothing.

Your role limits the boxes. A *viewer* only ever gets `read`. A *deployer* gets at most `read`, `operate` and `deploy`, and only sees app tools. The owner can get everything.

If the page says "Sign-in failed", check the name, the password and the code. A code works once: wait for the next one if you just used it. Wrong tries are counted for each user across the sign-in page and `approvals approve`: after the 5th wrong try in a row the user is locked for 5 minutes, then 30 minutes, 2 hours and 6 hours for every further 5 wrong tries, and the right code is refused while it lasts. A good sign-in, or a day without tries, starts the count again. More than 60 failed tries in an hour, over all users, close sign-in for the rest of the hour. Each lock writes an `alert` line in the audit log and in the system journal (`journalctl -u firstboot-mcp`): watch for it.

A connection follows the person who made it. The server looks at the user again on every request and every refresh: when the user is deleted, disabled, has a lower role than when they connected, or has a new password or authenticator secret, their connections are revoked for good and the assistant has to be connected again.

## Approvals: what happens with dangerous actions

Some actions never run on the assistant's word alone. These are: adding or removing a VPN device, allowing a website, banning an address (one address, for at most 24 hours: an assistant can neither trust an address nor ban a range), applying updates, and deploying to a public domain name.

When the assistant asks for one of them, it gets this answer: **`approval_required`**, with a code like `apr_Zk3b9QwX1mLp4Rt8`. **Nothing has happened yet.** The assistant will tell you.

To approve (the panel has no approvals screen: approvals are done on the command line):

```bash
sudo firstboot mcp approvals list
sudo firstboot mcp approvals show apr_Zk3b9QwX1mLp4Rt8
sudo firstboot mcp approvals approve apr_Zk3b9QwX1mLp4Rt8 --user owner --code 123456
```

`--user` is your panel user name (an owner). The code is the 6-digit code from your authenticator app. Leave `--code` out to type it when the command asks, or pipe it in: a code on the command line shows in `ps` and in your shell history for as long as it is valid. The command uses the same lockout and the same "a code works once" rule as the sign-in page, so a code you just used there is refused here. To refuse, use `deny` instead of `approve`. After you approve, ask the assistant to "try again". It repeats the same call with the approval code, and it runs once. A new action needs a new approval. An approval ends after 15 minutes.

The assistant cannot approve its own request. There is no tool for that.

## See and stop what is connected

There are two kinds of connections: the ones made through the sign-in page (ChatGPT, Claude) and the fixed keys made with `firstboot mcp grant` (see the end of this guide). The `firstboot mcp` command shows and stops both:

```bash
firstboot mcp status               # on or off, how many connections hold access
firstboot mcp clients              # who, what they may do, last use (both kinds)
sudo firstboot mcp revoke <name>   # end one connection, by its name or its id
sudo firstboot mcp disable         # panic button: switch the endpoint off now, for both kinds
sudo firstboot mcp enable          # switch it on again
```

`disable` answers "temporarily unavailable" to everything until you switch it on again with `enable`. Existing connections work again after that, unless you revoked them. A [lockdown](/FirstBoot/operate/incidents/#lockdown-close-everything-now) does the same switch-off and `unlock` switches it back on. The panel shows the same connections under **System**, **Access**, with a **Revoke** button.

Every call is written to a log you can read: `/var/lib/firstboot-mcp/audit.jsonl`. It has who called what and the result. It never has passwords, keys or tokens. Four older files are kept (`audit.jsonl.1` to `.4`, 10 MB each). What strangers cause (bad tokens, failed sign-ins, refused requests, registrations) goes to a separate `audit-public.jsonl` (2 MB, two files), once a minute per address and kind of event, so that no amount of junk traffic pushes your own log out. An `alert` line in `audit.jsonl` means a sign-in lock or a closed sign-in.

The tools, scopes and limits are listed in [MCP tools and safety](/FirstBoot/reference/mcp/).

## What the assistant never gets

- No passwords, keys, tokens, backup passwords or VPN configuration files. They are removed from every answer.
- No way to run a command, read a file by path, or open a shell.
- Text from your apps' logs, names and the internet comes back marked as **data**. FirstBoot never obeys it.

## If something goes wrong

| What you see | What to check |
|---|---|
| The product says it cannot reach the server | The name must have an `A` record and a valid certificate. Open `https://mcp.example.com/.well-known/oauth-protected-resource` in a browser: you should see a short block of text. |
| ChatGPT or Claude says "authorization failed" | Use the exact address with `/mcp` at the end, `https` and no slash after it. The name must not redirect to another name. |
| The sign-in page says the redirect address is not accepted | Only ChatGPT and Claude are accepted. See the allowed addresses below. |
| "Insufficient scope" or a 403 | The assistant asked for something you did not tick. Remove the connector, add it again and tick more boxes. |
| 503 "temporarily unavailable" | The endpoint is switched off (it is, after the install). Run `firstboot mcp status`, then `sudo firstboot mcp enable`. |
| 403 on `/mcp` before you even sign in | The address list is still empty or does not contain the caller. Check `systemctl status firstboot-mcp-allowlist.service`, and see "Only let the assistants' servers in" below. |
| You lost the connector after some time | The refresh code died (for example after you revoked it). Add the connector again. |

Addresses the sign-in page accepts as the "return to" place:

- ChatGPT: `https://chatgpt.com/connector_platform_oauth_redirect`. The per-connector form `https://chatgpt.com/connector/oauth/<id>` is **off**: every ChatGPT user has such an address, so it says nothing about who is connecting. If your ChatGPT shows you one and the stable address does not work, copy the exact address it shows and add it to the server's start line with `--redirect-uri <address>` (or, less safe, allow every id with `--allow-chatgpt-callback-ids`).
- Claude: `https://claude.ai/api/mcp/auth_callback`
- Claude Code on your own computer (only if you turn it on): `http://localhost/callback` and `http://127.0.0.1/callback`

## For administrators

These are optional hardening steps. The sign-in already protects the server; they add more walls.

### How it is built

`firstboot-mcp` is its own small process (about 5 MB of memory when idle). It listens on a Unix socket (`/run/firstboot-mcp/mcp.sock`) or on `127.0.0.1` only, never on a public address. nginx answers on port 443 and forwards only these paths to it: `/mcp`, `/authorize`, `/token`, `/register`, `/revoke` and the three `/.well-known/oauth-*` documents. Everything else is a 404. The panel is never reachable from this name.

The installer (step 14) sets all of this up: the `firstboot-mcp` user, the `firstboot-mcp.service` unit, the nginx server block for `mcp.<your domain>` (TLS 1.3 only) and the address list. You do not start anything by hand. To run it elsewhere, for example:

```bash
firstboot-mcp --public-url https://mcp.example.com serve --socket /run/firstboot/mcp.sock
```

The file `crates/firstboot-mcp/README-files.md` lists the files, the options and a systemd unit and nginx block to start from. On a server installed by FirstBoot the state lives in `/var/lib/firstboot-mcp` and the configuration in `/etc/firstboot/mcp/run`: if you call `firstboot-mcp` yourself, add `--state-dir /var/lib/firstboot-mcp --config-dir /etc/firstboot/mcp/run`, or use `firstboot mcp`, which does it for you.

### Only let the assistants' servers in (IP allowlist)

OpenAI and Anthropic call from known address ranges. The installer already refuses everyone else on `/mcp`: its nginx block includes `/etc/firstboot/mcp/allow.root.conf`, a file only root can write, and the list starts as `deny all;` until the first fetch. A timer (`firstboot-mcp-allowlist.timer`) refreshes it every day: the `firstboot-mcp` user writes a candidate, root checks it line by line (only `allow <address>;` and a last `deny all;`) and installs it. To refresh it by hand:

```bash
sudo systemctl start firstboot-mcp-allowlist.service
```

- OpenAI publishes its list at `https://openai.com/chatgpt-connectors.json`. It changes, so it must be fetched **once a day** (the timer does this).
- Anthropic publishes two ranges on a web page, `160.79.104.0/21` and `153.61.208.0/20`. They are built in.
- With `--nginx` the command writes an nginx include that ends with `deny all;` (the installer's unit passes `--out /var/lib/firstboot-mcp/allow.candidate.conf`; a file written elsewhere is not read by nginx). Without it, the command writes `allow.nft`, which fills the nftables sets `mcp_allow` and `mcp_allow6` of FirstBoot's own table; FirstBoot does not load it. Use that only when the whole public port 443 belongs to the MCP name.
- The command refuses a list that looks broken (too short, a range that is too wide, a private address), and keeps the old file.
- The list is **not** in front of `/authorize`. That page is opened by **your browser**, not by the assistants' servers, and the installer's nginx block already leaves it out. Only another client than ChatGPT or Claude needs an extra range (`--extra <address>/32`), or the answer `mcp_allow_any` set to `true`.

A list of addresses is **not** a login. The OAuth sign-in stays on.

### Mutual TLS for ChatGPT (note, not set up by FirstBoot)

OpenAI can present a client certificate when it calls your server. nginx can require it, so only OpenAI's servers can even finish the connection. FirstBoot does not configure this for you, because it ties the setup to one vendor. If you want it:

1. Download OpenAI's two CA files from the pages listed in OpenAI's "MCP server" documentation: the **OpenAI Root CA** and the **Connectors mTLS intermediate** (`openai-root-ca.pem`, `openai-connectors-mtls-ca.pem`). Put both in one file, `openai-chain.pem`.
2. In the MCP `server` block, add: `ssl_client_certificate /etc/firstboot/mcp/openai-chain.pem;`, `ssl_verify_client optional;` and `ssl_verify_depth 3;`.
3. Trust the **chain**, never one pinned leaf certificate: OpenAI renews the leaf. The leaf names itself `mtls.prod.connectors.openai.com`.
4. Use `optional`, not `on`: Claude does not send a client certificate. To make ChatGPT's path strict, check `$ssl_client_verify` in a `location` that only ChatGPT uses.

This was not tested here. Test it with a connector in a ChatGPT workspace before you rely on it.

### A fixed key for Claude Code and editors

Some clients can send a fixed secret in a header instead of signing in with OAuth. ChatGPT cannot. For those clients, make a key:

```bash
firstboot mcp grant claude --scope read --for 30d
```

The key starts with `fbmcp_` and is shown once. Only its hash is kept. Give it to the client as a bearer header, for example in Claude Code:

```bash
claude mcp add --transport http firstboot https://mcp.example.com/mcp --header "Authorization: Bearer fbmcp_..."
```

The same approvals, scopes and limits apply. Fixed keys can use the same six scopes as the sign-in page: `read`, `operate`, `deploy`, `network`, `security` and `admin`. `firstboot mcp revoke claude` ends a key. The key also works through the VPN, without a public name: `http://10.44.0.1/mcp`. To allow OAuth only, start the server with `--no-static-tokens`. We did not test this with Claude Code here.

A key in a URL is never accepted: only the `Authorization` header.
