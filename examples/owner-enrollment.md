# One-shot owner enrollment

This optional Python adapter belongs in a **dedicated trusted process**. The normal MCP server never imports it. Install the `enrollment` extra. Use a new private POSIX directory (mode 0700) on protected storage, outside the MCP file roots and source tree. Use a dedicated GitHub App with no repository access, one registered callback ending in `/callback`, and a trusted TLS certificate for the exact HTTPS origin including its approved port.

## Operator entry point

The host supplies configuration through its own secret store. All identifiers and the international phone number are pinned by the owner before launch. Never put them in a URL, command line, chat, or tracked file.

```python
from telegram_mcp.enrollment_session import Staging, client_factory
from telegram_mcp.github_app import GitHubApp
from telegram_mcp.owner_enrollment import Enrollment, serve_once

store = Staging(private_directory)  # pathlib.Path
create = client_factory(api_id, api_hash)
app = Enrollment(
    origin=origin,
    github=GitHubApp(client_id, app_secret, origin + "/callback"),
    owner_id=github_numeric_id,
    account_id=telegram_numeric_id,
    phone=international_phone,
    create_client=create,
    staging=store,
)
receipt = await serve_once(
    app, certfile=certificate, keyfile=private_key, approved_ports=owner_port_range
)
```

Open the configured origin in one browser. The listener accepts loopback HTTPS only. A phone needs a separately approved private route preserving the host, port and TLS. No public route or proxy is configured here. Disable request tracing, query and body logging throughout that route. Never mount this on an agent-controlled host or share the browser with an agent.

[GitHub authorization](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-a-user-access-token-for-a-github-app) uses PKCE and a browser-bound callback. The temporary token must be [revoked](https://docs.github.com/en/rest/apps/oauth-applications#delete-an-app-token) before Telegram starts. A revocation failure stops enrollment and requires operator attention.

Use the code delivered by Telegram or scan the QR from **another** signed-in device and check approval. Neither SMS delivery nor same-device scanning is assumed. Enter any two-step password only in the protected form. Completion, cancellation, failure or the ten-minute deadline closes the listener. A QR can expire sooner. Start a fresh transaction after failure.

## Interrupted sign-in

A failed or cancelled fresh sign-in triggers a new Telegram identity lookup. If logout cannot be confirmed, the operator receives `revocation_unconfirmed` with MCP disabled. In Telegram Settings → Devices, verify and revoke **only the new device**. Check the warning even if the browser already closed or showed cancellation. A private `recovery.json` may remain for manual recovery. It is a full credential, never an approved session. Keep it protected and remove it after confirming revocation. Existing files are never replaced.

## Separate read approval

The receipt reports `authorized_pending_scope`, the verified Telegram account ID, a masked number and `mcp_enabled=False`. The private `pending.json` file contains a **full account credential**. Never return it, log it or load it into the general MCP server. After an abrupt process or machine failure, inspect the private directory for incomplete files and check Telegram Devices for an unwanted authorization. Disconnecting alone does not revoke a Telegram session.

Only after explicit owner approval of one marked numeric chat ID, run the following from a trusted local operator context. Positive IDs select users, including existing private dialogs without usernames. Basic groups and channels use their distinct negative marked IDs. Unknown or mismatched peers fail closed.

```python
binding = dict(owner_id=github_numeric_id, account_id=telegram_numeric_id)
store.approve(**binding, chat_id=approved_marked_id)
async with store.open_read(create, **binding) as read_latest:
    messages = await read_latest()
```

The scope file is exclusive to this staged session. Remove `scope.json` to withdraw the read permission. The reader exposes only the latest ten message texts from that peer. Cold caches can require dialog enumeration internally. Neither step registers MCP tools, sends messages, joins chats or marks messages read. The OS owner controls these files and must keep the approval API out of agent reach.

## Offline checks

Run `uv run --locked pytest tests/test_staged_enrollment.py`. For the optional 390×844 test set `TEST_CHROMIUM` to a local Chromium executable and add `--with playwright` before `pytest`. The test intercepts browser requests, substitutes local navigation for OAuth redirects and exercises the ASGI app without binding a socket. This does not verify a real device, certificate, provider or deployment.
