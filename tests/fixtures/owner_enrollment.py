"""Offline-only MCP enrollment fixture for #36. Never serve this as a login page.

Run with `uv run --locked pytest tests/test_owner_enrollment.py`. For optional
mobile tests, add `--with playwright` before pytest and set TEST_CHROMIUM to a
local Chromium executable. All requests stay in memory, including the port
selected from the test owner's range. No port is bound.

The GitHub identity, preformatted phone, Telegram QR approval and one allowed
read are synthetic. No OAuth code, live session or account policy is issued.
Only the 2025-11-25 session transport can start a flow. Stateless clients can
retrieve status by operation ID but cannot initiate an input-required exchange.
"""

import asyncio
import base64
import hashlib
import secrets
import sqlite3
import time
from contextlib import closing
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, urlencode
from uuid import UUID

import httpx
from mcp.client.auth import PKCEParameters
from mcp.server.fastmcp import Context, FastMCP
from telethon.tl import types

from telegram_mcp.github_callback import Diagnostic, GitHubCallback
from telegram_mcp.qr_login import wait_for_scan

# Public synthetic fixtures. Neither identity nor the read scope comes from the browser.
TTL_SECONDS = 600
OWNER = 101
ACCOUNT = 202
CHAT = 303
COOKIE = "__Host-enrollment"


def mask_phone(grouped: str) -> str:
    """Preserve the punctuation of an already formatted international number."""
    digits = [i for i, char in enumerate(grouped) if char.isdigit()]
    if not grouped.startswith("+") or len(digits) < 4:
        raise ValueError("Invalid fixture")
    hidden = set(digits[1:-2])
    return "".join("*" if i in hidden else char for i, char in enumerate(grouped))


class MockTelegram:
    """The generator's qr_login / wait / get_me boundary, without a network client."""

    def __init__(self, account=ACCOUNT):
        self.account = account
        self.decision = asyncio.Event()
        self.approved = False
        self.reads = []

    async def qr_login(self):
        self.expires = datetime.now(timezone.utc) + timedelta(seconds=60)
        return self

    async def wait(self, timeout):
        await asyncio.wait_for(self.decision.wait(), timeout)

    async def get_me(self):
        return types.User(id=self.account) if self.approved else None

    def read(self, chat):
        self.reads.append((self.account, chat))
        return "Synthetic message"


class MockGitHub:
    def __init__(self, account, challenge):
        self.account = account
        self.challenge = challenge
        self.revoked = False

    def exchange(self, code, verifier):
        digest = hashlib.sha256(verifier.encode()).digest()
        if (
            code != "fixture+code"
            or base64.urlsafe_b64encode(digest).decode().rstrip("=") != self.challenge
        ):
            raise ValueError
        return "fixture-token"

    def identity(self, token):
        return self.account, "fixture-owner"

    def revoke(self, token):
        self.revoked = True


class Enrollment:
    """One browser, one owner gate, one simulated Telegram approval."""

    def __init__(self, url, github_id, telegram):
        self.url = url
        self.callback = None
        self.diagnostic = Diagnostic("callback", "pending")
        self.github_id = github_id
        self.telegram = telegram
        self.deadline = asyncio.get_running_loop().time() + TTL_SECONDS
        self.browser = None
        self.attempts = 0
        self.stage = "github"
        self.owner_checked = asyncio.Event()
        self.pkce = PKCEParameters.generate()
        self.challenge = self.pkce.code_challenge
        self.state = secrets.token_urlsafe()
        self.csrf = secrets.token_urlsafe()

    def page(self):
        if self.stage == "github":
            label = "1 of 2 · Simulate GitHub owner check"
        else:
            label = "2 of 2 · Simulate Telegram approval " + mask_phone("+1 202-555-0123")
        response = httpx.Response(
            200,
            headers={"Cache-Control": "no-store", "Content-Type": "text/html; charset=utf-8"},
            text=f"""<!doctype html><meta name="viewport" content="width=device-width">
            <title>Offline enrollment</title>
            <style>body{{font:18px system-ui;margin:1rem}}button{{font:inherit;
            padding:1rem;width:100%;margin-bottom:1rem}}</style>
            <h1>Simulation only</h1>
            <p>GitHub account · {self.diagnostic.login or "unknown"}</p>
            <p>Read one synthetic message from account {ACCOUNT}, chat {CHAT}.</p>
            <form method="post">
            <input type="hidden" name="state" value="{self.state}">
            <input type="hidden" name="csrf" value="{self.csrf}">
            <button name="action" value="{self.stage}">{label}</button>
            <button name="action" value="cancel">Cancel</button></form>""",
        )
        response.headers["Set-Cookie"] = (
            f"{COOKIE}={self.browser}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=600"
        )
        return response

    def close(self, status):
        self.callback = None
        self.stage = status
        self.browser = self.pkce = self.challenge = self.state = self.csrf = None
        self.owner_checked.set()
        self.telegram.decision.set()

    def check_owner(self, request):
        # Simulate the redirect in memory so no client logs the callback URL.
        provider = MockGitHub(self.github_id, self.challenge)
        self.pkce = None
        query = urlencode({"code": "fixture+code", "state": self.state, "extension": "ok"})
        self.diagnostic = self.callback.finish(
            query, request.headers["cookie"].removeprefix(f"{COOKIE}="), provider
        )
        return self.diagnostic.outcome == "verified" and provider.revoked

    def submit(self, request):
        fields = parse_qs(request.content.decode("ascii", "replace"), keep_blank_values=True)
        if fields.pop("csrf", None) != [self.csrf] or fields.pop("state", None) != [self.state]:
            return httpx.Response(403, text="Enrollment request refused.")
        if fields == {"action": ["cancel"]}:
            self.close("cancelled")
            return httpx.Response(200, text="Cancelled")
        if fields != {"action": [self.stage]}:
            return httpx.Response(403, text="Enrollment request refused.")
        if self.stage == "github":
            if not self.check_owner(request):
                self.close("denied")
                return httpx.Response(403, text="Owner check failed")
            self.stage = "telegram"
            self.state = secrets.token_urlsafe()
            self.csrf = secrets.token_urlsafe()
            self.owner_checked.set()
            return self.page()
        self.telegram.approved = True
        self.close("approved")
        return httpx.Response(200, text="Approval submitted. Return to the client.")

    def handle(self, request):
        if request.url != self.url or asyncio.get_running_loop().time() >= self.deadline:
            return httpx.Response(410, text="Enrollment expired or already used.")
        if self.stage not in ("github", "telegram"):
            return httpx.Response(410, text="Enrollment expired or already used.")
        if request.method == "GET" and self.browser is None:
            self.browser = secrets.token_urlsafe()
            self.callback = GitHubCallback(
                owner_id=OWNER,
                state=self.state,
                cookie=self.browser,
                verifier=self.pkce.code_verifier,
                deadline=time.monotonic() + (self.deadline - asyncio.get_running_loop().time()),
            )
            return self.page()
        if self.browser is None or request.headers.get("cookie") != f"{COOKIE}={self.browser}":
            return httpx.Response(403, text="Enrollment request refused.")
        if request.method == "GET":
            return self.page()
        if request.method != "POST":
            return httpx.Response(403, text="Enrollment request refused.")
        self.attempts += 1
        if self.attempts > 5:
            self.close("denied")
            return httpx.Response(403, text="Enrollment request refused.")
        return self.submit(request)

    async def authorize(self, ctx, operation):
        async with asyncio.timeout_at(self.deadline):
            result = await ctx.elicit_url("Offline owner check", self.url, operation)
            if result.action != "accept":
                return "cancelled"
            await self.owner_checked.wait()
            if self.stage in ("cancelled", "denied"):
                return self.stage
            qr = await self.telegram.qr_login()
            await wait_for_scan(qr)
            if self.stage != "approved":
                return self.stage
            user = await self.telegram.get_me()
            return "authorized" if user and user.id == ACCOUNT else "denied"


class Demo:
    """An isolated MCP server with exactly one fixed read. Use one instance per store."""

    def __init__(self, path, ports: range, github_id=OWNER, account=ACCOUNT):
        if (
            not isinstance(ports, range)
            or not ports
            or min(ports[0], ports[-1]) < 1024
            or max(ports[0], ports[-1]) > 65535
        ):
            raise ValueError("Explicit unprivileged ports required")
        self.ports = ports
        self.path = path
        self.github_id = github_id
        self.account = account
        self.active = None
        self.server = FastMCP("offline-owner-demo")
        self.server.tool()(self.read_demo)
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS receipts (id TEXT PRIMARY KEY, status TEXT)")
            db.execute("UPDATE receipts SET status='interrupted' WHERE status='pending'")

    async def browser(self, request):
        if self.active is None:
            return httpx.Response(410, text="Enrollment expired or already used.")
        return self.active.handle(request)

    async def read_demo(self, operation_id: UUID, ctx: Context) -> dict[str, str]:
        """Read a single synthetic message. Retry the same UUID for its receipt only."""
        operation = str(operation_id)
        with closing(sqlite3.connect(self.path)) as db, db:
            row = db.execute("SELECT status FROM receipts WHERE id=?", (operation,)).fetchone()
            if row:
                return {"operation_id": operation, "status": row[0]}
            params = ctx.session.client_params
            cap = params.capabilities.elicitation if params else None
            if not cap or cap.url is None or params.protocolVersion != "2025-11-25":
                return {"operation_id": operation, "status": "unsupported"}
            if self.active:
                return {"operation_id": operation, "status": "busy"}
            db.execute("INSERT INTO receipts VALUES (?, 'pending')", (operation,))
        url = f"https://owner.invalid:{secrets.choice(self.ports)}/{operation}"
        flow = Enrollment(url, self.github_id, MockTelegram(self.account))
        self.active = flow
        status = "cancelled"
        answer = {"operation_id": operation}
        try:
            status = await flow.authorize(ctx, operation)
            if status == "authorized":
                answer["message"] = flow.telegram.read(CHAT)
                status = "completed"
        except TimeoutError:
            status = "expired"
        except Exception:
            status = "failed"
        finally:
            self.active = None
            flow.close(status)
            with closing(sqlite3.connect(self.path)) as db, db:
                db.execute("UPDATE receipts SET status=? WHERE id=?", (status, operation))
        try:
            async with asyncio.timeout(1):
                await ctx.session.send_elicit_complete(operation)
        except Exception:
            # Delivery is advisory. The receipt is already committed.
            pass
        return {**answer, "status": status}
