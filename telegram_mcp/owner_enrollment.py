"""One-shot, loopback-only HTTPS enrollment. Never mounted on the MCP server."""

import asyncio
import base64
import io
import logging
import re
import secrets
import time
from urllib.parse import parse_qs, urlsplit

import qrcode
import uvicorn
from mcp.client.auth import PKCEParameters
from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse
from telethon import errors

from telegram_mcp.enrollment_session import masked_number
from telegram_mcp.github_callback import GitHubCallback
from telegram_mcp.qr_login import wait_for_scan

logger = logging.getLogger(__name__)
COOKIE = "__Host-owner"
HEADERS = {
    "Cache-Control": "no-store",
    # no-referrer can turn the browser POST Origin into null. Never include the path.
    "Referrer-Policy": "strict-origin",
    "Content-Security-Policy": "default-src 'none'; img-src data:; style-src 'unsafe-inline'; "
    "base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
    "X-Content-Type-Options": "nosniff",
}


def _page(message, status=200):
    return HTMLResponse(
        f"""<!doctype html><meta name="viewport" content="width=device-width">
    <title>Owner enrollment</title>
    <style>body{{font:18px/1.5 system-ui;margin:2rem auto;max-width:26rem;padding:0 1rem;
    color:#183141;overflow-wrap:anywhere}}button,input{{box-sizing:border-box;font:inherit;padding:.8rem;width:100%;
    margin:.5rem 0;border-radius:.6rem;border:1px solid #678}}button{{background:#075b79;
    color:white}}button:last-child{{background:white;color:#075b79}}img{{max-width:100%}}</style>
    <h2>Owner enrollment</h2>{message}""",
        status,
    )


def _cookie(response, value):
    response.set_cookie(COOKIE, value, secure=True, httponly=True, samesite="lax", max_age=600)
    return response


def _qr_image(qr):
    image = io.BytesIO()
    qrcode.make(qr.url).save(image, format="PNG")
    return base64.b64encode(image.getvalue()).decode("ascii")


class Enrollment:
    def __init__(self, *, origin, github, owner_id, account_id, phone, create_client, staging):
        url = urlsplit(origin)
        if (
            url.port is None
            or url.scheme != "https"
            or not url.hostname
            or origin != f"https://{url.hostname}:{url.port}"
        ):
            raise ValueError("An exact HTTPS origin with explicit port is required")
        if github.callback != origin + "/callback" or not re.fullmatch(
            r"\+[1-9][0-9]{6,14}", phone
        ):
            raise ValueError("Check callback and international phone configuration")
        if any(type(i) is not int or i <= 0 for i in (owner_id, account_id)):
            raise ValueError("Explicit owner and account required")
        self.origin, self.github, self.owner_id = origin, github, owner_id
        self.host = url.netloc
        self.account_id, self.phone = account_id, phone
        self.create_client, self.staging = create_client, staging
        self.deadline = time.monotonic() + 600
        self.lock = asyncio.Lock()
        self.stage = "start"
        self.client = self.qr_task = self.qr_image = self.code_hash = None
        self.cookie = self.csrf = self.callback = self.login = None
        self.receipt = None
        self.done = False
        self.attempts = 0
        self.fresh = False

    def _begin(self):
        pkce = PKCEParameters.generate()
        state = secrets.token_urlsafe()
        self.cookie = secrets.token_urlsafe()
        self.callback = GitHubCallback(
            owner_id=self.owner_id,
            state=state,
            cookie=self.cookie,
            verifier=pkce.code_verifier,
            deadline=self.deadline,
        )
        self.stage = "github"
        return _cookie(
            RedirectResponse(self.github.authorize(state, pkce.code_challenge), 303), self.cookie
        )

    async def _callback(self, request):
        result = await asyncio.to_thread(
            self.callback.finish,
            request.scope["query_string"].decode("ascii"),
            self.cookie,
            self.github,
        )
        self.callback = None
        if result.outcome != "verified":
            return self._stop(f"GitHub {result.stage} · {result.outcome}", 403)
        self.login = result.login
        self.cookie, self.csrf = secrets.token_urlsafe(), secrets.token_urlsafe()
        self.stage = "choose"
        return _cookie(RedirectResponse("/", 303), self.cookie)

    def _form(self):
        if self.stage == "choose":
            controls = f"""<p>2 of 3 · Connect {masked_number(self.phone)}</p>
            <button name="action" value="phone">Request Telegram code</button>
            <button name="action" value="qr">Show QR for another device</button>"""
        elif self.stage == "scan":
            controls = f"""<p>Scan in Telegram under Settings → Devices.</p>
            <img alt="Telegram sign-in QR" src="data:image/png;base64,{self.qr_image}">
            <button name="action" value="scan">Check approval</button>"""
        else:
            label = "Telegram code" if self.stage == "code" else "Telegram two-step password"
            controls = f"""<label>{label}<input type="password" name="value"
            autocomplete="off" maxlength="512"></label>
            <button name="action" value="{self.stage}">Verify</button>"""
        return _page(f"""<p>GitHub · {self.login}</p><p>Access stays disabled until separate
        chat approval.</p><form method="post" action="/">
        <input type="hidden" name="csrf" value="{self.csrf}">{controls}
        <button name="action" value="cancel">Cancel</button></form>""")

    def _stop(self, message, status=200):
        self.done = True
        response = _page(message, status)
        response.delete_cookie(COOKIE, secure=True, httponly=True, samesite="lax")
        return response

    async def _start_telegram(self, method):
        self.client = self.create_client()
        await self.client.connect()
        if await self.client.get_me() is not None:
            raise PermissionError
        self.fresh = True
        if method == "phone":
            sent = await self.client.send_code_request(self.phone)
            self.code_hash = sent.phone_code_hash
            self.stage = "code"
        else:
            qr = await self.client.qr_login()
            self.qr_image = _qr_image(qr)
            self.qr_task = asyncio.create_task(wait_for_scan(qr))
            await asyncio.sleep(0)  # register Telethon's update handler before displaying the QR
            self.stage = "scan"
        return self._form()

    async def _approve(self, value):
        try:
            if self.stage == "scan":
                if not self.qr_task.done():
                    return self._form()
                await self.qr_task
            elif self.stage == "code" and value:
                await self.client.sign_in(
                    phone=self.phone, code=value, phone_code_hash=self.code_hash
                )
            elif self.stage == "password" and value:
                await self.client.sign_in(password=value)
            else:
                return self._form()
        except errors.SessionPasswordNeededError:
            self.code_hash = self.qr_image = None
            self.stage = "password"
            return self._form()
        me = await self.client.get_me()
        if not me or me.id != self.account_id or me.phone != self.phone[1:] or me.bot:
            raise PermissionError
        if time.monotonic() >= self.deadline:
            raise TimeoutError
        self.receipt = self.staging.save(self.client, self.owner_id, me.id, self.phone)
        return self._stop("3 of 3 · Session staged. Chat approval pending. MCP is disabled.")

    async def _submit(self, request):
        if (
            request.headers.getlist("origin") != [self.origin]
            or request.headers.get("content-type") != "application/x-www-form-urlencoded"
        ):
            return _page("Refused", 403)
        body = bytearray()
        async for chunk in request.stream():
            if len(body) + len(chunk) > 8192:
                return _page("Form too large", 413)
            body.extend(chunk)
        data = parse_qs(body.decode("ascii"), keep_blank_values=True, errors="strict")
        if data.pop("csrf", None) != [self.csrf] or len(data.get("action", [])) != 1:
            return _page("Invalid request", 403)
        action = data.pop("action")[0]
        self.csrf = secrets.token_urlsafe()
        if action == "cancel":
            return self._stop("Cancelled")
        self.attempts += 1
        if self.attempts > 12:
            return self._stop("Attempt limit reached", 403)
        if self.stage == "choose":
            if action in ("phone", "qr") and not data:
                return await self._start_telegram(action)
            return _page("Invalid method", 403)
        if action != self.stage or set(data) - {"value"} or len(data.get("value", [""])) != 1:
            return _page("Invalid step", 403)
        return await self._approve(data.get("value", [""])[0])

    async def _route(self, request):
        path = request.scope["path"]
        if request.scope["scheme"] != "https" or request.headers.getlist("host") != [self.host]:
            return _page("Refused", 403)
        if (
            self.stage == "start"
            and request.method == "GET"
            and path == "/"
            and not request.scope["query_string"]
        ):
            return self._begin()
        if not self.cookie or request.headers.getlist("cookie") != [f"{COOKIE}={self.cookie}"]:
            return _page("Browser mismatch", 403)
        if self.stage == "github" and path == "/callback" and request.method == "GET":
            return await self._callback(request)
        if not self.login or path != "/" or request.scope["query_string"]:
            return _page("Invalid step", 403)
        if request.method == "GET":
            return self._form()
        if request.method == "POST":
            return await self._submit(request)
        return _page("Refused", 405)

    async def __call__(self, scope, receive, send):
        async with self.lock:
            try:
                remaining = self.deadline - time.monotonic()
                if self.done or remaining <= 0:
                    response = self._stop("Enrollment closed", 410)
                else:
                    async with asyncio.timeout(remaining):
                        response = await self._route(Request(scope, receive))
            except asyncio.CancelledError:
                # Do not accept another request after an interrupted sign-in.
                self.done = True
                raise
            except TimeoutError:
                response = self._stop("Enrollment expired", 410)
            except Exception:
                response = self._stop("Enrollment failed", 403)
            response.headers.update(HEADERS)
            await response(scope, receive, send)

    def _unconfirmed(self, client):
        warning = "Revoke only the new Telegram device in Settings > Devices."
        self.receipt = {
            "status": "revocation_unconfirmed",
            "mcp_enabled": False,
            "warning": warning,
        }
        logger.warning("revocation_unconfirmed — %s", warning)
        try:
            self.staging.quarantine(client)
        except Exception:
            logger.warning("Could not save protected recovery material.")

    async def _revoke_fresh(self, client):
        # A cancelled sign_in can leave Telethon's cached _authorized flag false.
        try:
            async with asyncio.timeout(10):
                try:
                    me = await client.get_me()
                except errors.UnauthorizedError:
                    return
                if me is None or await client.log_out() is True:
                    return
        except asyncio.CancelledError:
            self._unconfirmed(client)
            raise
        except Exception:
            # Transport and RPC failures cannot establish remote revocation.
            pass
        self._unconfirmed(client)

    async def close(self):
        self.done = True
        self.callback = self.cookie = self.csrf = self.phone = None
        self.code_hash = self.qr_image = self.login = None
        self.github = self.create_client = None
        if self.qr_task:
            self.qr_task.cancel()
            await asyncio.gather(self.qr_task, return_exceptions=True)
            self.qr_task = None
        if self.client:
            client, self.client = self.client, None
            try:
                if self.fresh and self.receipt is None:
                    await self._revoke_fresh(client)
            finally:
                try:
                    async with asyncio.timeout(10):
                        await client.disconnect()
                except Exception:
                    logger.warning("Telegram disconnect failed during enrollment cleanup.")


class _Server(uvicorn.Server):
    async def on_tick(self, counter):
        app = self.config.app
        return app.done or time.monotonic() >= app.deadline or await super().on_tick(counter)


async def serve_once(app, *, certfile, keyfile, approved_ports: range):
    """Run in a dedicated process with a trusted certificate for the configured origin."""
    port = urlsplit(app.origin).port
    if app.done or time.monotonic() >= app.deadline:
        raise ValueError("Enrollment already closed")
    if not certfile or not keyfile or not 1024 <= port <= 65535 or port not in approved_ports:
        raise ValueError("TLS and an approved unprivileged port required")
    server = _Server(
        uvicorn.Config(
            app,
            host="127.0.0.1",
            port=port,
            ssl_certfile=certfile,
            ssl_keyfile=keyfile,
            proxy_headers=False,
            access_log=False,
            log_config=None,
            log_level="warning",
            lifespan="off",
            ws="none",
            timeout_graceful_shutdown=2,
        )
    )
    try:
        await server.serve()
    finally:
        for listener in getattr(server, "servers", ()):
            listener.close()
        await app.close()
    return app.receipt
