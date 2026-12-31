"""No sockets, Telegram connections, real provider tokens or session material."""

import asyncio
import json
import os
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from telethon import errors, types

from telegram_mcp import owner_enrollment as ui
from telegram_mcp.enrollment_session import Staging, StringSession
from telegram_mcp.github_app import GitHubApp

ORIGIN = "https://enroll.invalid:43443"
PHONE = "+12025550123"
BINDING = dict(owner_id=101, account_id=202)


@pytest.fixture
def github_login():
    return "verified-test"


@pytest.fixture
def flow(tmp_path, monkeypatch, github_login):
    monkeypatch.setattr(StringSession, "save", lambda session: "fixture-session")
    tg = AsyncMock()
    tg.is_user_authorized.return_value = False
    tg.log_out.return_value = True
    tg.get_me.return_value = types.User(id=202, phone=PHONE[1:], bot=False)
    tg.send_code_request.return_value = SimpleNamespace(phone_code_hash="fixture-hash")
    tg.qr_login.return_value = SimpleNamespace(
        url="tg://login?token=fixture",
        expires=datetime.now(timezone.utc) + timedelta(seconds=45),
        wait=AsyncMock(),
    )
    requests = []

    def github(request):
        requests.append(request)
        if request.url == "https://github.com/login/oauth/access_token":
            return httpx.Response(200, json={"access_token": "fixture-token"})
        if request.url == "https://api.github.com/user":
            return httpx.Response(200, json={"id": 101, "login": github_login})
        if request.url == "https://api.github.com/applications/fixture/token":
            return httpx.Response(204)
        raise AssertionError("Unexpected provider route")

    provider = GitHubApp(
        "fixture", "fixture-secret", ORIGIN + "/callback", transport=httpx.MockTransport(github)
    )

    def fresh_client():
        # Fresh before sign-in. Later get_me calls see the simulated server state.
        tg.get_me.side_effect = [None, tg.get_me.return_value, tg.get_me.return_value]
        return tg

    app = ui.Enrollment(
        origin=ORIGIN,
        github=provider,
        phone=PHONE,
        create_client=Mock(side_effect=fresh_client),
        staging=Staging(tmp_path),
        **BINDING,
    )
    return SimpleNamespace(app=app, tg=tg, requests=requests)


async def submit(app, action, **values):
    return await request(app, "POST", "/", data={"action": action, "csrf": app.csrf, **values})


async def request(app, method, path, **kwargs):
    headers = {"origin": ORIGIN, "cookie": f"{ui.COOKIE}={app.cookie}"}
    req = httpx.Request(method, ORIGIN + path, headers=headers, **kwargs)
    response = await httpx.ASGITransport(app=app).handle_async_request(req)
    await response.aread()
    return response


async def login(flow):
    app = flow.app
    start = await request(app, "GET", "/")
    query = parse_qs(urlsplit(start.headers["location"]).query)
    assert query["code_challenge_method"] == ["S256"]
    assert "fixture-secret" not in start.headers["location"]
    path = "/callback?state=" + query["state"][0] + "&code=fixture-code&extension=ok"
    response = await request(app, "GET", path)
    assert response.status_code == 303
    assert (await request(app, "GET", path)).status_code == 403
    assert [r.method for r in flow.requests] == ["POST", "GET", "DELETE"]
    assert parse_qs(flow.requests[0].content)[b"code_verifier"]
    assert flow.requests[1].headers["authorization"] == "Bearer fixture-token"
    assert json.loads(flow.requests[2].content) == {"access_token": "fixture-token"}
    app.create_client.assert_not_called()
    page = await request(app, "GET", "/")
    assert "verified-test" in page.text and PHONE[1:] not in page.text


@pytest.mark.asyncio
async def test_staged_only(flow, caplog):
    app, tg = flow.app, flow.tg
    await login(flow)
    old = app.csrf
    assert (await submit(app, "phone", csrf="wrong")).status_code == 403
    assert (await submit(app, "phone")).status_code == 200
    assert (await submit(app, "phone", csrf=old)).status_code == 403
    tg.send_code_request.assert_awaited_once_with(PHONE)
    tg.sign_in.side_effect = [errors.SessionPasswordNeededError(None), None]
    password = await submit(app, "code", value="fixture-otp")
    assert "two-step" in password.text
    result = await submit(app, "password", value="fixture-password")
    assert "MCP is disabled" in result.text
    assert (await submit(app, "password")).status_code == 410
    await app.close()
    assert app.receipt == dict(
        status="authorized_pending_scope",
        account_id=202,
        masked_phone="+1 ***-***-**23",
        mcp_enabled=False,
    )
    assert app.staging.path.stat().st_mode & 0o777 == 0o600
    assert app.phone is app.cookie is app.code_hash is app.client is None
    tg.disconnect.assert_awaited_once()
    tg.log_out.assert_not_called()
    tg.get_messages.assert_not_called()
    for value in ("fixture-password", "fixture-otp", "fixture-token", "fixture-hash", PHONE[1:]):
        assert (
            value not in caplog.text + password.text + result.text + app.staging.path.read_text()
        )
    assert "fixture-session" not in caplog.text + str(app.receipt) + result.text


@pytest.mark.asyncio
@pytest.mark.parametrize("case", ["cancel", "expired", "wrong-account", "provider", "existing"])
async def test_no_staging(flow, case, caplog):
    app, tg = flow.app, flow.tg
    await login(flow)
    if case == "existing":
        app.create_client = Mock(return_value=tg)
    await submit(app, "phone")
    if case == "expired":
        app.deadline = 0
    if case == "wrong-account":
        tg.get_me.return_value.id = 999
    elif case != "existing":
        tg.get_me.side_effect = None
        tg.get_me.return_value = None
    if case == "provider":
        tg.sign_in.side_effect = RuntimeError("private-error")
    result = await submit(app, "cancel" if case == "cancel" else "code", value="fixture-otp")
    await app.close()
    assert app.done and app.receipt is None and not app.staging.path.exists()
    assert "private-error" not in result.text + caplog.text
    assert tg.log_out.await_count == (case == "wrong-account")
    tg.disconnect.assert_awaited_once()


@pytest.mark.asyncio
async def test_qr(flow):
    app = flow.app
    await login(flow)
    page = await submit(app, "qr")
    assert "data:image/png" in page.text and "tg://login" not in page.text
    await asyncio.sleep(0)
    await submit(app, "scan")
    assert app.receipt["status"] == "authorized_pending_scope"
    await app.close()
    assert app.qr_task is app.qr_image is None


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "chat_id,peer",
    [
        (123, types.InputPeerUser(123, 1)),
        (-123, types.InputPeerChat(123)),
        (-1000000000123, types.InputPeerChannel(123, 1)),
    ],
)
async def test_explicit_read_scope(flow, chat_id, peer):
    tg, store = flow.tg, flow.app.staging
    store.save(tg, 101, 202, PHONE)
    with pytest.raises(FileExistsError):
        store.save(tg, 101, 202, PHONE)
    with pytest.raises(PermissionError):
        store.approve(owner_id=999, account_id=202, chat_id=chat_id)
    create = Mock(return_value=tg)
    with pytest.raises(FileNotFoundError):
        async with store.open_read(create, **BINDING):
            pytest.fail()
    create.assert_not_called()
    store.approve(**BINDING, chat_id=chat_id)
    with pytest.raises(FileExistsError):
        store.approve(**BINDING, chat_id=987)

    async def dialogs():
        yield SimpleNamespace(id=chat_id, input_entity=peer)

    tg.get_input_entity.side_effect = ValueError
    tg.iter_dialogs = dialogs
    tg.get_messages.return_value = [
        SimpleNamespace(chat_id=chat_id, message="ok"),
        SimpleNamespace(chat_id=987, message="other"),
    ]
    async with store.open_read(create, **BINDING) as read:
        assert await read() == ["ok"]
        store.path.with_name("scope.json").unlink()
        with pytest.raises(FileNotFoundError):
            await read()
    tg.get_messages.assert_awaited_once_with(peer, limit=10)
    tg.send_message.assert_not_called()
    tg.send_read_acknowledge.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize("case", ["expired", "cancel", "crash"])
async def test_listener_cleanup_without_binding(flow, monkeypatch, case):
    app = flow.app
    listener = Mock()

    async def serve(server):
        server.servers = [listener]
        assert server.config.host == "127.0.0.1" and server.config.is_ssl
        assert not server.config.access_log and not server.config.proxy_headers
        if case == "crash":
            raise RuntimeError("simulated crash")
        if case == "expired":
            app.deadline = 0
        else:
            await login(flow)
            await submit(app, "cancel")
        assert await server.on_tick(1)

    monkeypatch.setattr(ui._Server, "serve", serve)
    with pytest.raises(ValueError):
        await ui.serve_once(app, certfile="test", keyfile="test", approved_ports=range(8000, 8001))
    try:
        await ui.serve_once(
            app, certfile="test", keyfile="test", approved_ports=range(43443, 43444)
        )
    except RuntimeError:
        assert case == "crash"
    listener.close.assert_called_once()
    assert app.done and app.phone is None


@pytest.mark.asyncio
@pytest.mark.parametrize("github_login", ["verified-test", "w" * 39])
async def test_mobile_entry_point(flow, monkeypatch, github_login):
    """Drive serve_once through mobile Chromium with ASGI in place of the TLS socket."""
    if not os.environ.get("TEST_CHROMIUM"):
        pytest.skip("Set TEST_CHROMIUM to run the optional Playwright check")
    from playwright.async_api import async_playwright

    app = flow.app
    flow.tg.sign_in.side_effect = [errors.SessionPasswordNeededError(None), None]

    async def intercept(route):
        req = route.request
        if not req.url.startswith(ORIGIN + "/"):
            return await route.abort()
        message = httpx.Request(
            req.method,
            req.url,
            headers=await req.all_headers(),
            content=req.post_data_buffer or b"",
        )
        response = await httpx.ASGITransport(app=app).handle_async_request(message)
        headers = dict(response.headers)
        assert response.status_code in (200, 303), (
            req.method,
            app.stage,
            response.status_code,
            message.headers.get("origin") == ORIGIN,
        )
        if headers.get("location", "").startswith("https://github.com/"):
            # Substitute provider approval before the browser can navigate outside the fixture.
            state = parse_qs(urlsplit(headers["location"]).query)["state"][0]
            headers["location"] = f"/callback?code=fixture&state={state}&extra=accepted"
        if response.status_code == 303:
            # Playwright routing does not intercept follow-up requests in a redirect chain.
            target = headers.pop("location")
            assert target.startswith("/")
            headers.pop("content-length", None)
            return await route.fulfill(
                status=200,
                content_type="text/html",
                headers=headers,
                body=f'<a href="{target}">Continue fixture</a>',
            )
        await route.fulfill(
            status=response.status_code, headers=headers, body=await response.aread()
        )

    async def serve(server):
        async with async_playwright() as pw:
            browser = await pw.chromium.launch(executable_path=os.environ["TEST_CHROMIUM"])
            try:
                context = await browser.new_context(
                    viewport={"width": 390, "height": 844}, is_mobile=True, has_touch=True
                )
                await context.set_offline(True)
                await context.route("**/*", intercept)
                page = await context.new_page()
                width = page.viewport_size["width"]
                page.set_default_timeout(15000)
                await page.goto(ORIGIN + "/")
                for _ in range(2):
                    await page.get_by_text("Continue fixture").click()
                await page.get_by_text(f"GitHub · {github_login}").wait_for()
                assert github_login in await page.content()
                # Mobile Chromium can enlarge innerWidth and zoom out to fit overflowing text.
                assert await page.evaluate("document.documentElement.scrollWidth") <= width
                assert PHONE[1:] not in await page.content()
                await page.get_by_text("Request Telegram code").tap()
                for label, secret in [
                    ("Telegram code", "fixture-otp"),
                    ("Telegram two-step password", "fixture-password"),
                ]:
                    await page.get_by_label(label).wait_for()
                    assert await page.evaluate("document.documentElement.scrollWidth") <= width
                    await page.get_by_label(label).fill(secret)
                    async with page.expect_navigation():
                        await page.get_by_text("Verify").tap()
                    assert secret not in page.url + await page.content()
                await page.get_by_text("Session staged", exact=False).wait_for()
                assert await server.on_tick(1)
            finally:
                await browser.close()

    monkeypatch.setattr(ui._Server, "serve", serve)
    receipt = await ui.serve_once(
        app, certfile="test", keyfile="test", approved_ports=range(43443, 43444)
    )
    assert receipt["mcp_enabled"] is False
    flow.tg.disconnect.assert_awaited_once()


@pytest.mark.asyncio
async def test_wrong_origin_and_browser_cannot_advance(flow):
    app = flow.app
    await login(flow)
    for origin, cookie in [
        (ORIGIN, "wrong"),
        ("https://other.invalid", app.cookie),
        ("null", app.cookie),
    ]:
        req = httpx.Request(
            "POST",
            ORIGIN + "/",
            headers={"origin": origin, "cookie": f"{ui.COOKIE}={cookie}"},
            data={"action": "phone", "csrf": app.csrf},
        )
        response = await httpx.ASGITransport(app=app).handle_async_request(req)
        assert response.status_code == 403
    app.create_client.assert_not_called()
    await app.close()


@pytest.mark.asyncio
async def test_revoke_failure_stops_before_telegram(flow, monkeypatch):
    app = flow.app
    monkeypatch.setattr(app.github, "revoke", Mock(side_effect=RuntimeError("fixture-token")))
    start = await request(app, "GET", "/")
    state = parse_qs(urlsplit(start.headers["location"]).query)["state"][0]
    result = await request(app, "GET", f"/callback?state={state}&code=fixture")
    assert result.status_code == 403 and "revoke" in result.text
    assert "fixture-token" not in result.text
    app.create_client.assert_not_called()
    assert app.done and not app.staging.path.exists()
    await app.close()


@pytest.mark.asyncio
async def test_cancel_waiting_scan(flow):
    app = flow.app
    await login(flow)
    event = asyncio.Event()

    async def wait(timeout):
        await event.wait()

    flow.tg.qr_login.return_value.wait.side_effect = wait
    await submit(app, "qr")
    task = app.qr_task
    await submit(app, "cancel")
    await app.close()
    assert task.cancelled() and not app.staging.path.exists()


@pytest.mark.asyncio
@pytest.mark.parametrize("case", ["permissions", "swapped", "wrong_account", "wrong_kind"])
async def test_fail_closed_read(flow, case):
    tg, store = flow.tg, flow.app.staging
    store.save(tg, 101, 202, PHONE)
    store.approve(**BINDING, chat_id=123)
    if case == "permissions":
        store.path.chmod(0o644)
    if case == "swapped":
        scope = store.path.with_name("scope.json")
        scope.write_text(json.dumps(dict(chat_id=123, binding="unrelated")))
    if case == "wrong_account":
        tg.get_me.return_value.id = 999
    tg.get_input_entity.return_value = types.InputPeerChat(123)
    with pytest.raises(PermissionError):
        async with store.open_read(Mock(return_value=tg), **BINDING):
            pytest.fail()
    tg.get_messages.assert_not_called()


def test_client_factory_isolated_sessions(monkeypatch):
    from telegram_mcp import enrollment_session

    constructor = Mock()
    monkeypatch.setattr(enrollment_session, "TelegramClient", constructor)
    monkeypatch.setenv("TELEGRAM_DEVICE_MODEL", "synthetic-device")
    create = enrollment_session.client_factory(1, "fixture")
    create()
    assert isinstance(constructor.call_args.args[0], StringSession)
    assert constructor.call_args.kwargs["device_model"] == "synthetic-device"
    assert constructor.call_args.kwargs["receive_updates"]
    assert constructor.call_args.kwargs["request_retries"] >= 1


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "case",
    [
        "revoked",
        "absent",
        "unauthorized",
        "lookup_error",
        "logout_false",
        "logout_error",
        "storage_error",
    ],
)
async def test_interrupted_sign_in_cleanup(flow, case, monkeypatch, caplog):
    app, tg = flow.app, flow.tg
    interrupted = asyncio.Event()

    async def sign_in(**kwargs):
        interrupted.set()
        await asyncio.Event().wait()

    async def serve(server):
        await login(flow)
        await submit(app, "phone")
        tg.sign_in.side_effect = sign_in
        task = asyncio.create_task(submit(app, "code", value="fixture-otp"))
        await asyncio.wait_for(interrupted.wait(), timeout=5)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        # The server may have committed login even though Telethon still caches False.
        assert not await tg.is_user_authorized()
        assert app.done and await server.on_tick(1)
        _simulate_cleanup(flow, case, monkeypatch)

    monkeypatch.setattr(ui._Server, "serve", serve)
    receipt = await ui.serve_once(
        app, certfile="test", keyfile="test", approved_ports=range(43443, 43444)
    )
    await app.close()  # cleanup is idempotent
    tg.disconnect.assert_awaited_once()
    assert tg.log_out.await_count == (case not in ("absent", "unauthorized", "lookup_error"))
    recovery = app.staging.path.with_name("recovery.json")
    assert not app.staging.path.exists()
    assert not app.staging.path.with_name("scope.json").exists()
    if case in ("revoked", "absent", "unauthorized"):
        assert receipt is None and not recovery.exists()
    else:
        assert receipt["status"] == "revocation_unconfirmed"
        assert receipt["mcp_enabled"] is False
        assert "new Telegram device" in receipt["warning"]
        if case != "storage_error":
            assert recovery.stat().st_mode & 0o777 == 0o600
            assert json.loads(recovery.read_text()) == {"session": "fixture-session"}
        else:
            assert not recovery.exists()
    for sensitive in ("private-", "fixture-session", "fixture-otp", PHONE[1:]):
        assert sensitive not in caplog.text + str(receipt)


def _simulate_cleanup(flow, case, monkeypatch):
    app, tg = flow.app, flow.tg
    tg.get_me.side_effect = None
    if case == "absent":
        tg.get_me.return_value = None
    if case == "unauthorized":
        tg.get_me.side_effect = errors.UnauthorizedError(request=None, message="fixture")
    if case == "lookup_error":
        tg.get_me.side_effect = OSError("private-provider-error")
    if case in ("logout_false", "storage_error"):
        tg.log_out.return_value = False
    if case == "logout_error":
        tg.log_out.side_effect = OSError("private-provider-error")
        tg.disconnect.side_effect = OSError("private-disconnect-error")
    if case == "storage_error":
        monkeypatch.setattr(app.staging, "_write", Mock(side_effect=OSError("private-path")))
