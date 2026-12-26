import asyncio
import os
import re
import sqlite3
from contextlib import asynccontextmanager, closing
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import httpx
import pytest
from mcp import types
from mcp.server.session import ServerSession
from mcp.shared.memory import create_connected_server_and_client_session

from fixtures.owner_enrollment import ACCOUNT, CHAT, Demo, mask_phone

PORTS = range(43100, 43103)


@pytest.fixture(autouse=True)
def handshake(monkeypatch):
    # The runtime fixture installs the newer stateless protocol globally.
    monkeypatch.setattr(types, "LATEST_PROTOCOL_VERSION", "2025-11-25")


@pytest.mark.parametrize(
    "phone,masked",
    [
        ("+7 (900) 000-00-89", "+7 (***) ***-**-89"),
        ("+81 000 0000 0089", "+8* *** **** **89"),
        ("+1 202-555-0123", "+1 ***-***-**23"),
    ],
)
def test_grouped_phone(phone, masked):
    assert mask_phone(phone) == masked


def form(page):
    return dict(re.findall('name="(state|csrf)" value="([^"]+)"', page.text))


@asynccontextmanager
async def waiting(demo, action="accept"):
    opened = asyncio.Queue()
    notifications = []
    operation = str(uuid4())

    async def prompt(ctx, params):
        assert params.mode == "url" and params.elicitationId == operation
        opened.put_nowait(params.url)
        return types.ElicitResult(action=action)

    async def handler(message):
        if isinstance(message, types.ServerNotification) and isinstance(
            message.root, types.ElicitCompleteNotification
        ):
            notifications.append(message.root.params.elicitationId)

    async with (
        asyncio.timeout(15),
        create_connected_server_and_client_session(
            demo.server, elicitation_callback=prompt, message_handler=handler
        ) as client,
        httpx.AsyncClient(transport=httpx.MockTransport(demo.browser)) as browser,
    ):
        args = {"operation_id": operation}
        task = asyncio.create_task(client.call_tool("read_demo", args))
        task.add_done_callback(lambda t: opened.put_nowait(None))
        try:
            url = await opened.get()
            assert url, await task
            assert httpx.URL(url).port in PORTS
            yield SimpleNamespace(
                client=client,
                task=task,
                args=args,
                url=url,
                browser=browser,
                notifications=notifications,
                operation=operation,
            )
        finally:
            if not task.done():
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)


@pytest.mark.asyncio
@pytest.mark.parametrize("lost", [False, True])
async def test_resume_once(tmp_path, monkeypatch, caplog, lost):
    demo = Demo(tmp_path / "receipt", PORTS)
    if lost:
        monkeypatch.setattr(ServerSession, "send_elicit_complete", AsyncMock(side_effect=OSError))
    async with waiting(demo) as call:
        flow = demo.active
        browser, url = call.browser, call.url
        page = await browser.get(url)
        assert "GitHub account · unknown" in page.text
        assert "HttpOnly" in page.headers["set-cookie"]
        assert (await browser.get(url)).text == page.text  # app switch
        secrets = [flow.browser, flow.state, flow.csrf, flow.pkce.code_verifier]
        github = dict(form(page), action="github")
        page = await browser.post(url, data=github)
        assert "GitHub account · fixture-owner" in page.text
        assert "+1 ***-***-**23" in page.text and "202-555-0123" not in page.text
        assert not call.task.done() and not flow.telegram.reads
        assert (await browser.post(url, data=github)).status_code == 403
        assert (await call.client.call_tool("read_demo", call.args)).structuredContent[
            "status"
        ] == "pending"
        other = await call.client.call_tool("read_demo", {"operation_id": str(uuid4())})
        assert other.structuredContent["status"] == "busy"
        approval = dict(form(page), action="telegram")
        assert (await browser.post(url, data=approval)).status_code == 200
        assert (await browser.post(url, data=approval)).status_code == 410
        receipt = {**call.args, "status": "completed"}
        assert (await call.task).structuredContent == {**receipt, "message": "Synthetic message"}
        assert call.notifications == ([] if lost else [call.operation])
        retry = await call.client.call_tool("read_demo", call.args)
        assert retry.structuredContent == receipt
        assert flow.telegram.reads == [(ACCOUNT, CHAT)]
        assert flow.browser is flow.csrf is flow.state is flow.pkce is None
        assert demo.active is None
        for secret in secrets:
            assert secret not in caplog.text + str(retry) + str(call.task.result()) + url
            assert secret.encode() not in demo.path.read_bytes()
    restarted = Demo(demo.path, PORTS)
    async with create_connected_server_and_client_session(restarted.server) as client:
        assert (await client.call_tool("read_demo", call.args)).structuredContent == receipt


@pytest.mark.asyncio
async def test_browser_binding_and_attempt_limit(tmp_path):
    demo = Demo(tmp_path / "receipt", PORTS)
    async with waiting(demo) as call:
        page = await call.browser.get(call.url)
        valid = dict(form(page), action="github")
        async with httpx.AsyncClient(transport=httpx.MockTransport(demo.browser)) as other:
            assert (await other.post(call.url, data=valid)).status_code == 403
        for key in ("state", "csrf"):
            for value in (None, "wrong"):
                data = {**valid, key: value}
                if value is None:
                    del data[key]
                assert (await call.browser.post(call.url, data=data)).status_code == 403
        for _ in range(2):
            assert (await call.browser.post(call.url, data={})).status_code == 403
        assert (await call.task).structuredContent["status"] == "denied"
        assert demo.active is None


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "case,status",
    [
        ("owner", "denied"),
        ("pkce", "denied"),
        ("account", "denied"),
        ("cancel", "cancelled"),
        ("failure", "failed"),
    ],
)
async def test_no_read(tmp_path, case, status, caplog):
    demo = Demo(tmp_path / "receipt", PORTS)
    async with waiting(demo) as call:
        flow = demo.active
        if case == "owner":
            flow.github_id = 999
        if case == "pkce":
            flow.challenge = "wrong"
        if case == "account":
            flow.telegram.account = 999
        if case == "failure":
            flow.telegram.get_me = AsyncMock(side_effect=RuntimeError("PRIVATE_FIXTURE"))
        page = await call.browser.get(call.url)
        page = await call.browser.post(call.url, data=dict(form(page), action="github"))
        if case not in ("owner", "pkce"):
            action = "cancel" if case == "cancel" else "telegram"
            await call.browser.post(call.url, data=dict(form(page), action=action))
        result = await call.task
        assert result.structuredContent == {**call.args, "status": status}
        assert "PRIVATE_FIXTURE" not in caplog.text + str(result)
        assert not flow.telegram.reads and demo.active is None
        assert (await call.browser.get(call.url)).status_code == 410


@pytest.mark.asyncio
async def test_timeout_and_decline(tmp_path, monkeypatch):
    demo = Demo(tmp_path / "receipt", PORTS)
    async with waiting(demo, "decline") as call:
        assert (await call.task).structuredContent["status"] == "cancelled"
    monkeypatch.setattr("fixtures.owner_enrollment.TTL_SECONDS", 0.25)
    async with waiting(demo) as call:
        flow = demo.active
        flow.deadline = 0
        assert (await call.browser.get(call.url)).status_code == 410
        assert (await call.task).structuredContent["status"] == "expired"
        assert demo.active is None and not flow.telegram.reads


@pytest.mark.asyncio
async def test_unsupported_and_crash_recovery(tmp_path):
    path = tmp_path / "receipt"
    demo = Demo(path, PORTS)
    with pytest.raises(ValueError):
        Demo(path, range(0, 1))
    params = types.InitializeRequestParams(
        protocolVersion="2025-11-25",
        capabilities=types.ClientCapabilities(elicitation={}),
        clientInfo=types.Implementation(name="fixture", version="1"),
    )
    ctx = SimpleNamespace(session=SimpleNamespace(client_params=params))
    operation = uuid4()
    assert (await demo.read_demo(operation, ctx))["status"] == "unsupported"
    params.protocolVersion = "2026-07-28"
    params.capabilities.elicitation.url = types.UrlElicitationCapability()
    assert (await demo.read_demo(operation, ctx))["status"] == "unsupported"
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("INSERT INTO receipts VALUES (?, 'pending')", (str(operation),))
    restarted = Demo(path, PORTS)
    assert (await restarted.read_demo(operation, ctx))["status"] == "interrupted"
    assert restarted.active is None


@pytest.mark.asyncio
@pytest.mark.parametrize("cancel", [True, False])
async def test_mobile_browser(tmp_path, cancel):
    """Optional real browser, with all requests fulfilled in memory."""
    if not os.environ.get("TEST_CHROMIUM"):
        pytest.skip("Set TEST_CHROMIUM to run the optional Playwright check")
    from playwright import async_api as playwright

    demo = Demo(tmp_path / "receipt", PORTS)
    async with playwright.async_playwright() as pw:
        browser = await pw.chromium.launch(executable_path=os.environ.get("TEST_CHROMIUM"))
        try:
            context = await browser.new_context(
                viewport={"width": 390, "height": 844}, is_mobile=True, has_touch=True
            )
            page = await context.new_page()
            async with waiting(demo) as call:

                async def intercept(route):
                    req = route.request
                    if req.url != call.url:
                        return await route.abort()
                    response = await demo.browser(
                        httpx.Request(
                            req.method,
                            req.url,
                            headers=await req.all_headers(),
                            content=req.post_data_buffer or b"",
                        )
                    )
                    await route.fulfill(
                        status=response.status_code,
                        headers=dict(response.headers),
                        body=response.content,
                    )

                await context.route("**/*", intercept)
                await page.goto(call.url)
                await page.get_by_text("Simulate GitHub", exact=False).tap()
                await page.get_by_text("Simulate Telegram", exact=False).wait_for()
                # Switch away and return without opening a new enrollment.
                other = await context.new_page()
                await other.bring_to_front()
                await page.bring_to_front()
                assert await page.evaluate("document.body.scrollWidth <= innerWidth")
                assert not call.task.done()
                await page.get_by_text("Cancel" if cancel else "Simulate Telegram").tap()
                expected = "cancelled" if cancel else "completed"
                assert (await call.task).structuredContent["status"] == expected
        finally:
            await browser.close()
