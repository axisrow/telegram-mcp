import time
from unittest.mock import Mock

import pytest

from telegram_mcp.github_callback import Diagnostic, GitHubCallback, Provider

QUERY = "code=opaque%2B%2F%3D&state=bound"


@pytest.fixture
def provider():
    adapter = Mock(spec=Provider)
    adapter.exchange.return_value = "temporary-token"
    adapter.identity.return_value = (101, "checked-login")
    adapter.revoke.return_value = None
    return adapter


def callback(ttl=60):
    return GitHubCallback(
        owner_id=101,
        state="bound",
        cookie="browser",
        verifier="fixture-verifier",
        deadline=time.monotonic() + ttl,
    )


@pytest.mark.parametrize("extra", ["", "&login=untrusted&extension=x&empty=&other=123"])
def test_extensions_and_single_use(provider, extra):
    flow = callback()
    result = flow.finish(QUERY + extra, "browser", provider)
    assert result == Diagnostic("identity", "verified", "checked-login")
    assert flow.finish(QUERY, "browser", provider) == Diagnostic("callback", "replayed")
    provider.exchange.assert_called_once_with("opaque+/=", "fixture-verifier")
    provider.identity.assert_called_once_with("temporary-token")
    provider.revoke.assert_called_once_with("temporary-token")


@pytest.mark.parametrize(
    "query",
    [
        "",
        "state=bound",
        "code=value",
        "code=&state=bound",
        "code=x&state=",
        "code=x&state=wrong",
        QUERY + "&code=x",
        QUERY + "&%73tate=bound",
        QUERY + "&code=",
        QUERY + "&state=",
        QUERY + "&error=access_denied",
        QUERY + "&error=",
        "error=denied&state=bound",
        "code=a%00b&state=bound",
        QUERY + "%0d%0a",
        QUERY + "&extra=%7f",
        QUERY + "&extra=\n",
        QUERY + "%FF",
        "code=%zz&state=bound",
    ],
)
def test_rejected_before_exchange(provider, query):
    assert callback().finish(query, "browser", provider) == Diagnostic("callback", "denied")
    assert not provider.mock_calls


def test_binding_and_expiry(provider):
    flow = callback()
    for cookie in (None, "", "other"):
        assert flow.finish(QUERY, cookie, provider) == Diagnostic("callback", "denied")
    assert callback(-1).finish(QUERY, "browser", provider) == Diagnostic("callback", "expired")
    assert not provider.mock_calls


@pytest.mark.parametrize(
    "identity",
    [
        (999, "checked-login"),
        ("101", "checked-login"),
        (101.0, "checked-login"),
        (101, "unsafe\nlogin"),
        (101, "<script>"),
    ],
)
def test_only_verified_numeric_owner(provider, identity):
    provider.identity.return_value = identity
    assert callback().finish(QUERY, "browser", provider) == Diagnostic("identity", "denied")
    provider.revoke.assert_called_once_with("temporary-token")


@pytest.mark.parametrize("stage", ["exchange", "identity", "revoke"])
def test_provider_failure_is_redacted_and_final(provider, stage, caplog):
    getattr(provider, stage).side_effect = RuntimeError("private-provider-payload")
    flow = callback()
    result = flow.finish(QUERY, "browser", provider)
    assert result == Diagnostic(stage, "failed", "checked-login" if stage == "revoke" else None)
    assert "private-provider-payload" not in caplog.text
    assert flow.finish(QUERY, "browser", provider).outcome == "replayed"
    provider.exchange.assert_called_once()
    assert provider.revoke.call_count == (stage != "exchange")


def test_reentry_during_exchange(provider):
    flow = callback()

    def exchange(code, verifier):
        assert flow.finish(QUERY, "browser", provider).outcome == "replayed"
        return "temporary-token"

    provider.exchange.side_effect = exchange
    assert flow.finish(QUERY, "browser", provider).outcome == "verified"
    provider.exchange.assert_called_once()


def test_expiry_during_identity_check(provider, monkeypatch):
    clock = Mock(monotonic=Mock(side_effect=[10, 80]))
    monkeypatch.setattr("telegram_mcp.github_callback.time", clock)
    flow = GitHubCallback(
        owner_id=101,
        state="bound",
        cookie="browser",
        verifier="fixture-verifier",
        deadline=70,
    )
    assert flow.finish(QUERY, "browser", provider).outcome == "expired"
    provider.revoke.assert_called_once_with("temporary-token")
