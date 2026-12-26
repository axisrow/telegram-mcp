"""Single-use GitHub owner check. No HTTP transport, session activation or grants."""

import re
import time
from dataclasses import dataclass
from threading import Lock
from typing import Protocol
from urllib.parse import parse_qs


class Provider(Protocol):
    """Trusted adapter. Raise on failure, including unsuccessful revocation."""

    def exchange(self, code: str, verifier: str) -> str: ...
    def identity(self, token: str) -> tuple[int, str]: ...
    def revoke(self, token: str) -> None: ...


@dataclass(frozen=True)
class Diagnostic:
    stage: str
    outcome: str
    login: str | None = None


def _code(query: str, state: str) -> str | None:
    # RFC 6749 §4.1.2. Do not compare the whole key set or collapse duplicates.
    if re.search(r"%(?![0-9A-Fa-f]{2})", query):
        return None
    try:
        fields = parse_qs(query, keep_blank_values=True, errors="strict")
    except UnicodeError:
        return None
    for key, values in fields.items():
        if any(not value.isprintable() for value in (key, *values)):
            return None
    if "error" in fields or fields.get("state") != [state]:
        return None
    codes = fields.get("code", [])
    return codes[0] if len(codes) == 1 and codes[0].strip() else None


class GitHubCallback:
    """Bind one provider response to the initiating browser and monotonic deadline."""

    def __init__(self, *, owner_id: int, state: str, cookie: str, verifier: str, deadline: float):
        if type(owner_id) is not int or owner_id <= 0 or not all((state, cookie, verifier)):
            raise ValueError("Missing owner or browser binding")
        self._owner_id = owner_id
        self._binding = (state, cookie, verifier)
        self._deadline = deadline
        self._lock = Lock()

    def finish(self, query: str, cookie: str | None, provider: Provider) -> Diagnostic:
        with self._lock:
            if self._binding is None:
                return Diagnostic("callback", "replayed")
            state, expected, verifier = self._binding
            if cookie != expected:
                return Diagnostic("callback", "denied")
            # Consume before any provider call, including one that raises.
            self._binding = None
        if time.monotonic() >= self._deadline:
            return Diagnostic("callback", "expired")
        code = _code(query, state)
        if code is None:
            return Diagnostic("callback", "denied")
        return self._exchange(provider, code, verifier)

    def _exchange(self, provider: Provider, code: str, verifier: str) -> Diagnostic:
        try:
            token = provider.exchange(code, verifier)
            if not token:
                return Diagnostic("exchange", "failed")
        except Exception:
            return Diagnostic("exchange", "failed")

        result = Diagnostic("identity", "failed")
        try:
            try:
                result = self._verify(provider, token)
            finally:
                provider.revoke(token)
        except Exception:
            return Diagnostic("revoke", "failed", result.login)
        if time.monotonic() >= self._deadline:
            return Diagnostic("callback", "expired", result.login)
        return result

    def _verify(self, provider: Provider, token: str) -> Diagnostic:
        try:
            account, name = provider.identity(token)
        except Exception:
            return Diagnostic("identity", "failed")
        if type(account) is not int or account != self._owner_id:
            return Diagnostic("identity", "denied")
        if not isinstance(name, str) or not re.fullmatch(r"[a-zA-Z0-9-]{1,39}", name):
            return Diagnostic("identity", "denied")
        return Diagnostic("identity", "verified", name)
