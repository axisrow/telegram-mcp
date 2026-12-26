"""Telethon QR wait shared by the interactive CLI and offline example."""

from datetime import datetime, timezone


def _seconds_until_expiry(qr) -> float:
    """Seconds left before this QR token expires, with a small safety margin."""
    expires = qr.expires
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=timezone.utc)
    remaining = (expires - datetime.now(timezone.utc)).total_seconds()
    return max(1.0, remaining - 1.0)


def wait_for_scan(qr):
    return qr.wait(timeout=_seconds_until_expiry(qr))
