"""Private staging and a separate, owner-controlled, single-dialog read boundary."""

import json
import os
import secrets
import stat
import tempfile
from contextlib import asynccontextmanager
from pathlib import Path

import phonenumbers
from telethon import TelegramClient, utils
from telethon.sessions import StringSession

from telegram_mcp.client_identity import client_identity_kwargs


def mask_phone(grouped: str) -> str:
    """Preserve international grouping and show only the first and last two digits."""
    digits = [i for i, char in enumerate(grouped) if char.isdigit()]
    if not grouped.startswith("+") or len(digits) < 4:
        raise ValueError("Invalid number")
    hidden = set(digits[1:-2])
    return "".join("*" if i in hidden else char for i, char in enumerate(grouped))


def masked_number(phone):
    number = phonenumbers.parse(phone, None)
    return mask_phone(
        phonenumbers.format_number(number, phonenumbers.PhoneNumberFormat.INTERNATIONAL)
    )


def client_factory(api_id, api_hash):
    def create(session=""):
        return TelegramClient(
            StringSession(session),
            api_id,
            api_hash,
            **client_identity_kwargs(),
            receive_updates=not session,  # only fresh QR enrollment needs updates
            flood_sleep_threshold=0,
            request_retries=1,  # permit Telethon to retry after a data-center migration
        )

    return create


def _check_private(path, kind):
    info = path.lstat()
    if not kind(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise PermissionError("Owner-only storage required")


class Staging:
    """One new file in a trusted owner-only directory outside server discovery."""

    def __init__(self, directory: Path):
        _check_private(directory, stat.S_ISDIR)
        self.path = directory / "pending.json"

    def save(self, client, owner_id, account_id, phone):
        receipt = dict(
            status="authorized_pending_scope",
            account_id=account_id,
            masked_phone=masked_number(phone),
            mcp_enabled=False,
        )
        session = StringSession.save(client.session)
        if not session:
            raise ValueError("No session")
        self._write(
            self.path,
            dict(
                session=session,
                owner_id=owner_id,
                receipt=receipt,
                binding=secrets.token_urlsafe(),
            ),
        )
        return receipt

    def quarantine(self, client):
        """Retain only the key needed for recovery, outside the read/approval path."""
        session = StringSession.save(client.session)
        if not session:
            raise ValueError("No recovery session")
        self._write(self.path.with_name("recovery.json"), {"session": session})

    def _write(self, path, record):
        _check_private(path.parent, stat.S_ISDIR)
        with tempfile.NamedTemporaryFile(mode="w", dir=path.parent) as f:
            json.dump(record, f)
            f.flush()
            os.fsync(f.fileno())
            os.link(f.name, path)  # atomic publication, never overwrite

    def _record(self, owner_id, account_id):
        if any(type(i) is not int or i <= 0 for i in (owner_id, account_id)):
            raise ValueError("Explicit owner and account required")
        _check_private(self.path.parent, stat.S_ISDIR)
        _check_private(self.path, stat.S_ISREG)
        record = json.loads(self.path.read_text())
        if record["owner_id"] != owner_id or record["receipt"]["account_id"] != account_id:
            raise PermissionError("Binding mismatch")
        return record

    def approve(self, *, owner_id, account_id, chat_id):
        """Separate trusted local operator action. Never expose as an MCP tool."""
        if type(chat_id) is not int or not chat_id:
            raise ValueError("One marked chat ID required")
        record = self._record(owner_id, account_id)
        self._write(
            self.path.with_name("scope.json"), dict(binding=record["binding"], chat_id=chat_id)
        )

    def _scope(self, binding):
        path = self.path.with_name("scope.json")
        _check_private(path.parent, stat.S_ISDIR)
        _check_private(path, stat.S_ISREG)
        scope = json.loads(path.read_text())
        chat = scope["chat_id"]
        if scope["binding"] != binding or type(chat) is not int or not chat:
            raise PermissionError("Invalid scope")
        return chat

    @asynccontextmanager
    async def open_read(self, create_client, *, owner_id, account_id):
        """Yield a fixed read with no tool-controlled account or peer parameters."""
        record = self._record(owner_id, account_id)
        approved_chat_id = self._scope(record["binding"])
        client = create_client(record["session"])
        try:
            await client.connect()
            me = await client.get_me()
            if not me or me.id != account_id or me.bot:
                raise PermissionError("Account mismatch")
            peer = await _exact_peer(client, approved_chat_id)

            active = True

            async def read_latest():
                if not active or self._scope(record["binding"]) != approved_chat_id:
                    raise PermissionError("Scope changed")
                messages = await client.get_messages(peer, limit=10)
                if self._scope(record["binding"]) != approved_chat_id:
                    raise PermissionError("Scope changed")
                return [m.message for m in messages if m.chat_id == approved_chat_id]

            yield read_latest
        finally:
            active = False
            await client.disconnect()


async def _exact_peer(client, marked_id):
    # A bare positive int in Telethon's cache can also match a group or channel.
    raw, peer_type = utils.resolve_id(marked_id)
    try:
        peer = await client.get_input_entity(peer_type(raw))
    except ValueError:
        # StringSession does not persist access hashes. Recover existing dialogs only.
        async for dialog in client.iter_dialogs():
            if dialog.id == marked_id:
                peer = dialog.input_entity
                break
        else:
            raise PermissionError("Dialog unavailable") from None
    if utils.get_peer_id(peer) != marked_id:
        raise PermissionError("Peer mismatch")
    return peer
