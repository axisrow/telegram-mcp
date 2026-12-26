"""Offline MCP subscription tests using Telethon's real entity lookup and request conversion."""

from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from telethon import errors, functions, types, utils
from telethon.client.users import UserMethods

from telegram_mcp import runtime
from telegram_mcp.tools import chats  # noqa: F401 - register the MCP tools

pytestmark = pytest.mark.asyncio
GROUP = types.Channel(
    id=1234567890,
    title="Book Club",
    username="bookclub",
    megagroup=True,
    photo=None,
    date=None,
    access_hash=987654321,
)
MARKED = utils.get_peer_id(GROUP)


class OfflineClient(UserMethods):
    def __init__(self):
        self.cache = {}
        self.session = SimpleNamespace(get_input_entity=self.lookup)
        self.get_dialogs = AsyncMock(return_value=[])
        self.get_participants = AsyncMock(return_value=SimpleNamespace(total=5))
        self.get_messages = AsyncMock(return_value=[])
        self.join = AsyncMock(
            return_value=types.messages.ChatInviteJoinResultOk(updates=types.UpdatesTooLong())
        )
        self.misses = []

    def lookup(self, key):
        if key not in self.cache:
            raise ValueError("cold cache")
        return self.cache[key]

    async def __call__(self, request):
        if isinstance(request, functions.contacts.ResolveUsernameRequest):
            assert request.username == GROUP.username
            self.cache[MARKED] = utils.get_input_peer(GROUP)
            return SimpleNamespace(peer=types.PeerChannel(GROUP.id), chats=[GROUP])
        if isinstance(request, functions.messages.GetPeerDialogsRequest):
            return SimpleNamespace(dialogs=[])
        if isinstance(request, functions.channels.GetChannelsRequest):
            (peer,) = request.id
            if not peer.access_hash:
                self.misses.append(peer.channel_id)
                raise errors.ChannelInvalidError(request)
            assert peer == utils.get_input_peer(GROUP)
            return SimpleNamespace(chats=[GROUP])
        assert isinstance(request, functions.channels.JoinChannelRequest)
        await request.resolve(self, utils)
        return await self.join(request.channel)


@pytest.fixture
def client(monkeypatch):
    cl = OfflineClient()
    monkeypatch.setattr(runtime, "clients", {"default": cl})
    monkeypatch.setattr(runtime, "ensure_connected", AsyncMock())
    return cl


@pytest.mark.parametrize("target", [MARKED, GROUP.username])
async def test_warm_target(client, javascript_client, target):
    data = await javascript_client("get_chat", chat_id=GROUP.username)
    assert (data.get("metadata") or data)["id"] == MARKED
    assert await javascript_client("subscribe_public_channel", channel=target) == (
        "Subscribed to Book Club."
    )
    client.join.assert_awaited_once_with(utils.get_input_channel(GROUP))
    client.get_dialogs.assert_not_called()


async def test_cold_id_without_dialog(client, javascript_client, caplog):
    reply = await javascript_client("subscribe_public_channel", channel=MARKED)
    client.get_dialogs.assert_awaited_once()
    assert client.misses == [GROUP.id, GROUP.id]
    client.join.assert_not_called()
    assert str(GROUP.id) not in reply + caplog.text
    assert "resolve" in reply and "username" in reply


async def test_cold_username(client, javascript_client):
    reply = await javascript_client("subscribe_public_channel", channel=GROUP.username)
    assert reply == "Subscribed to Book Club."
    client.join.assert_awaited_once_with(utils.get_input_channel(GROUP))


@pytest.mark.parametrize(
    "error, expected",
    [
        (errors.ChannelPrivateError(None), "private"),
        (errors.UserAlreadyParticipantError(None), "Already subscribed"),
        (errors.FloodWaitError(None, capture=77), "77 seconds"),
    ],
)
async def test_join_stops(client, javascript_client, error, expected):
    client.join.side_effect = error
    reply = await javascript_client("subscribe_public_channel", channel=GROUP.username)
    assert expected in reply
    client.join.assert_awaited_once()


async def test_no_confirmation(client, javascript_client):
    client.join.return_value = types.messages.ChatInviteJoinResultWebView(1, 2, [])
    reply = await javascript_client("subscribe_public_channel", channel=GROUP.username)
    assert "not confirmed" in reply
    client.join.assert_awaited_once()


@pytest.mark.parametrize("peer", [types.User(id=GROUP.id), GROUP])
async def test_wrong_peer(client, javascript_client, peer):
    client.get_entity = AsyncMock(return_value=peer)
    reply = await javascript_client("subscribe_public_channel", channel=MARKED - 1)
    assert "Cannot subscribe" in reply
    client.join.assert_not_called()


async def test_disallowed(client, javascript_client, monkeypatch):
    monkeypatch.setenv("TELEGRAM_ALLOWED_CHAT_IDS", "-1000000000123")
    reply = await javascript_client("subscribe_public_channel", channel=MARKED)
    assert "TELEGRAM_ALLOWED_CHAT_IDS" in reply
    client.join.assert_not_called()


async def test_cold_id_recovered_from_dialogs(client, javascript_client):
    def warm():
        client.cache[MARKED] = utils.get_input_peer(GROUP)
        return []

    client.get_dialogs.side_effect = warm
    reply = await javascript_client("subscribe_public_channel", channel=MARKED)
    assert reply == "Subscribed to Book Club."
    client.get_dialogs.assert_awaited_once()
    client.join.assert_awaited_once_with(utils.get_input_channel(GROUP))


async def test_resolution_flood_stops_before_join(client, javascript_client):
    client.get_entity = AsyncMock(side_effect=errors.FloodWaitError(None, capture=77))
    reply = await javascript_client("subscribe_public_channel", channel=MARKED)
    assert "77 seconds" in reply and "Do NOT retry" in reply
    client.get_entity.assert_awaited_once()
    client.get_dialogs.assert_not_called()
    client.join.assert_not_called()
