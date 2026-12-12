# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at http://mozilla.org/MPL/2.0/.
from __future__ import annotations

from unittest.mock import AsyncMock, Mock
import asyncio
import json

import pytest

from mautrix.crypto import OlmMachine, OutboundGroupSession
from mautrix.crypto.store import MemoryCryptoStore
from mautrix.errors import DecryptionError, SessionNotFound
from mautrix.types import (
    EncryptedEvent,
    EncryptedEventContent,
    EncryptedMegolmEventContent,
    EventID,
    EventType,
    RoomID,
    SessionID,
)

from . import SyncStream
from .encryption_manager import DecryptionDispatcher

ROOM = RoomID("!room:example.org")


@pytest.fixture
async def crypto() -> OlmMachine:
    client = Mock(mxid="@test:example.org", device_id="TEST")
    client.crypto = OlmMachine(client, MemoryCryptoStore("", "test"), Mock())
    await client.crypto.load()
    return client.crypto


async def test_late_session(crypto: OlmMachine) -> None:
    client = crypto.client
    assert isinstance(client, Mock)
    assert crypto.account is not None
    outbound = OutboundGroupSession(ROOM)
    outbound.shared = True
    key = outbound.session_key
    plaintext = json.dumps(
        {"room_id": ROOM, "type": "m.room.message", "content": {"msgtype": "m.text", "body": "hi"}}
    )
    session_id = SessionID(outbound.id)
    evt = EncryptedEvent(
        type=EventType.ROOM_ENCRYPTED,
        room_id=ROOM,
        event_id=EventID("$first"),
        sender=client.mxid,
        timestamp=1,
        content=EncryptedEventContent(
            EncryptedMegolmEventContent(
                ciphertext=outbound.encrypt(plaintext),
                session_id=session_id,
                device_id=client.device_id,
            )
        ),
    )
    setattr(evt, "source", SyncStream.TIMELINE)
    task = asyncio.create_task(DecryptionDispatcher(client).handle(evt))
    # The in-memory lookup completes synchronously; let the dispatcher reach the wait.
    await asyncio.sleep(0)
    assert session_id in crypto._inbound_session_waiters
    await crypto._create_group_session(
        crypto.account.identity_key,
        crypto.account.signing_key,
        ROOM,
        session_id,
        key,
        outbound.max_age,
        outbound.max_messages,
    )
    await asyncio.wait_for(task, timeout=1)
    dispatch = client.dispatch_event
    dispatch.assert_called_once()
    decrypted, source = dispatch.call_args.args
    assert (decrypted.event_id, decrypted.content.body, source) == (
        evt.event_id,
        "hi",
        SyncStream.TIMELINE,
    )


@pytest.mark.parametrize("error", [SessionNotFound(SessionID("missing")), DecryptionError("bad")])
async def test_decryption_failure(error: DecryptionError) -> None:
    client = Mock()
    evt = Mock(room_id=ROOM, event_id=EventID("$failed"))
    client.crypto.decrypt_megolm_event = AsyncMock(side_effect=error)
    client.crypto.wait_for_session = AsyncMock(return_value=False)
    await DecryptionDispatcher(client).handle(evt)
    if isinstance(error, SessionNotFound):
        client.crypto.wait_for_session.assert_awaited_once_with(ROOM, error.session_id, timeout=3)
    else:
        client.crypto.wait_for_session.assert_not_awaited()
    client.crypto.decrypt_megolm_event.assert_awaited_once_with(evt)
    client.dispatch_event.assert_not_called()
    client.crypto_log.warning.assert_called_once_with(f"Failed to decrypt $failed: {error}")


async def test_shared_session_wait(crypto: OlmMachine) -> None:
    session_id = SessionID("shared")
    other = asyncio.create_task(crypto.wait_for_session(ROOM, session_id))
    await asyncio.sleep(0)
    assert not await crypto.wait_for_session(ROOM, session_id, timeout=0)
    crypto._mark_session_received(session_id)
    assert await asyncio.wait_for(other, timeout=1)


async def test_expired_session_wait(crypto: OlmMachine) -> None:
    session_id = SessionID("missing")
    assert not await crypto.wait_for_session(ROOM, session_id, timeout=0)
    assert session_id not in crypto._inbound_session_waiters
