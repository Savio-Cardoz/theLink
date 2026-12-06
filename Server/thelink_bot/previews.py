"""In-memory pending image previews awaiting confirmation."""

from __future__ import annotations

import secrets
import time
from dataclasses import dataclass

from .commands.base import OutboundCommand


@dataclass(frozen=True)
class PendingPreview:
    token: str
    chat_id: int
    user_id: int
    target_chat_id: int
    device_id: str
    command: OutboundCommand
    expires_at: float


class PreviewStore:
    def __init__(self, ttl_s: float = 300.0, *, clock=time.monotonic) -> None:
        if ttl_s <= 0:
            raise ValueError("Preview TTL must be positive.")
        self.ttl_s = float(ttl_s)
        self._clock = clock
        self._items: dict[str, PendingPreview] = {}
        self._by_chat: dict[int, str] = {}

    def put(
        self,
        *,
        chat_id: int,
        user_id: int,
        target_chat_id: int | None = None,
        device_id: str,
        command: OutboundCommand,
    ) -> PendingPreview:
        self.sweep()
        old_token = self._by_chat.pop(chat_id, None)
        if old_token is not None:
            self._items.pop(old_token, None)
        token = self._new_token()
        pending = PendingPreview(
            token=token,
            chat_id=chat_id,
            user_id=user_id,
            target_chat_id=chat_id if target_chat_id is None else target_chat_id,
            device_id=device_id,
            command=command,
            expires_at=self._clock() + self.ttl_s,
        )
        self._items[token] = pending
        self._by_chat[chat_id] = token
        return pending

    def get(self, token: str) -> PendingPreview | None:
        self.sweep()
        return self._items.get(token)

    def pop(self, token: str, *, user_id: int | None = None) -> PendingPreview | None:
        self.sweep()
        pending = self._items.get(token)
        if pending is None:
            return None
        if user_id is not None and pending.user_id != user_id:
            return None
        self._items.pop(token, None)
        if self._by_chat.get(pending.chat_id) == token:
            self._by_chat.pop(pending.chat_id, None)
        return pending

    def drop_chat(self, chat_id: int) -> PendingPreview | None:
        token = self._by_chat.get(chat_id)
        if token is None:
            return None
        return self.pop(token)

    def sweep(self) -> int:
        now = self._clock()
        expired = [
            token for token, pending in self._items.items() if pending.expires_at <= now
        ]
        for token in expired:
            pending = self._items.pop(token)
            if self._by_chat.get(pending.chat_id) == token:
                self._by_chat.pop(pending.chat_id, None)
        return len(expired)

    def _new_token(self) -> str:
        while True:
            token = secrets.token_hex(6)
            if token not in self._items:
                return token

    def __len__(self) -> int:
        return len(self._items)
