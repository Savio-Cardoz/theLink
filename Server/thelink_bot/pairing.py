"""Bound invite guessing per private chat without persisting user activity."""

from __future__ import annotations

import time
from collections import deque

from .errors import ValidationError


class PairAttemptLimiter:
    def __init__(self, limit: int = 5, window_s: float = 60, *, clock=time.monotonic):
        self.limit = limit
        self.window_s = window_s
        self._clock = clock
        self._attempts: dict[int, deque[float]] = {}

    def check(self, chat_id: int) -> None:
        now = self._clock()
        cutoff = now - self.window_s
        for owner, attempts in list(self._attempts.items()):
            while attempts and attempts[0] <= cutoff:
                attempts.popleft()
            if not attempts:
                del self._attempts[owner]
        attempts = self._attempts.setdefault(chat_id, deque())
        if len(attempts) >= self.limit:
            raise ValidationError(
                "Too many pairing attempts. Wait a minute and try again."
            )
        attempts.append(now)
