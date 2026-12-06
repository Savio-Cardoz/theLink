"""SQLite persistence for chat-to-device registrations."""

from __future__ import annotations

import sqlite3
import threading
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

from .validation import normalize_device_id

_SCHEMA = """
CREATE TABLE IF NOT EXISTS registrations (
    chat_id    INTEGER PRIMARY KEY,
    device_id  TEXT NOT NULL,
    threshold  INTEGER NOT NULL DEFAULT 128,
    invert     INTEGER NOT NULL DEFAULT 0,
    volume     INTEGER NOT NULL DEFAULT 80,
    updated_at TEXT NOT NULL
)
"""


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass(frozen=True)
class Registration:
    chat_id: int
    device_id: str
    threshold: int
    invert: bool
    volume: int
    updated_at: str


class RegistrationStore:
    """One chat owns exactly one device; one device may feed many chats."""

    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        self._lock = threading.RLock()

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(str(self.path), timeout=5.0)
        connection.row_factory = sqlite3.Row
        try:
            with connection:
                yield connection
        finally:
            connection.close()

    def init(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._lock, self._connection() as connection:
            connection.execute(_SCHEMA)

    def get(self, chat_id: int) -> Registration | None:
        with self._lock, self._connection() as connection:
            row = connection.execute(
                "SELECT * FROM registrations WHERE chat_id = ?", (chat_id,)
            ).fetchone()
        return self._row(row) if row else None

    def register(self, chat_id: int, device_id: str) -> Registration:
        normalized = normalize_device_id(device_id)
        now = _utc_now()
        with self._lock, self._connection() as connection:
            connection.execute(
                """
                INSERT INTO registrations (chat_id, device_id, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(chat_id) DO UPDATE SET
                    device_id = excluded.device_id,
                    updated_at = excluded.updated_at
                """,
                (chat_id, normalized, now),
            )
        result = self.get(chat_id)
        assert result is not None
        return result

    def unregister(self, chat_id: int) -> bool:
        with self._lock, self._connection() as connection:
            cursor = connection.execute(
                "DELETE FROM registrations WHERE chat_id = ?", (chat_id,)
            )
        return cursor.rowcount > 0

    def update_settings(
        self,
        chat_id: int,
        *,
        threshold: int | None = None,
        invert: bool | None = None,
        volume: int | None = None,
    ) -> Registration | None:
        current = self.get(chat_id)
        if current is None:
            return None
        new_threshold = current.threshold if threshold is None else threshold
        new_invert = current.invert if invert is None else invert
        new_volume = current.volume if volume is None else volume
        with self._lock, self._connection() as connection:
            connection.execute(
                """
                UPDATE registrations
                SET threshold = ?, invert = ?, volume = ?, updated_at = ?
                WHERE chat_id = ?
                """,
                (
                    new_threshold,
                    1 if new_invert else 0,
                    new_volume,
                    _utc_now(),
                    chat_id,
                ),
            )
        return self.get(chat_id)

    @staticmethod
    def _row(row: sqlite3.Row) -> Registration:
        return Registration(
            chat_id=int(row["chat_id"]),
            device_id=str(row["device_id"]),
            threshold=int(row["threshold"]),
            invert=bool(row["invert"]),
            volume=int(row["volume"]),
            updated_at=str(row["updated_at"]),
        )
