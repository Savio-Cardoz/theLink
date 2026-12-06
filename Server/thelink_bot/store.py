"""SQLite persistence for chat-to-device registrations."""

from __future__ import annotations

import math
import secrets
import sqlite3
import threading
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterator

from .errors import NotRegistered, ValidationError
from .validation import normalize_device_id

_SCHEMA = """
CREATE TABLE IF NOT EXISTS registrations (
    chat_id    INTEGER PRIMARY KEY,
    device_id  TEXT NOT NULL,
    threshold  INTEGER NOT NULL DEFAULT 128,
    invert     INTEGER NOT NULL DEFAULT 0,
    volume     INTEGER NOT NULL DEFAULT 80,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS peer_links (
    owner_chat_id INTEGER NOT NULL,
    peer_chat_id  INTEGER NOT NULL,
    label         TEXT NOT NULL,
    created_at    TEXT NOT NULL,
    PRIMARY KEY (owner_chat_id, peer_chat_id),
    CHECK (owner_chat_id <> peer_chat_id)
);

CREATE TABLE IF NOT EXISTS pair_invites (
    code            TEXT PRIMARY KEY,
    inviter_chat_id INTEGER NOT NULL,
    inviter_label   TEXT NOT NULL DEFAULT '',
    created_at      TEXT NOT NULL,
    expires_at      TEXT NOT NULL,
    used_at         TEXT
)
"""

# Unambiguous alphabet: no 0/O/1/I.
_PAIR_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
_PAIR_CODE_LEN = 6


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


@dataclass(frozen=True)
class PeerLink:
    owner_chat_id: int
    peer_chat_id: int
    label: str
    created_at: str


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
            connection.executescript(_SCHEMA)
            connection.execute("BEGIN IMMEDIATE")
            # Upgrade databases created from the original peer schema in place.
            columns = {
                row["name"]
                for row in connection.execute("PRAGMA table_info(pair_invites)")
            }
            if "inviter_label" not in columns:
                connection.execute(
                    "ALTER TABLE pair_invites ADD COLUMN inviter_label TEXT NOT NULL DEFAULT ''"
                )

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
            connection.execute("BEGIN IMMEDIATE")
            self._revoke_invites(connection, chat_id)
            connection.execute(
                "DELETE FROM peer_links WHERE owner_chat_id = ? OR peer_chat_id = ?",
                (chat_id, chat_id),
            )
            connection.execute(
                "DELETE FROM pair_invites WHERE inviter_chat_id = ?", (chat_id,)
            )
            cursor = connection.execute(
                "DELETE FROM registrations WHERE chat_id = ?", (chat_id,)
            )
            removed = cursor.rowcount
        return removed > 0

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

    # -- peer links --------------------------------------------------------
    def get_by_device(self, device_id: str) -> list[Registration]:
        normalized = normalize_device_id(device_id)
        with self._lock, self._connection() as connection:
            rows = connection.execute(
                "SELECT * FROM registrations WHERE device_id = ? ORDER BY chat_id",
                (normalized,),
            ).fetchall()
        return [self._row(row) for row in rows]

    def create_invite(
        self, inviter_chat_id: int, ttl_s: float, *, label: str = "", max_peers: int = 1
    ) -> str:
        if not math.isfinite(ttl_s) or ttl_s <= 0:
            raise ValidationError("Invite lifetime must be positive and finite.")
        with self._lock, self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            if self._registration_from(connection, inviter_chat_id) is None:
                raise NotRegistered("Register a device before inviting another user.")
            if self._count_peers(connection, inviter_chat_id) >= max_peers:
                raise ValidationError("Peer limit reached. Unpair someone first.")
            now = datetime.now(timezone.utc)
            expires = now + timedelta(seconds=float(ttl_s))
            connection.execute(
                "DELETE FROM pair_invites WHERE inviter_chat_id = ? AND used_at IS NULL",
                (inviter_chat_id,),
            )
            code = self._new_code(connection)
            connection.execute(
                """
                INSERT INTO pair_invites
                    (code, inviter_chat_id, inviter_label, created_at, expires_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    code,
                    inviter_chat_id,
                    (label or "").strip()[:64],
                    now.isoformat(timespec="seconds"),
                    expires.isoformat(timespec="seconds"),
                ),
            )
        return code

    def redeem_invite(
        self,
        code: str,
        redeemer_chat_id: int,
        *,
        redeemer_label: str = "",
        max_peers: int = 1,
    ) -> tuple[Registration, Registration]:
        candidate = (code or "").strip().upper()
        with self._lock, self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            invite = connection.execute(
                "SELECT * FROM pair_invites WHERE code = ?", (candidate,)
            ).fetchone()
            if invite is None:
                raise ValidationError(
                    "That invite code is not valid. Ask for a new one."
                )
            if invite["used_at"]:
                raise ValidationError("That invite code was already used.")
            try:
                expires = datetime.fromisoformat(str(invite["expires_at"]))
                if expires.tzinfo is None:
                    raise ValueError("Missing timezone")
            except ValueError as exc:
                raise ValidationError("That invite code is not valid.") from exc
            if datetime.now(timezone.utc) >= expires:
                raise ValidationError(
                    "That invite code has expired. Ask for a new one."
                )

            inviter_chat_id = int(invite["inviter_chat_id"])
            if inviter_chat_id == redeemer_chat_id:
                raise ValidationError("You cannot pair with yourself.")
            inviter = self._registration_from(connection, inviter_chat_id)
            redeemer = self._registration_from(connection, redeemer_chat_id)
            if redeemer is None:
                raise NotRegistered("Register a device before pairing.")
            if inviter is None:
                raise ValidationError("The inviter no longer has a device registered.")

            already = self._is_peer_from(connection, redeemer_chat_id, inviter_chat_id)
            if already:
                connection.execute(
                    "UPDATE pair_invites SET used_at = ? WHERE code = ?",
                    (_utc_now(), candidate),
                )
                return inviter, redeemer

            if (
                self._count_peers(connection, inviter_chat_id) >= max_peers
                or self._count_peers(connection, redeemer_chat_id) >= max_peers
            ):
                raise ValidationError(
                    "You have reached the maximum number of linked users. "
                    "Unpair someone first."
                )

            inviter_label = str(invite["inviter_label"] or "").strip() or (
                inviter.device_id
            )
            new_redeemer_label = (redeemer_label or "").strip() or (redeemer.device_id)
            self._insert_pair(
                connection, inviter_chat_id, redeemer_chat_id, new_redeemer_label
            )
            self._insert_pair(
                connection, redeemer_chat_id, inviter_chat_id, inviter_label
            )
            connection.execute(
                "UPDATE pair_invites SET used_at = ? WHERE code = ?",
                (_utc_now(), candidate),
            )
            # Any other outstanding invite for either participant is now stale.
            connection.execute(
                "DELETE FROM pair_invites WHERE inviter_chat_id IN (?, ?) AND used_at IS NULL",
                (inviter_chat_id, redeemer_chat_id),
            )
        return inviter, redeemer

    def link_peers(
        self,
        a_chat_id: int,
        b_chat_id: int,
        *,
        max_peers: int = 1,
        a_label: str = "",
        b_label: str = "",
    ) -> tuple[Registration, Registration]:
        if a_chat_id == b_chat_id:
            raise ValidationError("You cannot pair a chat with itself.")
        with self._lock, self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            a = self._registration_from(connection, a_chat_id)
            b = self._registration_from(connection, b_chat_id)
            if a is None or b is None:
                raise NotRegistered(
                    "Both chats must be registered before they can be linked."
                )
            if self._is_peer_from(connection, a_chat_id, b_chat_id):
                return a, b
            if (
                self._count_peers(connection, a_chat_id) >= max_peers
                or self._count_peers(connection, b_chat_id) >= max_peers
            ):
                raise ValidationError("Peer limit reached for one of the chats.")
            self._insert_pair(
                connection, a_chat_id, b_chat_id, (b_label or b.device_id)
            )
            self._insert_pair(
                connection, b_chat_id, a_chat_id, (a_label or a.device_id)
            )
            connection.execute(
                "DELETE FROM pair_invites WHERE inviter_chat_id IN (?, ?) AND used_at IS NULL",
                (a_chat_id, b_chat_id),
            )
        return a, b

    def list_peers(self, chat_id: int) -> list[PeerLink]:
        with self._lock, self._connection() as connection:
            rows = connection.execute(
                """
                SELECT p.* FROM peer_links p
                JOIN peer_links r ON r.owner_chat_id = p.peer_chat_id
                                 AND r.peer_chat_id = p.owner_chat_id
                JOIN registrations t ON t.chat_id = p.peer_chat_id
                JOIN registrations o ON o.chat_id = p.owner_chat_id
                WHERE p.owner_chat_id = ? ORDER BY p.label
                """,
                (chat_id,),
            ).fetchall()
        return [
            PeerLink(
                owner_chat_id=int(row["owner_chat_id"]),
                peer_chat_id=int(row["peer_chat_id"]),
                label=str(row["label"]),
                created_at=str(row["created_at"]),
            )
            for row in rows
        ]

    def is_peer(self, owner_chat_id: int, peer_chat_id: int) -> bool:
        with self._lock, self._connection() as connection:
            return self._is_peer_from(connection, owner_chat_id, peer_chat_id)

    def remove_peer(self, owner_chat_id: int, peer_chat_id: int) -> bool:
        with self._lock, self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            cursor = connection.execute(
                """
                DELETE FROM peer_links
                WHERE (owner_chat_id = ? AND peer_chat_id = ?)
                   OR (owner_chat_id = ? AND peer_chat_id = ?)
                """,
                (owner_chat_id, peer_chat_id, peer_chat_id, owner_chat_id),
            )
            removed = cursor.rowcount
            if removed:
                connection.execute(
                    "DELETE FROM pair_invites WHERE inviter_chat_id IN (?, ?)",
                    (owner_chat_id, peer_chat_id),
                )
        return removed > 0

    # -- peer helpers ------------------------------------------------------
    @staticmethod
    def _revoke_invites(connection: sqlite3.Connection, chat_id: int) -> None:
        connection.execute(
            """DELETE FROM pair_invites WHERE inviter_chat_id = ? OR inviter_chat_id IN (
                SELECT peer_chat_id FROM peer_links WHERE owner_chat_id = ?
            )""",
            (chat_id, chat_id),
        )

    def _registration_from(
        self, connection: sqlite3.Connection, chat_id: int
    ) -> Registration | None:
        row = connection.execute(
            "SELECT * FROM registrations WHERE chat_id = ?", (chat_id,)
        ).fetchone()
        return self._row(row) if row else None

    def _is_peer_from(
        self,
        connection: sqlite3.Connection,
        owner_chat_id: int,
        peer_chat_id: int,
    ) -> bool:
        row = connection.execute(
            """SELECT 1 FROM peer_links p
               JOIN peer_links r ON r.owner_chat_id = p.peer_chat_id
                                AND r.peer_chat_id = p.owner_chat_id
               JOIN registrations o ON o.chat_id = p.owner_chat_id
               JOIN registrations t ON t.chat_id = p.peer_chat_id
               WHERE p.owner_chat_id = ? AND p.peer_chat_id = ?""",
            (owner_chat_id, peer_chat_id),
        ).fetchone()
        return row is not None

    def _count_peers(self, connection: sqlite3.Connection, chat_id: int) -> int:
        row = connection.execute(
            "SELECT COUNT(*) AS total FROM peer_links WHERE owner_chat_id = ?",
            (chat_id,),
        ).fetchone()
        return int(row["total"]) if row is not None else 0

    def _insert_pair(
        self,
        connection: sqlite3.Connection,
        owner_chat_id: int,
        peer_chat_id: int,
        label: str,
    ) -> None:
        connection.execute(
            """
            INSERT INTO peer_links (owner_chat_id, peer_chat_id, label, created_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(owner_chat_id, peer_chat_id) DO UPDATE SET
                label = excluded.label
            """,
            (
                owner_chat_id,
                peer_chat_id,
                (label or "").strip()[:64],
                datetime.now(timezone.utc).isoformat(),
            ),
        )

    @staticmethod
    def _new_code(connection: sqlite3.Connection) -> str:
        for _ in range(50):
            code = "".join(
                secrets.choice(_PAIR_ALPHABET) for _ in range(_PAIR_CODE_LEN)
            )
            exists = connection.execute(
                "SELECT 1 FROM pair_invites WHERE code = ?", (code,)
            ).fetchone()
            if exists is None:
                return code
        raise ValidationError("Could not create an invite code; try again.")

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
