"""Async SQLite persistence for connections, access allowlist, Stars, messages, and web queries."""

from __future__ import annotations

from dataclasses import dataclass
import time
import urllib.parse as urlparse
from pathlib import Path
from typing import Any

import aiosqlite


@dataclass(frozen=True, slots=True)
class ConnectionRecord:
    """Stored Telegram Business connection metadata."""

    connection_id: str
    user_id: int
    user_chat_id: int
    is_enabled: bool
    can_reply: bool
    can_delete_all_messages: bool = False


@dataclass(frozen=True, slots=True)
class UserSettings:
    """Per-owner notification and saving preferences."""

    user_id: int
    notify_deleted: bool = True
    notify_edited: bool = True
    auto_save_protected: bool = True
    ignore_own_actions: bool = False


@dataclass(frozen=True, slots=True)
class MuteRecord:
    """Per-connection per-chat mute rule for incoming business messages."""

    business_connection_id: str
    chat_id: int
    owner_user_id: int
    expires_at: int | None = None
    created_at: int = 0


@dataclass(frozen=True, slots=True)
class AllowedUser:
    """User granted bot access manually or via Telegram Stars payment."""

    user_id: int
    username: str | None
    source: str
    stars_paid: int
    charge_id: str | None
    added_by: int | None
    granted_at: int
    expires_at: int | None = None


@dataclass(frozen=True, slots=True)
class AllowedUsername:
    """Pending username allowlist entry before user_id is known."""

    username: str
    added_by: int | None
    granted_at: int
    expires_at: int | None = None


@dataclass(frozen=True, slots=True)
class StoredMessage:
    """Persisted snapshot of a Telegram Business message."""

    business_connection_id: str
    chat_id: int
    message_id: int
    chat_title: str
    sender_id: int | None
    sender_name: str
    sender_username: str | None
    is_outgoing: bool
    media_type: str
    text: str | None
    file_id: str | None
    file_unique_id: str | None
    local_path: str | None
    has_protected_content: bool
    message_date: int
    edit_count: int = 0
    media_bytes: int = 0


def normalize_username(username: str | None) -> str | None:
    if not username:
        return None
    cleaned = username.strip().lstrip("@").lower()
    return cleaned or None


class Database:
    """SQLite database manager using WAL mode for safe concurrent async access."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self._conn: aiosqlite.Connection | None = None

    async def connect(self) -> None:
        """Open connection and ensure schema exists."""
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = await aiosqlite.connect(self.db_path)
        self._conn.row_factory = aiosqlite.Row
        await self._conn.execute("PRAGMA journal_mode=WAL;")
        await self._conn.execute("PRAGMA foreign_keys=ON;")
        await self._create_schema()

    async def close(self) -> None:
        """Close the database connection."""
        if self._conn is not None:
            await self._conn.close()
            self._conn = None

    @property
    def conn(self) -> aiosqlite.Connection:
        if self._conn is None:
            raise RuntimeError("Database is not connected")
        return self._conn

    async def _create_schema(self) -> None:
        await self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS business_connections (
                connection_id TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                user_chat_id INTEGER NOT NULL,
                is_enabled INTEGER NOT NULL,
                can_reply INTEGER NOT NULL DEFAULT 0,
                can_delete_all_messages INTEGER NOT NULL DEFAULT 0,
                updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
            );

            CREATE TABLE IF NOT EXISTS user_settings (
                user_id INTEGER PRIMARY KEY,
                notify_deleted INTEGER NOT NULL DEFAULT 1,
                notify_edited INTEGER NOT NULL DEFAULT 1,
                auto_save_protected INTEGER NOT NULL DEFAULT 1,
                ignore_own_actions INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS business_mutes (
                business_connection_id TEXT NOT NULL,
                chat_id INTEGER NOT NULL,
                owner_user_id INTEGER NOT NULL,
                expires_at INTEGER,
                created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
                PRIMARY KEY (business_connection_id, chat_id)
            );

            CREATE TABLE IF NOT EXISTS allowed_users (
                user_id INTEGER PRIMARY KEY,
                username TEXT,
                source TEXT NOT NULL,
                stars_paid INTEGER NOT NULL DEFAULT 0,
                charge_id TEXT,
                added_by INTEGER,
                granted_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
                expires_at INTEGER
            );

            CREATE TABLE IF NOT EXISTS allowed_usernames (
                username TEXT PRIMARY KEY,
                added_by INTEGER,
                granted_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
                expires_at INTEGER
            );

            CREATE TABLE IF NOT EXISTS messages (
                business_connection_id TEXT NOT NULL,
                chat_id INTEGER NOT NULL,
                message_id INTEGER NOT NULL,
                chat_title TEXT NOT NULL,
                sender_id INTEGER,
                sender_name TEXT NOT NULL,
                sender_username TEXT,
                is_outgoing INTEGER NOT NULL DEFAULT 0,
                media_type TEXT NOT NULL,
                text TEXT,
                file_id TEXT,
                file_unique_id TEXT,
                local_path TEXT,
                has_protected_content INTEGER NOT NULL DEFAULT 0,
                message_date INTEGER NOT NULL,
                edit_count INTEGER NOT NULL DEFAULT 0,
                deleted INTEGER NOT NULL DEFAULT 0,
                media_bytes INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (business_connection_id, chat_id, message_id)
            );

            CREATE TABLE IF NOT EXISTS user_storage (
                user_id INTEGER PRIMARY KEY,
                extra_bytes INTEGER NOT NULL DEFAULT 0,
                last_quota_warn_at INTEGER NOT NULL DEFAULT 0,
                retention_until INTEGER NOT NULL DEFAULT 0,
                last_retention_warn_at INTEGER NOT NULL DEFAULT 0,
                token_version INTEGER NOT NULL DEFAULT 1
            );

            CREATE TABLE IF NOT EXISTS payment_charges (
                charge_id TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                kind TEXT NOT NULL,
                stars_paid INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
            );

            CREATE TABLE IF NOT EXISTS storage_purchases (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                added_bytes INTEGER NOT NULL,
                stars_paid INTEGER NOT NULL DEFAULT 0,
                charge_id TEXT UNIQUE,
                source TEXT NOT NULL,
                kind TEXT NOT NULL DEFAULT 'gb',
                added_by INTEGER,
                purchased_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
            );

            CREATE TABLE IF NOT EXISTS message_edits (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                business_connection_id TEXT NOT NULL,
                chat_id INTEGER NOT NULL,
                message_id INTEGER NOT NULL,
                old_text TEXT,
                new_text TEXT,
                edited_at INTEGER NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_messages_chat
                ON messages (business_connection_id, chat_id, message_date);

            CREATE INDEX IF NOT EXISTS idx_edits_msg
                ON message_edits (business_connection_id, chat_id, message_id, edited_at);
            """
        )
        async with self.conn.execute("PRAGMA table_info(business_connections)") as cur:
            bc_cols = {row["name"] for row in await cur.fetchall()}
        if "can_delete_all_messages" not in bc_cols:
            await self.conn.execute(
                "ALTER TABLE business_connections ADD COLUMN can_delete_all_messages INTEGER NOT NULL DEFAULT 0"
            )

        async with self.conn.execute("PRAGMA table_info(allowed_users)") as cur:
            au_cols = {row["name"] for row in await cur.fetchall()}
        if "expires_at" not in au_cols:
            await self.conn.execute("ALTER TABLE allowed_users ADD COLUMN expires_at INTEGER")

        async with self.conn.execute("PRAGMA table_info(allowed_usernames)") as cur:
            anu_cols = {row["name"] for row in await cur.fetchall()}
        if "expires_at" not in anu_cols:
            await self.conn.execute("ALTER TABLE allowed_usernames ADD COLUMN expires_at INTEGER")

        async with self.conn.execute("PRAGMA table_info(messages)") as cur:
            cols = {row["name"] for row in await cur.fetchall()}
        if "media_bytes" not in cols:
            await self.conn.execute(
                "ALTER TABLE messages ADD COLUMN media_bytes INTEGER NOT NULL DEFAULT 0"
            )

        async with self.conn.execute("PRAGMA table_info(user_storage)") as cur:
            us_cols = {row["name"] for row in await cur.fetchall()}
        if "retention_until" not in us_cols:
            await self.conn.execute(
                "ALTER TABLE user_storage ADD COLUMN retention_until INTEGER NOT NULL DEFAULT 0"
            )
        if "last_retention_warn_at" not in us_cols:
            await self.conn.execute(
                "ALTER TABLE user_storage ADD COLUMN last_retention_warn_at INTEGER NOT NULL DEFAULT 0"
            )
        if "token_version" not in us_cols:
            await self.conn.execute(
                "ALTER TABLE user_storage ADD COLUMN token_version INTEGER NOT NULL DEFAULT 1"
            )

        async with self.conn.execute("PRAGMA table_info(storage_purchases)") as cur:
            sp_cols = {row["name"] for row in await cur.fetchall()}
        if "kind" not in sp_cols:
            await self.conn.execute(
                "ALTER TABLE storage_purchases ADD COLUMN kind TEXT NOT NULL DEFAULT 'gb'"
            )

        async with self.conn.execute(
            "SELECT business_connection_id, chat_id, message_id, local_path "
            "FROM messages WHERE local_path IS NOT NULL AND local_path != '' AND media_bytes = 0"
        ) as cur:
            to_backfill = await cur.fetchall()
        for r in to_backfill:
            p = Path(r["local_path"])
            if p.is_file():
                sz = p.stat().st_size
                await self.conn.execute(
                    "UPDATE messages SET media_bytes = ? WHERE business_connection_id = ? AND chat_id = ? AND message_id = ?",
                    (sz, r["business_connection_id"], r["chat_id"], r["message_id"]),
                )
            else:
                await self.conn.execute(
                    "UPDATE messages SET local_path = NULL, media_bytes = 0 WHERE business_connection_id = ? AND chat_id = ? AND message_id = ?",
                    (r["business_connection_id"], r["chat_id"], r["message_id"]),
                )

        await self.conn.commit()

    async def has_access(
        self,
        user_id: int,
        username: str | None,
        admin_ids: frozenset[int],
    ) -> bool:
        """Check whether user_id is admin, paid via Stars, or on active allowlist."""
        if user_id <= 0:
            return False
        if user_id in admin_ids:
            return True

        now = int(time.time())
        norm_uname = normalize_username(username)
        async with self.conn.execute(
            "SELECT user_id, username, expires_at FROM allowed_users WHERE user_id = ?",
            (user_id,),
        ) as cur:
            row = await cur.fetchone()
        if row is not None:
            expires_at = row["expires_at"]
            if expires_at is not None and int(expires_at) <= now:
                await self.revoke_user_id(user_id)
                return False
            if norm_uname and row["username"] != norm_uname:
                await self.conn.execute(
                    "UPDATE allowed_users SET username = ? WHERE user_id = ?",
                    (norm_uname, user_id),
                )
                await self.conn.commit()
            return True

        if norm_uname:
            async with self.conn.execute(
                "SELECT added_by, expires_at FROM allowed_usernames WHERE username = ?",
                (norm_uname,),
            ) as cur:
                pending = await cur.fetchone()
            if pending is not None:
                p_exp = pending["expires_at"]
                if p_exp is not None and int(p_exp) <= now:
                    await self.conn.execute(
                        "DELETE FROM allowed_usernames WHERE username = ?",
                        (norm_uname,),
                    )
                    await self.conn.commit()
                    return False
                await self.grant_user_access(
                    user_id=user_id,
                    username=norm_uname,
                    source="manual",
                    added_by=pending["added_by"],
                    expires_at=int(p_exp) if p_exp is not None else None,
                    set_expiry=True,
                )
                await self.conn.execute(
                    "DELETE FROM allowed_usernames WHERE username = ?",
                    (norm_uname,),
                )
                await self.conn.commit()
                return True

        return False

    async def get_token_version(self, user_id: int) -> int:
        """Return active web token version for user_id (bumped on /logout or /deny)."""
        async with self.conn.execute(
            "SELECT token_version FROM user_storage WHERE user_id = ?",
            (user_id,),
        ) as cur:
            row = await cur.fetchone()
        return int(row["token_version"] or 1) if row else 1

    async def bump_token_version(self, user_id: int) -> int:
        """Invalidate all previously issued web tokens for user_id."""
        await self.conn.execute(
            """
            INSERT INTO user_storage (user_id, token_version)
            VALUES (?, 2)
            ON CONFLICT(user_id) DO UPDATE SET
                token_version = user_storage.token_version + 1
            """,
            (user_id,),
        )
        await self.conn.commit()
        return await self.get_token_version(user_id)

    async def grant_user_access(
        self,
        user_id: int,
        username: str | None = None,
        source: str = "manual",
        stars_paid: int = 0,
        charge_id: str | None = None,
        added_by: int | None = None,
        expires_at: int | None = None,
        set_expiry: bool = False,
    ) -> bool:
        """Grant access to a numeric Telegram user_id; idempotent per charge_id."""
        if charge_id:
            async with self.conn.execute(
                "SELECT 1 FROM payment_charges WHERE charge_id = ?",
                (charge_id,),
            ) as cur:
                if await cur.fetchone() is not None:
                    return False
            await self.conn.execute(
                "INSERT INTO payment_charges (charge_id, user_id, kind, stars_paid) VALUES (?, ?, 'access', ?)",
                (charge_id, user_id, stars_paid),
            )

        norm_uname = normalize_username(username)
        exp_val = None if source == "stars" else expires_at
        should_set_exp = 1 if (set_expiry or source == "stars") else 0
        await self.conn.execute(
            """
            INSERT INTO allowed_users
                (user_id, username, source, stars_paid, charge_id, added_by, granted_at, expires_at)
            VALUES (?, ?, ?, ?, ?, ?, strftime('%s', 'now'), ?)
            ON CONFLICT(user_id) DO UPDATE SET
                username = COALESCE(excluded.username, allowed_users.username),
                source = CASE WHEN allowed_users.source = 'stars' THEN 'stars' ELSE excluded.source END,
                stars_paid = allowed_users.stars_paid + excluded.stars_paid,
                charge_id = COALESCE(excluded.charge_id, allowed_users.charge_id),
                added_by = COALESCE(excluded.added_by, allowed_users.added_by),
                expires_at = CASE WHEN ? = 1 THEN excluded.expires_at ELSE allowed_users.expires_at END
            """,
            (user_id, norm_uname, source, stars_paid, charge_id, added_by, exp_val, should_set_exp),
        )
        await self.conn.commit()
        return True

    async def grant_username_access(
        self,
        username: str,
        added_by: int | None = None,
        expires_at: int | None = None,
        set_expiry: bool = True,
    ) -> str:
        """Grant access by @username (updating expiry directly if user_id already exists)."""
        norm = normalize_username(username)
        if not norm:
            raise ValueError("Empty username")

        async with self.conn.execute(
            "SELECT user_id FROM allowed_users WHERE username = ?",
            (norm,),
        ) as cur:
            row = await cur.fetchone()
        if row is not None:
            if set_expiry:
                await self.conn.execute(
                    "UPDATE allowed_users SET expires_at = ? WHERE user_id = ?",
                    (expires_at, row["user_id"]),
                )
                await self.conn.commit()
            return norm

        await self.conn.execute(
            """
            INSERT INTO allowed_usernames (username, added_by, granted_at, expires_at)
            VALUES (?, ?, strftime('%s', 'now'), ?)
            ON CONFLICT(username) DO UPDATE SET
                added_by = excluded.added_by,
                granted_at = strftime('%s', 'now'),
                expires_at = CASE WHEN ? = 1 THEN excluded.expires_at ELSE allowed_usernames.expires_at END
            """,
            (norm, added_by, expires_at, int(set_expiry)),
        )
        await self.conn.commit()
        return norm

    async def get_allowed_entry(
        self, kind: str, target: int | str
    ) -> AllowedUser | AllowedUsername | None:
        """Fetch one allowed user by 'id' or pending username by 'name'."""
        if kind == "id":
            uid = int(target)
            async with self.conn.execute(
                "SELECT * FROM allowed_users WHERE user_id = ?",
                (uid,),
            ) as cur:
                r = await cur.fetchone()
            if r is None:
                return None
            return AllowedUser(
                user_id=r["user_id"],
                username=r["username"],
                source=r["source"],
                stars_paid=r["stars_paid"],
                charge_id=r["charge_id"],
                added_by=r["added_by"],
                granted_at=r["granted_at"],
                expires_at=int(r["expires_at"]) if r["expires_at"] is not None else None,
            )
        if kind == "name":
            norm = normalize_username(str(target))
            if not norm:
                return None
            async with self.conn.execute(
                "SELECT * FROM allowed_usernames WHERE username = ?",
                (norm,),
            ) as cur:
                r = await cur.fetchone()
            if r is None:
                return None
            return AllowedUsername(
                username=r["username"],
                added_by=r["added_by"],
                granted_at=r["granted_at"],
                expires_at=int(r["expires_at"]) if r["expires_at"] is not None else None,
            )
        return None

    async def update_access_expiry(
        self,
        kind: str,
        target: int | str,
        expires_at: int | None = None,
        extend_seconds: int | None = None,
    ) -> bool:
        """Set or extend access expiration for an allowed_users or allowed_usernames entry."""
        now = int(time.time())
        if kind == "id":
            uid = int(target)
            entry = await self.get_allowed_entry("id", uid)
            if not isinstance(entry, AllowedUser):
                return False
            if extend_seconds is not None:
                base = max(now, entry.expires_at) if entry.expires_at is not None else now
                new_exp: int | None = base + extend_seconds
            else:
                new_exp = expires_at
            await self.conn.execute(
                "UPDATE allowed_users SET expires_at = ? WHERE user_id = ?",
                (new_exp, uid),
            )
            await self.conn.commit()
            return True
        if kind == "name":
            norm = normalize_username(str(target))
            if not norm:
                return False
            entry = await self.get_allowed_entry("name", norm)
            if not isinstance(entry, AllowedUsername):
                return False
            if extend_seconds is not None:
                base = max(now, entry.expires_at) if entry.expires_at is not None else now
                new_exp = base + extend_seconds
            else:
                new_exp = expires_at
            await self.conn.execute(
                "UPDATE allowed_usernames SET expires_at = ? WHERE username = ?",
                (new_exp, norm),
            )
            await self.conn.commit()
            return True
        return False

    async def revoke_user_id(self, user_id: int) -> bool:
        cur = await self.conn.execute("DELETE FROM allowed_users WHERE user_id = ?", (user_id,))
        await self.conn.commit()
        if cur.rowcount > 0:
            await self.bump_token_version(user_id)
            return True
        return False

    async def revoke_username(self, username: str) -> bool:
        norm = normalize_username(username)
        if not norm:
            return False
        async with self.conn.execute(
            "SELECT user_id FROM allowed_users WHERE username = ?",
            (norm,),
        ) as ucur:
            revoked_ids = [int(r["user_id"]) for r in await ucur.fetchall()]
        cur1 = await self.conn.execute("DELETE FROM allowed_usernames WHERE username = ?", (norm,))
        cur2 = await self.conn.execute("DELETE FROM allowed_users WHERE username = ?", (norm,))
        await self.conn.commit()
        for uid in revoked_ids:
            await self.bump_token_version(uid)
        return (cur1.rowcount + cur2.rowcount) > 0

    async def list_allowed(self) -> tuple[list[AllowedUser], list[AllowedUsername]]:
        now = int(time.time())
        async with self.conn.execute(
            "SELECT user_id FROM allowed_users WHERE expires_at IS NOT NULL AND expires_at <= ?",
            (now,),
        ) as ecur:
            expired_uids = [int(r["user_id"]) for r in await ecur.fetchall()]
        for uid in expired_uids:
            await self.revoke_user_id(uid)
        await self.conn.execute(
            "DELETE FROM allowed_usernames WHERE expires_at IS NOT NULL AND expires_at <= ?",
            (now,),
        )
        await self.conn.commit()

        async with self.conn.execute(
            "SELECT * FROM allowed_users ORDER BY granted_at DESC"
        ) as cur:
            users_rows = await cur.fetchall()
        async with self.conn.execute(
            "SELECT * FROM allowed_usernames ORDER BY granted_at DESC"
        ) as cur:
            uname_rows = await cur.fetchall()

        users = [
            AllowedUser(
                user_id=r["user_id"],
                username=r["username"],
                source=r["source"],
                stars_paid=r["stars_paid"],
                charge_id=r["charge_id"],
                added_by=r["added_by"],
                granted_at=r["granted_at"],
                expires_at=int(r["expires_at"]) if r["expires_at"] is not None else None,
            )
            for r in users_rows
        ]
        unames = [
            AllowedUsername(
                username=r["username"],
                added_by=r["added_by"],
                granted_at=r["granted_at"],
                expires_at=int(r["expires_at"]) if r["expires_at"] is not None else None,
            )
            for r in uname_rows
        ]
        return users, unames

    async def get_stars_revenue(self) -> tuple[int, int]:
        async with self.conn.execute(
            "SELECT COUNT(*) AS buyers, COALESCE(SUM(stars_paid), 0) AS total FROM allowed_users WHERE stars_paid > 0"
        ) as cur:
            row = await cur.fetchone()
        if row is None:
            return 0, 0
        return int(row["buyers"] or 0), int(row["total"] or 0)

    async def get_storage_revenue(self) -> tuple[int, int]:
        async with self.conn.execute(
            "SELECT COUNT(*) AS purchases, COALESCE(SUM(stars_paid), 0) AS total FROM storage_purchases WHERE stars_paid > 0"
        ) as cur:
            row = await cur.fetchone()
        if row is None:
            return 0, 0
        return int(row["purchases"] or 0), int(row["total"] or 0)

    async def upsert_connection(
        self,
        connection_id: str,
        user_id: int,
        user_chat_id: int,
        is_enabled: bool,
        can_reply: bool,
        can_delete_all_messages: bool = False,
    ) -> None:
        """Insert or update a Telegram Business connection and ensure default settings."""
        await self.conn.execute(
            """
            INSERT INTO business_connections
                (connection_id, user_id, user_chat_id, is_enabled, can_reply, can_delete_all_messages, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, strftime('%s', 'now'))
            ON CONFLICT(connection_id) DO UPDATE SET
                user_id = excluded.user_id,
                user_chat_id = excluded.user_chat_id,
                is_enabled = excluded.is_enabled,
                can_reply = excluded.can_reply,
                can_delete_all_messages = excluded.can_delete_all_messages,
                updated_at = strftime('%s', 'now')
            """,
            (
                connection_id,
                user_id,
                user_chat_id,
                int(is_enabled),
                int(can_reply),
                int(can_delete_all_messages),
            ),
        )
        await self.conn.execute(
            "INSERT OR IGNORE INTO user_settings (user_id) VALUES (?)",
            (user_id,),
        )
        await self.conn.commit()

    async def get_connection(self, connection_id: str) -> ConnectionRecord | None:
        async with self.conn.execute(
            "SELECT * FROM business_connections WHERE connection_id = ?",
            (connection_id,),
        ) as cur:
            row = await cur.fetchone()
        if row is None:
            return None
        return ConnectionRecord(
            connection_id=row["connection_id"],
            user_id=row["user_id"],
            user_chat_id=row["user_chat_id"],
            is_enabled=bool(row["is_enabled"]),
            can_reply=bool(row["can_reply"]),
            can_delete_all_messages=bool(row["can_delete_all_messages"]),
        )

    async def get_user_connections(self, user_id: int) -> list[ConnectionRecord]:
        async with self.conn.execute(
            "SELECT * FROM business_connections WHERE user_id = ? ORDER BY updated_at DESC",
            (user_id,),
        ) as cur:
            rows = await cur.fetchall()
        return [
            ConnectionRecord(
                connection_id=r["connection_id"],
                user_id=r["user_id"],
                user_chat_id=r["user_chat_id"],
                is_enabled=bool(r["is_enabled"]),
                can_reply=bool(r["can_reply"]),
                can_delete_all_messages=bool(r["can_delete_all_messages"]),
            )
            for r in rows
        ]

    async def get_settings(self, user_id: int) -> UserSettings:
        await self.conn.execute(
            "INSERT OR IGNORE INTO user_settings (user_id) VALUES (?)",
            (user_id,),
        )
        await self.conn.commit()
        async with self.conn.execute(
            "SELECT * FROM user_settings WHERE user_id = ?",
            (user_id,),
        ) as cur:
            row = await cur.fetchone()
        assert row is not None
        return UserSettings(
            user_id=row["user_id"],
            notify_deleted=bool(row["notify_deleted"]),
            notify_edited=bool(row["notify_edited"]),
            auto_save_protected=bool(row["auto_save_protected"]),
            ignore_own_actions=bool(row["ignore_own_actions"]),
        )

    async def toggle_setting(self, user_id: int, field: str) -> UserSettings:
        """Toggle one boolean column in user_settings safely via allowlist."""
        allowed = {
            "notify_deleted",
            "notify_edited",
            "auto_save_protected",
            "ignore_own_actions",
        }
        if field not in allowed:
            raise ValueError(f"Unsupported setting field: {field}")
        await self.get_settings(user_id)
        await self.conn.execute(
            f"UPDATE user_settings SET {field} = 1 - {field} WHERE user_id = ?",
            (user_id,),
        )
        await self.conn.commit()
        return await self.get_settings(user_id)

    async def set_mute(
        self,
        connection_id: str,
        chat_id: int,
        owner_user_id: int,
        expires_at: int | None = None,
    ) -> MuteRecord:
        """Create or update a per-chat mute rule under a business connection."""
        now = int(time.time())
        await self.conn.execute(
            "DELETE FROM business_mutes WHERE owner_user_id = ? AND chat_id = ? AND business_connection_id != ?",
            (owner_user_id, chat_id, connection_id),
        )
        await self.conn.execute(
            """
            INSERT INTO business_mutes
                (business_connection_id, chat_id, owner_user_id, expires_at, created_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(business_connection_id, chat_id) DO UPDATE SET
                owner_user_id = excluded.owner_user_id,
                expires_at = excluded.expires_at,
                created_at = excluded.created_at
            """,
            (connection_id, chat_id, owner_user_id, expires_at, now),
        )
        await self.conn.commit()
        return MuteRecord(
            business_connection_id=connection_id,
            chat_id=chat_id,
            owner_user_id=owner_user_id,
            expires_at=expires_at,
            created_at=now,
        )

    async def clear_mute(
        self,
        connection_id: str,
        chat_id: int,
        owner_user_id: int | None = None,
    ) -> bool:
        """Remove a mute rule and return True if one existed."""
        if owner_user_id is not None:
            cur = await self.conn.execute(
                "DELETE FROM business_mutes WHERE (business_connection_id = ? OR owner_user_id = ?) AND chat_id = ?",
                (connection_id, owner_user_id, chat_id),
            )
        else:
            cur = await self.conn.execute(
                "DELETE FROM business_mutes WHERE business_connection_id = ? AND chat_id = ?",
                (connection_id, chat_id),
            )
        await self.conn.commit()
        return cur.rowcount > 0

    async def get_active_mute(
        self,
        connection_id: str,
        chat_id: int,
        now_ts: int | None = None,
        owner_user_id: int | None = None,
    ) -> MuteRecord | None:
        """Return active mute rule for chat_id, purging expired entries automatically."""
        now = int(time.time()) if now_ts is None else now_ts
        async with self.conn.execute(
            "SELECT * FROM business_mutes WHERE business_connection_id = ? AND chat_id = ?",
            (connection_id, chat_id),
        ) as cur:
            row = await cur.fetchone()
        if row is None and owner_user_id is not None:
            async with self.conn.execute(
                "SELECT * FROM business_mutes WHERE owner_user_id = ? AND chat_id = ? ORDER BY created_at DESC LIMIT 1",
                (owner_user_id, chat_id),
            ) as cur:
                row = await cur.fetchone()
        if row is None:
            return None
        expires_at = row["expires_at"]
        if expires_at is not None and int(expires_at) <= now:
            await self.clear_mute(row["business_connection_id"], chat_id, owner_user_id=owner_user_id)
            return None
        return MuteRecord(
            business_connection_id=row["business_connection_id"],
            chat_id=row["chat_id"],
            owner_user_id=row["owner_user_id"],
            expires_at=int(expires_at) if expires_at is not None else None,
            created_at=int(row["created_at"]),
        )

    async def save_message(self, msg: StoredMessage) -> None:
        """Persist a new business message snapshot."""
        await self.conn.execute(
            """
            INSERT INTO messages (
                business_connection_id, chat_id, message_id, chat_title,
                sender_id, sender_name, sender_username, is_outgoing,
                media_type, text, file_id, file_unique_id, local_path,
                has_protected_content, message_date, edit_count, deleted, media_bytes
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
            ON CONFLICT(business_connection_id, chat_id, message_id) DO UPDATE SET
                text = COALESCE(excluded.text, messages.text),
                file_id = COALESCE(excluded.file_id, messages.file_id),
                local_path = COALESCE(excluded.local_path, messages.local_path),
                media_bytes = CASE WHEN excluded.media_bytes > 0 THEN excluded.media_bytes ELSE messages.media_bytes END
            """,
            (
                msg.business_connection_id,
                msg.chat_id,
                msg.message_id,
                msg.chat_title,
                msg.sender_id,
                msg.sender_name,
                msg.sender_username,
                int(msg.is_outgoing),
                msg.media_type,
                msg.text,
                msg.file_id,
                msg.file_unique_id,
                msg.local_path,
                int(msg.has_protected_content),
                msg.message_date,
                msg.edit_count,
                msg.media_bytes,
            ),
        )
        await self.conn.commit()

    async def update_message_cloud_backup(
        self,
        connection_id: str,
        chat_id: int,
        message_id: int,
        cloud_file_id: str | None,
        clear_local_path: bool = True,
    ) -> None:
        """Save Telegram-cloud file_id from forwarded bot-chat copy and clear local disk cache."""
        if clear_local_path:
            await self.conn.execute(
                """
                UPDATE messages
                SET file_id = COALESCE(?, file_id),
                    local_path = NULL,
                    media_bytes = 0
                WHERE business_connection_id = ? AND chat_id = ? AND message_id = ?
                """,
                (cloud_file_id, connection_id, chat_id, message_id),
            )
        else:
            await self.conn.execute(
                """
                UPDATE messages
                SET file_id = COALESCE(?, file_id)
                WHERE business_connection_id = ? AND chat_id = ? AND message_id = ?
                """,
                (cloud_file_id, connection_id, chat_id, message_id),
            )
        await self.conn.commit()

    async def get_message(
        self, connection_id: str, chat_id: int, message_id: int
    ) -> StoredMessage | None:
        async with self.conn.execute(
            """
            SELECT * FROM messages
            WHERE business_connection_id = ? AND chat_id = ? AND message_id = ?
            """,
            (connection_id, chat_id, message_id),
        ) as cur:
            row = await cur.fetchone()
        if row is None:
            return None
        return self._row_to_message(row)

    async def record_edit(
        self,
        connection_id: str,
        chat_id: int,
        message_id: int,
        new_text: str | None,
        edited_at: int,
    ) -> str | None:
        """Update stored text, log edit history, and return previous text."""
        existing = await self.get_message(connection_id, chat_id, message_id)
        old_text = existing.text if existing else None

        await self.conn.execute(
            """
            INSERT INTO message_edits
                (business_connection_id, chat_id, message_id, old_text, new_text, edited_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (connection_id, chat_id, message_id, old_text, new_text, edited_at),
        )
        await self.conn.execute(
            """
            UPDATE messages
            SET text = ?, edit_count = edit_count + 1
            WHERE business_connection_id = ? AND chat_id = ? AND message_id = ?
            """,
            (new_text, connection_id, chat_id, message_id),
        )
        await self.conn.commit()
        return old_text

    async def mark_deleted(
        self, connection_id: str, chat_id: int, message_ids: list[int]
    ) -> list[StoredMessage]:
        """Mark messages as deleted and return all previously saved records."""
        if not message_ids:
            return []
        placeholders = ",".join("?" for _ in message_ids)
        params: list[Any] = [connection_id, chat_id, *message_ids]
        async with self.conn.execute(
            f"""
            SELECT * FROM messages
            WHERE business_connection_id = ? AND chat_id = ? AND message_id IN ({placeholders})
            ORDER BY message_id ASC
            """,
            params,
        ) as cur:
            rows = await cur.fetchall()

        await self.conn.execute(
            f"""
            UPDATE messages
            SET deleted = 1
            WHERE business_connection_id = ? AND chat_id = ? AND message_id IN ({placeholders})
            """,
            params,
        )
        await self.conn.commit()
        return [self._row_to_message(r) for r in rows]

    async def get_stats(self, user_id: int, chat_id: int | None = None) -> dict[str, int]:
        """Return aggregate message/edit/deletion counts for an owner (or one chat)."""
        conns = await self.get_user_connections(user_id)
        if not conns:
            return {"total": 0, "deleted": 0, "edited": 0, "media": 0, "chats": 0}

        conn_ids = [c.connection_id for c in conns]
        placeholders = ",".join("?" for _ in conn_ids)
        params: list[Any] = [*conn_ids]
        chat_filter = ""
        if chat_id is not None:
            chat_filter = " AND chat_id = ?"
            params.append(chat_id)

        async with self.conn.execute(
            f"""
            SELECT
                COUNT(*) AS total,
                SUM(CASE WHEN deleted = 1 THEN 1 ELSE 0 END) AS deleted_cnt,
                SUM(CASE WHEN edit_count > 0 THEN 1 ELSE 0 END) AS edited_cnt,
                SUM(CASE WHEN media_type != 'text' THEN 1 ELSE 0 END) AS media_cnt,
                COUNT(DISTINCT chat_id) AS chats_cnt
            FROM messages
            WHERE business_connection_id IN ({placeholders}){chat_filter}
            """,
            params,
        ) as cur:
            row = await cur.fetchone()
        return {
            "total": (row["total"] or 0) if row else 0,
            "deleted": (row["deleted_cnt"] or 0) if row else 0,
            "edited": (row["edited_cnt"] or 0) if row else 0,
            "media": (row["media_cnt"] or 0) if row else 0,
            "chats": (row["chats_cnt"] or 0) if row else 0,
        }

    # --- Per-user storage quota & Stars expansion ---

    async def get_storage_status(
        self,
        user_id: int,
        base_bytes: int,
        is_unlimited: bool = False,
        retention_days: int = 45,
        retention_month_days: int = 30,
        retention_max_months: int = 2,
        is_retention_unlimited: bool = False,
    ) -> dict[str, Any]:
        """Return user's current media usage, quota, retention pass, and breakdown."""
        now = int(time.time())
        async with self.conn.execute(
            "SELECT extra_bytes, retention_until FROM user_storage WHERE user_id = ?",
            (user_id,),
        ) as cur:
            row = await cur.fetchone()
        extra_bytes = int(row["extra_bytes"] or 0) if row else 0
        retention_until = int(row["retention_until"] or 0) if row else 0

        async with self.conn.execute(
            """
            SELECT
                COALESCE(SUM(CASE WHEN m.local_path IS NOT NULL AND m.local_path != '' THEN m.media_bytes ELSE 0 END), 0) AS used_bytes,
                COALESCE(SUM(CASE WHEN m.local_path IS NOT NULL AND m.local_path != '' AND m.deleted = 0 AND m.has_protected_content = 0 THEN m.media_bytes ELSE 0 END), 0) AS normal_bytes,
                COALESCE(SUM(CASE WHEN m.local_path IS NOT NULL AND m.local_path != '' AND (m.deleted = 1 OR m.has_protected_content = 1) THEN m.media_bytes ELSE 0 END), 0) AS important_bytes,
                COALESCE(SUM(CASE WHEN m.local_path IS NOT NULL AND m.local_path != '' THEN 1 ELSE 0 END), 0) AS files_count,
                COALESCE(MIN(m.message_date), 0) AS oldest_date
            FROM messages m
            JOIN business_connections bc
              ON bc.connection_id = m.business_connection_id
            WHERE bc.user_id = ?
            """,
            (user_id,),
        ) as cur:
            u_row = await cur.fetchone()

        used_bytes = int(u_row["used_bytes"] or 0) if u_row else 0
        normal_bytes = int(u_row["normal_bytes"] or 0) if u_row else 0
        important_bytes = int(u_row["important_bytes"] or 0) if u_row else 0
        files_count = int(u_row["files_count"] or 0) if u_row else 0
        oldest_message_date = int(u_row["oldest_date"] or 0) if u_row else 0

        quota_bytes = 0 if is_unlimited else max(0, base_bytes + extra_bytes)
        remaining_bytes = 0 if is_unlimited else max(0, quota_bytes - used_bytes)
        percent = 0.0 if (is_unlimited or quota_bytes <= 0) else min(100.0, round(used_bytes * 100.0 / quota_bytes, 1))
        retention_active = retention_until > now
        rem_retention_sec = max(0, retention_until - now)
        max_buyable_before_sec = max(0, (retention_max_months - 1) * retention_month_days * 86400)
        can_extend_retention = (not is_retention_unlimited) and (rem_retention_sec <= max_buyable_before_sec)

        expiring_soon_count = 0
        if (not is_retention_unlimited) and (not retention_active) and retention_days > 0:
            soon_cutoff = now - max(0, retention_days - 7) * 86400
            async with self.conn.execute(
                """
                SELECT COUNT(*) AS cnt
                FROM messages m
                JOIN business_connections bc ON bc.connection_id = m.business_connection_id
                WHERE bc.user_id = ? AND m.message_date < ?
                """,
                (user_id, soon_cutoff),
            ) as ecur:
                erow = await ecur.fetchone()
                expiring_soon_count = int(erow["cnt"] or 0) if erow else 0

        return {
            "user_id": user_id,
            "used_bytes": used_bytes,
            "normal_bytes": normal_bytes,
            "important_bytes": important_bytes,
            "files_count": files_count,
            "base_bytes": base_bytes,
            "extra_bytes": extra_bytes,
            "quota_bytes": quota_bytes,
            "remaining_bytes": remaining_bytes,
            "percent": percent,
            "is_unlimited": is_unlimited,
            "retention_days": retention_days,
            "retention_until": retention_until,
            "retention_active": retention_active,
            "is_retention_unlimited": is_retention_unlimited,
            "can_extend_retention": can_extend_retention,
            "expiring_soon_count": expiring_soon_count,
            "oldest_message_date": oldest_message_date,
        }

    async def extend_retention(
        self,
        user_id: int,
        add_days: int = 30,
        max_days: int = 60,
        stars_paid: int = 0,
        charge_id: str | None = None,
        source: str = "stars",
        added_by: int | None = None,
        enforce_max_cap: bool = True,
    ) -> int | None:
        """Extend user's auto-cleanup exemption window; returns new retention_until or None if rejected/duplicate."""
        if add_days <= 0:
            return None
        if charge_id:
            async with self.conn.execute(
                "SELECT 1 FROM storage_purchases WHERE charge_id = ?",
                (charge_id,),
            ) as cur:
                if await cur.fetchone() is not None:
                    return None

        now = int(time.time())
        async with self.conn.execute(
            "SELECT retention_until FROM user_storage WHERE user_id = ?",
            (user_id,),
        ) as cur:
            row = await cur.fetchone()
        current_until = int(row["retention_until"] or 0) if row else 0
        rem_sec = max(0, current_until - now)

        if enforce_max_cap and rem_sec > max(0, (max_days - add_days) * 86400):
            return None

        base_start = max(now, current_until)
        new_until = base_start + add_days * 86400
        if enforce_max_cap:
            new_until = min(now + max_days * 86400, new_until)

        await self.conn.execute(
            """
            INSERT INTO user_storage (user_id, extra_bytes, last_quota_warn_at, retention_until, last_retention_warn_at)
            VALUES (?, 0, 0, ?, 0)
            ON CONFLICT(user_id) DO UPDATE SET
                retention_until = excluded.retention_until,
                last_retention_warn_at = 0
            """,
            (user_id, new_until),
        )
        await self.conn.execute(
            """
            INSERT INTO storage_purchases (user_id, added_bytes, stars_paid, charge_id, source, kind, added_by)
            VALUES (?, 0, ?, ?, ?, 'retention', ?)
            """,
            (user_id, stars_paid, charge_id, source, added_by),
        )
        await self.conn.commit()
        return new_until

    async def purge_expired_messages(
        self,
        retention_days: int = 45,
        exempt_user_ids: frozenset[int] = frozenset(),
        media_dir: Path | None = None,
    ) -> tuple[int, int, int]:
        """Delete messages, edit history, and media older than retention_days unless exempt/extended."""
        if retention_days <= 0:
            return 0, 0, 0
        now = int(time.time())
        cutoff = now - retention_days * 86400

        where_parts = [
            "m.message_date < ?",
            "COALESCE(us.retention_until, 0) <= ?",
        ]
        params: list[Any] = [cutoff, now]
        if exempt_user_ids:
            placeholders = ",".join("?" for _ in exempt_user_ids)
            where_parts.append(f"bc.user_id NOT IN ({placeholders})")
            params.extend(sorted(exempt_user_ids))

        where_sql = " AND ".join(where_parts)
        async with self.conn.execute(
            f"""
            SELECT
                m.business_connection_id,
                m.chat_id,
                m.message_id,
                m.local_path,
                m.media_bytes
            FROM messages m
            JOIN business_connections bc
              ON bc.connection_id = m.business_connection_id
            LEFT JOIN user_storage us
              ON us.user_id = bc.user_id
            WHERE {where_sql}
            """,
            params,
        ) as cur:
            rows = await cur.fetchall()

        if not rows:
            return 0, 0, 0

        deleted_msgs = 0
        deleted_files = 0
        freed_bytes = 0
        for r in rows:
            lp = r["local_path"]
            sz = int(r["media_bytes"] or 0)
            if lp:
                if sz <= 0 and Path(lp).is_file():
                    sz = Path(lp).stat().st_size
                if self._safe_unlink(lp, media_dir):
                    deleted_files += 1
                freed_bytes += sz

            await self.conn.execute(
                "DELETE FROM message_edits WHERE business_connection_id = ? AND chat_id = ? AND message_id = ?",
                (r["business_connection_id"], r["chat_id"], r["message_id"]),
            )
            await self.conn.execute(
                "DELETE FROM messages WHERE business_connection_id = ? AND chat_id = ? AND message_id = ?",
                (r["business_connection_id"], r["chat_id"], r["message_id"]),
            )
            deleted_msgs += 1

        await self.conn.commit()
        return deleted_msgs, deleted_files, freed_bytes

    async def list_expiring_retention_passes(
        self,
        within_sec: int = 3 * 86400,
    ) -> list[dict[str, Any]]:
        """Return users whose paid retention window ends within within_sec and haven't been warned."""
        now = int(time.time())
        upper = now + within_sec
        warn_cooldown = now - 4 * 86400
        async with self.conn.execute(
            """
            SELECT us.user_id, us.retention_until, MAX(bc.user_chat_id) AS user_chat_id
            FROM user_storage us
            JOIN business_connections bc ON bc.user_id = us.user_id
            WHERE us.retention_until > ?
              AND us.retention_until <= ?
              AND us.last_retention_warn_at < ?
            GROUP BY us.user_id, us.retention_until
            """,
            (now, upper, warn_cooldown),
        ) as cur:
            rows = await cur.fetchall()

        results: list[dict[str, Any]] = []
        for r in rows:
            uid = int(r["user_id"])
            await self.conn.execute(
                "UPDATE user_storage SET last_retention_warn_at = ? WHERE user_id = ?",
                (now, uid),
            )
            results.append(
                {
                    "user_id": uid,
                    "user_chat_id": int(r["user_chat_id"] or uid),
                    "retention_until": int(r["retention_until"]),
                }
            )
        if results:
            await self.conn.commit()
        return results

    async def add_storage_quota(
        self,
        user_id: int,
        added_bytes: int,
        stars_paid: int = 0,
        charge_id: str | None = None,
        source: str = "stars",
        added_by: int | None = None,
    ) -> bool:
        """Credit extra storage quota to user_id; idempotent if charge_id repeats."""
        if added_bytes <= 0:
            return False
        if charge_id:
            async with self.conn.execute(
                "SELECT 1 FROM storage_purchases WHERE charge_id = ?",
                (charge_id,),
            ) as cur:
                if await cur.fetchone() is not None:
                    return False

        await self.conn.execute(
            """
            INSERT INTO user_storage (user_id, extra_bytes, last_quota_warn_at)
            VALUES (?, ?, 0)
            ON CONFLICT(user_id) DO UPDATE SET
                extra_bytes = user_storage.extra_bytes + excluded.extra_bytes,
                last_quota_warn_at = 0
            """,
            (user_id, added_bytes),
        )
        await self.conn.execute(
            """
            INSERT INTO storage_purchases (user_id, added_bytes, stars_paid, charge_id, source, kind, added_by)
            VALUES (?, ?, ?, ?, ?, 'gb', ?)
            """,
            (user_id, added_bytes, stars_paid, charge_id, source, added_by),
        )
        await self.conn.commit()
        return True

    async def can_warn_quota(self, user_id: int, cooldown_sec: int = 43200) -> bool:
        """Return True once per cooldown_sec when user hits their storage quota."""
        now = int(time.time())
        async with self.conn.execute(
            "SELECT last_quota_warn_at FROM user_storage WHERE user_id = ?",
            (user_id,),
        ) as cur:
            row = await cur.fetchone()
        last_at = int(row["last_quota_warn_at"] or 0) if row else 0
        if now - last_at < cooldown_sec:
            return False
        await self.conn.execute(
            """
            INSERT INTO user_storage (user_id, extra_bytes, last_quota_warn_at)
            VALUES (?, 0, ?)
            ON CONFLICT(user_id) DO UPDATE SET last_quota_warn_at = excluded.last_quota_warn_at
            """,
            (user_id, now),
        )
        await self.conn.commit()
        return True

    @staticmethod
    def _safe_unlink(lp: str | None, media_dir: Path | None) -> bool:
        if not lp:
            return False
        p = Path(lp).resolve()
        if media_dir is not None:
            try:
                if not p.is_relative_to(media_dir.resolve()):
                    return False
            except ValueError:
                return False
        if p.is_file():
            try:
                p.unlink()
                return True
            except OSError:
                return False
        return False

    async def cleanup_user_normal_media(
        self,
        user_id: int,
        older_than_seconds: int = 0,
        media_dir: Path | None = None,
    ) -> tuple[int, int]:
        """Remove cached disk files for non-deleted, non-protected messages owned by user_id."""
        cutoff_sql = ""
        params: list[Any] = [user_id]
        if older_than_seconds > 0:
            cutoff_sql = "AND m.message_date <= ?"
            params.append(int(time.time()) - older_than_seconds)

        async with self.conn.execute(
            f"""
            SELECT m.business_connection_id, m.chat_id, m.message_id, m.local_path, m.media_bytes
            FROM messages m
            JOIN business_connections bc
              ON bc.connection_id = m.business_connection_id
            WHERE bc.user_id = ?
              AND m.local_path IS NOT NULL
              AND m.local_path != ''
              AND m.deleted = 0
              AND m.has_protected_content = 0
              {cutoff_sql}
            """,
            params,
        ) as cur:
            rows = await cur.fetchall()

        removed_files = 0
        freed_bytes = 0
        for r in rows:
            lp = r["local_path"]
            sz = int(r["media_bytes"] or 0)
            if lp and sz <= 0 and Path(lp).is_file():
                sz = Path(lp).stat().st_size
            self._safe_unlink(lp, media_dir)
            await self.conn.execute(
                "UPDATE messages SET local_path = NULL, media_bytes = 0 "
                "WHERE business_connection_id = ? AND chat_id = ? AND message_id = ?",
                (r["business_connection_id"], r["chat_id"], r["message_id"]),
            )
            removed_files += 1
            freed_bytes += sz

        await self.conn.commit()
        return removed_files, freed_bytes

    # --- Web panel query methods (strictly scoped by owner unless admin all-mode) ---

    async def web_list_chats(
        self,
        viewer_user_id: int,
        include_all_owners: bool = False,
        owner_filter: int | None = None,
        search: str = "",
    ) -> list[dict[str, Any]]:
        """List chats with message counts, deleted/edited badges, and last message preview."""
        where_parts: list[str] = []
        params: list[Any] = []

        if not include_all_owners:
            where_parts.append("bc.user_id = ?")
            params.append(viewer_user_id)
        elif owner_filter is not None:
            where_parts.append("bc.user_id = ?")
            params.append(owner_filter)

        cleaned_search = search.strip()[:128]
        if cleaned_search:
            esc_q = cleaned_search.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            like = f"%{esc_q}%"
            where_parts.append(
                "(m.chat_title LIKE ? ESCAPE '\\' OR m.text LIKE ? ESCAPE '\\' OR m.sender_name LIKE ? ESCAPE '\\')"
            )
            params.extend([like, like, like])

        where_sql = f"WHERE {' AND '.join(where_parts)}" if where_parts else ""

        async with self.conn.execute(
            f"""
            SELECT
                m.business_connection_id,
                bc.user_id AS owner_user_id,
                m.chat_id,
                MAX(m.chat_title) AS chat_title,
                COUNT(*) AS total_count,
                SUM(CASE WHEN m.deleted = 1 THEN 1 ELSE 0 END) AS deleted_count,
                SUM(CASE WHEN m.edit_count > 0 THEN 1 ELSE 0 END) AS edited_count,
                SUM(CASE WHEN m.media_type != 'text' THEN 1 ELSE 0 END) AS media_count,
                SUM(CASE WHEN m.has_protected_content = 1 THEN 1 ELSE 0 END) AS ttl_count,
                MAX(m.message_date) AS last_date
            FROM messages m
            JOIN business_connections bc
              ON bc.connection_id = m.business_connection_id
            {where_sql}
            GROUP BY m.business_connection_id, m.chat_id
            ORDER BY last_date DESC
            """,
            params,
        ) as cur:
            rows = await cur.fetchall()

        chats: list[dict[str, Any]] = []
        for r in rows:
            async with self.conn.execute(
                """
                SELECT text, media_type, deleted
                FROM messages
                WHERE business_connection_id = ? AND chat_id = ?
                ORDER BY message_date DESC, message_id DESC
                LIMIT 1
                """,
                (r["business_connection_id"], r["chat_id"]),
            ) as pcur:
                last_msg = await pcur.fetchone()

            preview = ""
            if last_msg is not None:
                preview = last_msg["text"] or f"[{last_msg['media_type']}]"

            chats.append(
                {
                    "connection_id": r["business_connection_id"],
                    "owner_user_id": r["owner_user_id"],
                    "chat_id": r["chat_id"],
                    "chat_title": r["chat_title"],
                    "total_count": int(r["total_count"] or 0),
                    "deleted_count": int(r["deleted_count"] or 0),
                    "edited_count": int(r["edited_count"] or 0),
                    "media_count": int(r["media_count"] or 0),
                    "ttl_count": int(r["ttl_count"] or 0),
                    "last_date": int(r["last_date"] or 0),
                    "last_preview": preview[:120],
                }
            )
        return chats

    async def web_list_owners(self) -> list[dict[str, Any]]:
        """List distinct business owners for admin filter dropdown."""
        async with self.conn.execute(
            """
            SELECT bc.user_id, COUNT(DISTINCT m.chat_id) AS chats_count, COUNT(m.message_id) AS msg_count
            FROM business_connections bc
            LEFT JOIN messages m ON m.business_connection_id = bc.connection_id
            GROUP BY bc.user_id
            ORDER BY msg_count DESC
            """
        ) as cur:
            rows = await cur.fetchall()
        return [
            {
                "user_id": r["user_id"],
                "chats_count": int(r["chats_count"] or 0),
                "msg_count": int(r["msg_count"] or 0),
            }
            for r in rows
        ]

    async def web_list_media(
        self,
        viewer_user_id: int,
        include_all_owners: bool = False,
        owner_filter: int | None = None,
        limit: int = 120,
    ) -> list[dict[str, Any]]:
        """List recent saved media items (local or Telegram cloud file_id) scoped by owner."""
        where_parts = [
            "m.media_type != 'text'",
            "((m.file_id IS NOT NULL AND m.file_id != '') OR (m.local_path IS NOT NULL AND m.local_path != ''))",
        ]
        params: list[Any] = []
        if not include_all_owners:
            where_parts.append("bc.user_id = ?")
            params.append(viewer_user_id)
        elif owner_filter is not None:
            where_parts.append("bc.user_id = ?")
            params.append(owner_filter)

        where_sql = f"WHERE {' AND '.join(where_parts)}"
        params.append(limit)
        async with self.conn.execute(
            f"""
            SELECT
                m.business_connection_id,
                bc.user_id AS owner_user_id,
                m.chat_id,
                m.chat_title,
                m.message_id,
                m.sender_name,
                m.media_type,
                m.text,
                m.file_id,
                m.local_path,
                m.has_protected_content,
                m.deleted,
                m.message_date
            FROM messages m
            JOIN business_connections bc
              ON bc.connection_id = m.business_connection_id
            {where_sql}
            ORDER BY m.message_date DESC, m.message_id DESC
            LIMIT ?
            """,
            params,
        ) as cur:
            rows = await cur.fetchall()

        items: list[dict[str, Any]] = []
        for r in rows:
            has_local = bool(r["local_path"] and Path(r["local_path"]).is_file())
            has_cloud = bool(r["file_id"])
            if not has_local and not has_cloud:
                continue
            mid = int(r["message_id"])
            items.append(
                {
                    "connection_id": r["business_connection_id"],
                    "owner_user_id": int(r["owner_user_id"]),
                    "chat_id": int(r["chat_id"]),
                    "chat_title": r["chat_title"],
                    "message_id": mid,
                    "sender_name": r["sender_name"],
                    "media_type": r["media_type"],
                    "text": r["text"],
                    "has_protected_content": bool(r["has_protected_content"]),
                    "deleted": bool(r["deleted"]),
                    "message_date": int(r["message_date"]),
                    "media_url": f"/api/media/{urlparse.quote(r['business_connection_id'], safe='')}/{r['chat_id']}/{mid}",
                }
            )
        return items

    async def web_list_events(
        self,
        viewer_user_id: int,
        include_all_owners: bool = False,
        owner_filter: int | None = None,
        kind: str = "deleted",
        search: str = "",
        limit: int = 150,
    ) -> list[dict[str, Any]]:
        """List cross-chat deleted, edited, or protected (TTL) messages scoped by owner."""
        where_parts: list[str] = []
        params: list[Any] = []

        if not include_all_owners:
            where_parts.append("bc.user_id = ?")
            params.append(viewer_user_id)
        elif owner_filter is not None:
            where_parts.append("bc.user_id = ?")
            params.append(owner_filter)

        if kind == "deleted":
            where_parts.append("m.deleted = 1")
        elif kind == "edited":
            where_parts.append("m.edit_count > 0")
        elif kind == "ttl":
            where_parts.append("m.has_protected_content = 1")
        else:
            where_parts.append("(m.deleted = 1 OR m.edit_count > 0 OR m.has_protected_content = 1)")

        cleaned_search = search.strip()[:128]
        if cleaned_search:
            esc_q = cleaned_search.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            like = f"%{esc_q}%"
            where_parts.append(
                "(m.chat_title LIKE ? ESCAPE '\\' OR m.text LIKE ? ESCAPE '\\' OR m.sender_name LIKE ? ESCAPE '\\')"
            )
            params.extend([like, like, like])

        safe_limit = max(1, min(int(limit), 300))
        where_sql = f"WHERE {' AND '.join(where_parts)}" if where_parts else ""
        params.append(safe_limit)

        async with self.conn.execute(
            f"""
            SELECT
                m.business_connection_id,
                bc.user_id AS owner_user_id,
                m.chat_id,
                m.chat_title,
                m.message_id,
                m.sender_id,
                m.sender_name,
                m.sender_username,
                m.is_outgoing,
                m.media_type,
                m.text,
                m.file_id,
                m.local_path,
                m.has_protected_content,
                m.message_date,
                m.edit_count,
                m.deleted
            FROM messages m
            JOIN business_connections bc
              ON bc.connection_id = m.business_connection_id
            {where_sql}
            ORDER BY m.message_date DESC, m.message_id DESC
            LIMIT ?
            """,
            params,
        ) as cur:
            rows = await cur.fetchall()

        edited_pairs = [
            (r["business_connection_id"], int(r["chat_id"]), int(r["message_id"]))
            for r in rows
            if int(r["edit_count"] or 0) > 0
        ]
        edits_by_key: dict[tuple[str, int, int], list[dict[str, Any]]] = {}
        if edited_pairs:
            chat_ids = sorted({p[1] for p in edited_pairs})
            msg_ids = sorted({p[2] for p in edited_pairs})
            c_ph = ",".join("?" for _ in chat_ids)
            m_ph = ",".join("?" for _ in msg_ids)
            async with self.conn.execute(
                f"""
                SELECT business_connection_id, chat_id, message_id, old_text, new_text, edited_at
                FROM message_edits
                WHERE chat_id IN ({c_ph}) AND message_id IN ({m_ph})
                ORDER BY edited_at ASC, id ASC
                """,
                (*chat_ids, *msg_ids),
            ) as ecur:
                edit_rows = await ecur.fetchall()
            wanted_keys = set(edited_pairs)
            for er in edit_rows:
                key = (er["business_connection_id"], int(er["chat_id"]), int(er["message_id"]))
                if key in wanted_keys:
                    edits_by_key.setdefault(key, []).append(
                        {
                            "old_text": er["old_text"],
                            "new_text": er["new_text"],
                            "edited_at": int(er["edited_at"]),
                        }
                    )

        items: list[dict[str, Any]] = []
        for r in rows:
            mid = int(r["message_id"])
            cid = r["business_connection_id"]
            chat_id = int(r["chat_id"])
            has_local = bool(r["local_path"] and Path(r["local_path"]).is_file())
            has_media = (r["media_type"] != "text") and (has_local or bool(r["file_id"]))
            items.append(
                {
                    "connection_id": cid,
                    "owner_user_id": int(r["owner_user_id"]),
                    "chat_id": chat_id,
                    "chat_title": r["chat_title"],
                    "message_id": mid,
                    "sender_name": r["sender_name"],
                    "sender_username": r["sender_username"],
                    "is_outgoing": bool(r["is_outgoing"]),
                    "media_type": r["media_type"],
                    "text": r["text"],
                    "has_media": has_media,
                    "media_url": (
                        f"/api/media/{urlparse.quote(cid, safe='')}/{chat_id}/{mid}"
                        if has_media
                        else None
                    ),
                    "has_protected_content": bool(r["has_protected_content"]),
                    "message_date": int(r["message_date"]),
                    "edit_count": int(r["edit_count"] or 0),
                    "deleted": bool(r["deleted"]),
                    "edits": edits_by_key.get((cid, chat_id, mid), []),
                }
            )
        return items

    async def web_get_chat_messages(
        self,
        connection_id: str,
        chat_id: int,
        viewer_user_id: int,
        is_admin: bool = False,
        msg_filter: str = "all",
        limit: int = 500,
    ) -> list[dict[str, Any]] | None:
        """Fetch messages + edit histories for a single chat, enforcing ownership."""
        conn = await self.get_connection(connection_id)
        if conn is None:
            return None
        if not is_admin and conn.user_id != viewer_user_id:
            return None

        filter_sql = ""
        if msg_filter == "deleted":
            filter_sql = "AND deleted = 1"
        elif msg_filter == "edited":
            filter_sql = "AND edit_count > 0"
        elif msg_filter == "media":
            filter_sql = "AND media_type != 'text'"
        elif msg_filter == "ttl":
            filter_sql = "AND has_protected_content = 1"

        async with self.conn.execute(
            f"""
            SELECT * FROM (
                SELECT * FROM messages
                WHERE business_connection_id = ? AND chat_id = ? {filter_sql}
                ORDER BY message_date DESC, message_id DESC
                LIMIT ?
            ) sub
            ORDER BY message_date ASC, message_id ASC
            """,
            (connection_id, chat_id, limit),
        ) as cur:
            rows = await cur.fetchall()

        msg_ids = [int(r["message_id"]) for r in rows]
        edit_rows = []
        if msg_ids:
            m_placeholders = ",".join("?" for _ in msg_ids)
            async with self.conn.execute(
                f"""
                SELECT message_id, old_text, new_text, edited_at
                FROM message_edits
                WHERE business_connection_id = ? AND chat_id = ? AND message_id IN ({m_placeholders})
                ORDER BY edited_at ASC, id ASC
                """,
                (connection_id, chat_id, *msg_ids),
            ) as ecur:
                edit_rows = await ecur.fetchall()

        edits_by_msg: dict[int, list[dict[str, Any]]] = {}
        for er in edit_rows:
            edits_by_msg.setdefault(er["message_id"], []).append(
                {
                    "old_text": er["old_text"],
                    "new_text": er["new_text"],
                    "edited_at": int(er["edited_at"]),
                }
            )

        result: list[dict[str, Any]] = []
        for r in rows:
            mid = int(r["message_id"])
            has_local = bool(r["local_path"] and Path(r["local_path"]).is_file())
            has_media = has_local or bool(r["file_id"])
            result.append(
                {
                    "connection_id": r["business_connection_id"],
                    "owner_user_id": int(conn.user_id),
                    "chat_id": int(r["chat_id"]),
                    "message_id": mid,
                    "chat_title": r["chat_title"],
                    "sender_id": r["sender_id"],
                    "sender_name": r["sender_name"],
                    "sender_username": r["sender_username"],
                    "is_outgoing": bool(r["is_outgoing"]),
                    "media_type": r["media_type"],
                    "text": r["text"],
                    "has_media": has_media,
                    "media_url": (
                        f"/api/media/{urlparse.quote(r['business_connection_id'], safe='')}/{r['chat_id']}/{mid}"
                        if has_media
                        else None
                    ),
                    "has_protected_content": bool(r["has_protected_content"]),
                    "message_date": int(r["message_date"]),
                    "edit_count": int(r["edit_count"]),
                    "deleted": bool(r["deleted"]),
                    "edits": edits_by_msg.get(mid, []),
                }
            )
        return result

    async def web_get_media_path(
        self,
        connection_id: str,
        chat_id: int,
        message_id: int,
        viewer_user_id: int,
        is_admin: bool = False,
    ) -> Path | None:
        """Verify ownership and return safe resolved local media Path if present."""
        conn = await self.get_connection(connection_id)
        if conn is None:
            return None
        if not is_admin and conn.user_id != viewer_user_id:
            return None
        msg = await self.get_message(connection_id, chat_id, message_id)
        if msg is None or not msg.local_path:
            return None
        path = Path(msg.local_path).resolve()
        return path if path.is_file() else None

    async def web_get_media_record(
        self,
        connection_id: str,
        chat_id: int,
        message_id: int,
        viewer_user_id: int,
        is_admin: bool = False,
    ) -> StoredMessage | None:
        """Verify ownership and return StoredMessage for local or Telegram-cloud media serving."""
        conn = await self.get_connection(connection_id)
        if conn is None:
            return None
        if not is_admin and conn.user_id != viewer_user_id:
            return None
        msg = await self.get_message(connection_id, chat_id, message_id)
        if msg is None or msg.media_type == "text":
            return None
        return msg

    @staticmethod
    def _row_to_message(row: aiosqlite.Row) -> StoredMessage:
        return StoredMessage(
            business_connection_id=row["business_connection_id"],
            chat_id=row["chat_id"],
            message_id=row["message_id"],
            chat_title=row["chat_title"],
            sender_id=row["sender_id"],
            sender_name=row["sender_name"],
            sender_username=row["sender_username"],
            is_outgoing=bool(row["is_outgoing"]),
            media_type=row["media_type"],
            text=row["text"],
            file_id=row["file_id"],
            file_unique_id=row["file_unique_id"],
            local_path=row["local_path"],
            has_protected_content=bool(row["has_protected_content"]),
            message_date=row["message_date"],
            edit_count=row["edit_count"],
            media_bytes=int(row["media_bytes"] or 0),
        )
