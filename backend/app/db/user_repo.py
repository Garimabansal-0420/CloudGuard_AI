"""Parameterized repositories for users and rotating refresh tokens."""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime
from typing import Any

from .database import DatabaseManager


def _now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _row_dict(row: sqlite3.Row | None) -> dict[str, Any] | None:
    return dict(row) if row is not None else None


class UserRepository:
    def __init__(self, db: DatabaseManager) -> None:
        self.db = db

    def count(self) -> int:
        with self.db.transaction() as conn:
            return int(conn.execute("SELECT COUNT(*) FROM users").fetchone()[0])

    def get_by_email(self, email: str) -> dict[str, Any] | None:
        with self.db.transaction() as conn:
            row = conn.execute(
                "SELECT * FROM users WHERE lower(email) = lower(?)", (email,)
            ).fetchone()
            return _row_dict(row)

    def get_by_id(self, user_id: str) -> dict[str, Any] | None:
        with self.db.transaction() as conn:
            row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            return _row_dict(row)

    def create(
        self,
        user_id: str,
        email: str,
        full_name: str,
        role: str,
        password_hash: str,
    ) -> dict[str, Any]:
        created_at = _now_iso()
        with self.db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO users (id, email, full_name, role, password_hash, is_active, created_at)
                VALUES (?, ?, ?, ?, ?, 1, ?)
                """,
                (
                    user_id,
                    email.lower().strip(),
                    full_name.strip(),
                    role,
                    password_hash,
                    created_at,
                ),
            )
            row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            return dict(row)

    def update_password_hash(self, user_id: str, new_hash: str) -> None:
        with self.db.transaction() as conn:
            conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (new_hash, user_id))


class RefreshTokenRepository:
    def __init__(self, db: DatabaseManager) -> None:
        self.db = db

    def store(
        self,
        jti: str,
        user_id: str,
        family_id: str,
        token_hash: str,
        expires_at: str,
    ) -> None:
        with self.db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO refresh_tokens (jti, user_id, family_id, token_hash, expires_at, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (jti, user_id, family_id, token_hash, expires_at, _now_iso()),
            )

    def get_by_jti(self, jti: str) -> dict[str, Any] | None:
        with self.db.transaction() as conn:
            row = conn.execute("SELECT * FROM refresh_tokens WHERE jti = ?", (jti,)).fetchone()
            return _row_dict(row)

    def revoke(self, jti: str, replaced_by_jti: str | None = None) -> None:
        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE refresh_tokens SET revoked_at = ?, replaced_by_jti = ? WHERE jti = ?",
                (_now_iso(), replaced_by_jti, jti),
            )

    def revoke_family(self, family_id: str) -> None:
        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE refresh_tokens SET revoked_at = ? WHERE family_id = ? AND revoked_at IS NULL",
                (_now_iso(), family_id),
            )
