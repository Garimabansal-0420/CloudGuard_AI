"""Thread-safe SQLite WAL connection manager with idempotent schema migrations."""

from __future__ import annotations

import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

MIGRATIONS: tuple[tuple[int, str], ...] = (
    (
        1,
        """
        CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY,
            email TEXT NOT NULL UNIQUE,
            full_name TEXT NOT NULL,
            role TEXT NOT NULL CHECK (role IN ('viewer', 'analyst', 'admin')),
            password_hash TEXT NOT NULL,
            is_active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS refresh_tokens (
            jti TEXT PRIMARY KEY,
            user_id TEXT NOT NULL,
            family_id TEXT NOT NULL,
            token_hash TEXT NOT NULL UNIQUE,
            expires_at TEXT NOT NULL,
            revoked_at TEXT,
            replaced_by_jti TEXT,
            created_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS idx_refresh_tokens_family ON refresh_tokens(family_id);
        CREATE INDEX IF NOT EXISTS idx_refresh_tokens_user ON refresh_tokens(user_id);

        CREATE TABLE IF NOT EXISTS events (
            event_id TEXT PRIMARY KEY,
            event_time TEXT NOT NULL,
            epoch_ms INTEGER NOT NULL,
            source TEXT NOT NULL,
            event_category TEXT NOT NULL,
            event_type TEXT NOT NULL,
            correlation_id TEXT NOT NULL,
            session_id TEXT NOT NULL,
            user_id TEXT NOT NULL,
            user_name TEXT NOT NULL,
            user_role TEXT NOT NULL,
            department TEXT NOT NULL,
            event_source TEXT NOT NULL,
            event_name TEXT NOT NULL,
            aws_region TEXT NOT NULL,
            resource_name TEXT NOT NULL,
            resource_sensitivity TEXT NOT NULL,
            status TEXT NOT NULL,
            error_code TEXT NOT NULL,
            src_ip TEXT NOT NULL,
            dst_ip TEXT NOT NULL,
            dst_port INTEGER NOT NULL,
            src_country TEXT NOT NULL,
            ip_scope TEXT NOT NULL,
            bytes_in INTEGER NOT NULL,
            bytes_out INTEGER NOT NULL,
            mfa_authenticated INTEGER NOT NULL,
            risk_score REAL NOT NULL,
            risk_level TEXT NOT NULL,
            raw_json TEXT NOT NULL,
            ingested_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_events_epoch ON events(epoch_ms DESC);
        CREATE INDEX IF NOT EXISTS idx_events_user ON events(user_id, epoch_ms DESC);
        CREATE INDEX IF NOT EXISTS idx_events_corr ON events(correlation_id);
        CREATE INDEX IF NOT EXISTS idx_events_risk ON events(risk_level, epoch_ms DESC);

        CREATE TABLE IF NOT EXISTS incidents (
            incident_id TEXT PRIMARY KEY,
            correlation_id TEXT NOT NULL UNIQUE,
            title TEXT NOT NULL,
            primary_user_id TEXT NOT NULL,
            primary_user_name TEXT NOT NULL,
            risk_level TEXT NOT NULL CHECK (risk_level IN ('Low', 'Medium', 'High')),
            max_risk_score REAL NOT NULL,
            status TEXT NOT NULL CHECK (status IN ('open', 'investigating', 'resolved', 'false_positive')),
            mitre_techniques_json TEXT NOT NULL,
            event_count INTEGER NOT NULL,
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status, max_risk_score DESC);
        CREATE INDEX IF NOT EXISTS idx_incidents_last_seen ON incidents(last_seen DESC);

        CREATE TABLE IF NOT EXISTS alerts (
            alert_id TEXT PRIMARY KEY,
            event_id TEXT NOT NULL UNIQUE,
            incident_id TEXT NOT NULL,
            user_id TEXT NOT NULL,
            user_name TEXT NOT NULL,
            user_role TEXT NOT NULL,
            event_name TEXT NOT NULL,
            event_source TEXT NOT NULL,
            src_ip TEXT NOT NULL,
            src_country TEXT NOT NULL,
            risk_score REAL NOT NULL,
            risk_level TEXT NOT NULL CHECK (risk_level IN ('Low', 'Medium', 'High')),
            mitre_technique TEXT NOT NULL,
            reasons_json TEXT NOT NULL,
            status TEXT NOT NULL CHECK (status IN ('open', 'investigating', 'resolved', 'false_positive')),
            assigned_to TEXT,
            resolution_note TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            FOREIGN KEY (event_id) REFERENCES events(event_id) ON DELETE CASCADE,
            FOREIGN KEY (incident_id) REFERENCES incidents(incident_id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS idx_alerts_level ON alerts(risk_level, created_at DESC);
        CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status, created_at DESC);
        CREATE INDEX IF NOT EXISTS idx_alerts_incident ON alerts(incident_id);

        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            actor_user_id TEXT NOT NULL,
            action TEXT NOT NULL,
            target_type TEXT NOT NULL,
            target_id TEXT NOT NULL,
            details_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        """,
    ),
)


class DatabaseManager:
    """Manages a single SQLite WAL database connection serialized via RLock."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self._lock = threading.RLock()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False, timeout=15.0)
        self._conn.row_factory = sqlite3.Row
        self._configure_pragmas()
        self.run_migrations()

    def _configure_pragmas(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._conn.execute("PRAGMA busy_timeout=5000;")

    def run_migrations(self) -> None:
        with self._lock:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version INTEGER PRIMARY KEY,
                    applied_at TEXT NOT NULL DEFAULT (datetime('now'))
                );
                """
            )
            applied = {
                int(row["version"])
                for row in self._conn.execute("SELECT version FROM schema_migrations").fetchall()
            }
            for version, sql in MIGRATIONS:
                if version in applied:
                    continue
                self._conn.executescript(sql)
                self._conn.execute(
                    "INSERT INTO schema_migrations (version) VALUES (?)", (version,)
                )
            self._conn.commit()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            try:
                yield self._conn
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise

    def ping(self) -> bool:
        with self._lock:
            row = self._conn.execute("SELECT 1").fetchone()
            return row is not None and int(row[0]) == 1

    def close(self) -> None:
        with self._lock:
            self._conn.close()
