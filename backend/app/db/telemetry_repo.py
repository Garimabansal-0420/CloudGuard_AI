"""Parameterized repository for ingested multi-source telemetry events."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

from .database import DatabaseManager


def _now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


class EventRepository:
    def __init__(self, db: DatabaseManager) -> None:
        self.db = db

    def insert_if_new(
        self,
        event: dict[str, Any],
        risk_score: float,
        risk_level: str,
    ) -> bool:
        """Persist event idempotently; return False if event_id already exists."""
        with self.db.transaction() as conn:
            cur = conn.execute(
                """
                INSERT OR IGNORE INTO events (
                    event_id, event_time, epoch_ms, source, event_category, event_type,
                    correlation_id, session_id, user_id, user_name, user_role, department,
                    event_source, event_name, aws_region, resource_name, resource_sensitivity,
                    status, error_code, src_ip, dst_ip, dst_port, src_country, ip_scope,
                    bytes_in, bytes_out, mfa_authenticated, risk_score, risk_level, raw_json,
                    ingested_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event["event_id"],
                    event["event_time"],
                    int(event["epoch_ms"]),
                    event["source"],
                    event.get("event_category", ""),
                    event.get("event_type", ""),
                    event.get("correlation_id", event["event_id"]),
                    event.get("session_id", ""),
                    event.get("user_id", "unknown"),
                    event.get("user_name", "unknown"),
                    event.get("user_role", "Unknown"),
                    event.get("department", ""),
                    event.get("event_source", ""),
                    event.get("event_name", ""),
                    event.get("aws_region", ""),
                    event.get("resource_name", ""),
                    event.get("resource_sensitivity", "internal"),
                    event.get("status", "success"),
                    event.get("error_code", ""),
                    event.get("src_ip", ""),
                    event.get("dst_ip", ""),
                    int(event.get("dst_port", 0)),
                    event.get("src_country", ""),
                    event.get("ip_scope", ""),
                    int(event.get("bytes_in", 0)),
                    int(event.get("bytes_out", 0)),
                    int(event.get("mfa_authenticated", 0)),
                    round(float(risk_score), 2),
                    risk_level,
                    json.dumps(event, separators=(",", ":")),
                    _now_iso(),
                ),
            )
            return cur.rowcount == 1

    def count(self) -> int:
        with self.db.transaction() as conn:
            return int(conn.execute("SELECT COUNT(*) FROM events").fetchone()[0])

    def list_by_correlation(self, correlation_id: str, limit: int = 100) -> list[dict[str, Any]]:
        with self.db.transaction() as conn:
            rows = conn.execute(
                """
                SELECT event_id, event_time, source, user_id, user_name, event_source,
                       event_name, resource_name, resource_sensitivity, status, src_ip,
                       src_country, ip_scope, bytes_out, risk_score, risk_level
                FROM events
                WHERE correlation_id = ?
                ORDER BY epoch_ms ASC
                LIMIT ?
                """,
                (correlation_id, limit),
            ).fetchall()
            return [dict(r) for r in rows]

    def summary_counts(self) -> dict[str, Any]:
        with self.db.transaction() as conn:
            total = int(conn.execute("SELECT COUNT(*) FROM events").fetchone()[0])
            by_source = {
                str(r["source"]): int(r["cnt"])
                for r in conn.execute(
                    "SELECT source, COUNT(*) AS cnt FROM events GROUP BY source"
                ).fetchall()
            }
            by_level = {
                str(r["risk_level"]): int(r["cnt"])
                for r in conn.execute(
                    "SELECT risk_level, COUNT(*) AS cnt FROM events GROUP BY risk_level"
                ).fetchall()
            }
            return {"total_events": total, "by_source": by_source, "by_risk_level": by_level}

    def hourly_timeline(self, limit: int = 48) -> list[dict[str, Any]]:
        with self.db.transaction() as conn:
            rows = conn.execute(
                """
                SELECT substr(event_time, 1, 13) || ':00:00Z' AS bucket,
                       COUNT(*) AS total,
                       SUM(CASE WHEN risk_level = 'High' THEN 1 ELSE 0 END) AS high,
                       SUM(CASE WHEN risk_level = 'Medium' THEN 1 ELSE 0 END) AS medium,
                       SUM(CASE WHEN risk_level = 'Low' THEN 1 ELSE 0 END) AS low
                FROM events
                GROUP BY bucket
                ORDER BY bucket DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            return [dict(r) for r in reversed(rows)]

    def top_risky_users(self, limit: int = 10) -> list[dict[str, Any]]:
        with self.db.transaction() as conn:
            rows = conn.execute(
                """
                SELECT user_id, user_name, user_role,
                       COUNT(*) AS event_count,
                       SUM(CASE WHEN risk_level = 'High' THEN 1 ELSE 0 END) AS high_events,
                       SUM(CASE WHEN risk_level = 'Medium' THEN 1 ELSE 0 END) AS medium_events,
                       MAX(risk_score) AS max_risk_score,
                       ROUND(AVG(risk_score), 2) AS avg_risk_score
                FROM events
                GROUP BY user_id, user_name, user_role
                ORDER BY high_events DESC, max_risk_score DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]

    def recent_user_context(
        self,
        user_id: str,
        before_epoch_ms: int,
        window_ms: int = 3_600_000,
    ) -> dict[str, Any]:
        """Causal historical lookups strictly before the current event timestamp."""
        start_ms = before_epoch_ms - window_ms
        with self.db.transaction() as conn:
            fail_row = conn.execute(
                """
                SELECT COUNT(*) AS cnt FROM events
                WHERE user_id = ? AND epoch_ms >= ? AND epoch_ms <= ? AND status = 'failure'
                """,
                (user_id, start_ms, before_epoch_ms),
            ).fetchone()
            read_row = conn.execute(
                """
                SELECT COUNT(*) AS cnt FROM events
                WHERE user_id = ? AND epoch_ms >= ? AND epoch_ms <= ?
                  AND event_name IN ('GetObject', 'GetSecretValue', 'ListBuckets', 'ListUsers')
                """,
                (user_id, start_ms, before_epoch_ms),
            ).fetchone()
            last_geo = conn.execute(
                """
                SELECT event_time, epoch_ms, src_ip, src_country, raw_json
                FROM events
                WHERE user_id = ? AND epoch_ms < ? AND event_name = 'SSOLogin' AND status = 'success'
                ORDER BY epoch_ms DESC
                LIMIT 1
                """,
                (user_id, before_epoch_ms),
            ).fetchone()
            return {
                "recent_failures": int(fail_row["cnt"]),
                "recent_reads": int(read_row["cnt"]),
                "last_sso_login": dict(last_geo) if last_geo is not None else None,
            }
