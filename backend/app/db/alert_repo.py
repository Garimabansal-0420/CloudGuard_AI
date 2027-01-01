"""Parameterized repositories for correlated incidents, alerts, and audit logs."""

from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime
from typing import Any

from .database import DatabaseManager

_LEVEL_RANK = {"Low": 1, "Medium": 2, "High": 3}


def _now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _hydrate_alert(row: sqlite3.Row) -> dict[str, Any]:
    data = dict(row)
    data["reasons"] = json.loads(data.pop("reasons_json"))
    return data


def _hydrate_incident(row: sqlite3.Row) -> dict[str, Any]:
    data = dict(row)
    data["mitre_techniques"] = json.loads(data.pop("mitre_techniques_json"))
    return data


class IncidentRepository:
    def __init__(self, db: DatabaseManager) -> None:
        self.db = db

    def upsert_for_alert(
        self,
        incident_id: str,
        correlation_id: str,
        title: str,
        user_id: str,
        user_name: str,
        risk_level: str,
        risk_score: float,
        mitre_technique: str,
        event_time: str,
    ) -> dict[str, Any]:
        now = _now_iso()
        with self.db.transaction() as conn:
            existing = conn.execute(
                "SELECT * FROM incidents WHERE correlation_id = ?", (correlation_id,)
            ).fetchone()
            if existing is None:
                techniques = [mitre_technique] if mitre_technique else []
                conn.execute(
                    """
                    INSERT INTO incidents (
                        incident_id, correlation_id, title, primary_user_id, primary_user_name,
                        risk_level, max_risk_score, status, mitre_techniques_json, event_count,
                        first_seen, last_seen, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, 'open', ?, 1, ?, ?, ?)
                    """,
                    (
                        incident_id,
                        correlation_id,
                        title,
                        user_id,
                        user_name,
                        risk_level,
                        round(risk_score, 2),
                        json.dumps(techniques),
                        event_time,
                        event_time,
                        now,
                    ),
                )
            else:
                techniques = json.loads(existing["mitre_techniques_json"])
                if mitre_technique and mitre_technique not in techniques:
                    techniques.append(mitre_technique)
                new_level = (
                    risk_level
                    if _LEVEL_RANK[risk_level] > _LEVEL_RANK[str(existing["risk_level"])]
                    else str(existing["risk_level"])
                )
                new_max = max(float(existing["max_risk_score"]), round(risk_score, 2))
                first_seen = min(str(existing["first_seen"]), event_time)
                last_seen = max(str(existing["last_seen"]), event_time)
                conn.execute(
                    """
                    UPDATE incidents
                    SET risk_level = ?, max_risk_score = ?, mitre_techniques_json = ?,
                        event_count = event_count + 1, first_seen = ?, last_seen = ?, updated_at = ?
                    WHERE correlation_id = ?
                    """,
                    (
                        new_level,
                        new_max,
                        json.dumps(techniques),
                        first_seen,
                        last_seen,
                        now,
                        correlation_id,
                    ),
                )
            row = conn.execute(
                "SELECT * FROM incidents WHERE correlation_id = ?", (correlation_id,)
            ).fetchone()
            return _hydrate_incident(row)

    def list_incidents(
        self,
        status: str | None = None,
        risk_level: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        clauses: list[str] = []
        params: list[Any] = []
        if status:
            clauses.append("status = ?")
            params.append(status)
        if risk_level:
            clauses.append("risk_level = ?")
            params.append(risk_level)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self.db.transaction() as conn:
            total = int(
                conn.execute(f"SELECT COUNT(*) FROM incidents {where}", params).fetchone()[0]
            )
            rows = conn.execute(
                f"""
                SELECT * FROM incidents {where}
                ORDER BY max_risk_score DESC, last_seen DESC
                LIMIT ? OFFSET ?
                """,
                [*params, limit, offset],
            ).fetchall()
            return [_hydrate_incident(r) for r in rows], total

    def get_by_id(self, incident_id: str) -> dict[str, Any] | None:
        with self.db.transaction() as conn:
            row = conn.execute(
                "SELECT * FROM incidents WHERE incident_id = ?", (incident_id,)
            ).fetchone()
            return _hydrate_incident(row) if row is not None else None


class AlertRepository:
    def __init__(self, db: DatabaseManager) -> None:
        self.db = db

    def create(self, alert: dict[str, Any]) -> dict[str, Any]:
        now = _now_iso()
        with self.db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO alerts (
                    alert_id, event_id, incident_id, user_id, user_name, user_role,
                    event_name, event_source, src_ip, src_country, risk_score, risk_level,
                    mitre_technique, reasons_json, status, assigned_to, resolution_note,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', NULL, '', ?, ?)
                """,
                (
                    alert["alert_id"],
                    alert["event_id"],
                    alert["incident_id"],
                    alert["user_id"],
                    alert["user_name"],
                    alert["user_role"],
                    alert["event_name"],
                    alert["event_source"],
                    alert["src_ip"],
                    alert["src_country"],
                    round(float(alert["risk_score"]), 2),
                    alert["risk_level"],
                    alert["mitre_technique"],
                    json.dumps(alert["reasons"]),
                    now,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM alerts WHERE alert_id = ?", (alert["alert_id"],)
            ).fetchone()
            return _hydrate_alert(row)

    def get_by_id(self, alert_id: str) -> dict[str, Any] | None:
        with self.db.transaction() as conn:
            row = conn.execute("SELECT * FROM alerts WHERE alert_id = ?", (alert_id,)).fetchone()
            return _hydrate_alert(row) if row is not None else None

    def list_alerts(
        self,
        risk_level: str | None = None,
        status: str | None = None,
        user_id: str | None = None,
        search: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        clauses: list[str] = []
        params: list[Any] = []
        if risk_level:
            clauses.append("risk_level = ?")
            params.append(risk_level)
        if status:
            clauses.append("status = ?")
            params.append(status)
        if user_id:
            clauses.append("user_id = ?")
            params.append(user_id)
        if search:
            clauses.append("(event_name LIKE ? OR user_name LIKE ? OR mitre_technique LIKE ?)")
            pat = f"%{search}%"
            params.extend([pat, pat, pat])
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self.db.transaction() as conn:
            total = int(conn.execute(f"SELECT COUNT(*) FROM alerts {where}", params).fetchone()[0])
            rows = conn.execute(
                f"""
                SELECT * FROM alerts {where}
                ORDER BY risk_score DESC, created_at DESC
                LIMIT ? OFFSET ?
                """,
                [*params, limit, offset],
            ).fetchall()
            return [_hydrate_alert(r) for r in rows], total

    def update_status(
        self,
        alert_id: str,
        status: str,
        assigned_to: str | None,
        resolution_note: str | None,
    ) -> dict[str, Any] | None:
        with self.db.transaction() as conn:
            existing = conn.execute(
                "SELECT * FROM alerts WHERE alert_id = ?", (alert_id,)
            ).fetchone()
            if existing is None:
                return None
            new_assignee = assigned_to if assigned_to is not None else existing["assigned_to"]
            new_note = (
                resolution_note if resolution_note is not None else existing["resolution_note"]
            )
            conn.execute(
                """
                UPDATE alerts
                SET status = ?, assigned_to = ?, resolution_note = ?, updated_at = ?
                WHERE alert_id = ?
                """,
                (status, new_assignee, new_note, _now_iso(), alert_id),
            )
            row = conn.execute("SELECT * FROM alerts WHERE alert_id = ?", (alert_id,)).fetchone()
            return _hydrate_alert(row)

    def summary_counts(self) -> dict[str, Any]:
        with self.db.transaction() as conn:
            total = int(conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0])
            by_status = {
                str(r["status"]): int(r["cnt"])
                for r in conn.execute(
                    "SELECT status, COUNT(*) AS cnt FROM alerts GROUP BY status"
                ).fetchall()
            }
            by_level = {
                str(r["risk_level"]): int(r["cnt"])
                for r in conn.execute(
                    "SELECT risk_level, COUNT(*) AS cnt FROM alerts GROUP BY risk_level"
                ).fetchall()
            }
            open_incidents = int(
                conn.execute(
                    "SELECT COUNT(*) FROM incidents WHERE status IN ('open', 'investigating')"
                ).fetchone()[0]
            )
            return {
                "total_alerts": total,
                "by_status": by_status,
                "by_risk_level": by_level,
                "open_incidents": open_incidents,
            }


class AuditLogRepository:
    def __init__(self, db: DatabaseManager) -> None:
        self.db = db

    def record(
        self,
        actor_user_id: str,
        action: str,
        target_type: str,
        target_id: str,
        details: dict[str, Any] | None = None,
    ) -> None:
        with self.db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO audit_logs (actor_user_id, action, target_type, target_id, details_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    actor_user_id,
                    action,
                    target_type,
                    target_id,
                    json.dumps(details or {}),
                    _now_iso(),
                ),
            )
