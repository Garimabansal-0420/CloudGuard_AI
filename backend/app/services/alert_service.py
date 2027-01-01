"""Ingestion orchestration, incident correlation, alert lifecycle, and live broadcasts."""

from __future__ import annotations

import secrets
from typing import Any

from ..core.errors import NotFoundError
from ..db.alert_repo import AlertRepository, AuditLogRepository, IncidentRepository
from ..db.telemetry_repo import EventRepository
from ..schemas.events import EventIn, IngestEventResult, IngestResponse
from .event_bus import AlertEventBus
from .playbook_service import PlaybookService
from .scorer import ThreatScorer


class AlertService:
    def __init__(
        self,
        events_repo: EventRepository,
        incidents_repo: IncidentRepository,
        alerts_repo: AlertRepository,
        audit_repo: AuditLogRepository,
        scorer: ThreatScorer,
        playbooks: PlaybookService,
        bus: AlertEventBus,
    ) -> None:
        self.events_repo = events_repo
        self.incidents_repo = incidents_repo
        self.alerts_repo = alerts_repo
        self.audit_repo = audit_repo
        self.scorer = scorer
        self.playbooks = playbooks
        self.bus = bus

    def ingest_events(self, items: list[EventIn]) -> IngestResponse:
        results: list[IngestEventResult] = []
        deduplicated = 0
        alerts_created = 0

        for item in items:
            raw = item.model_dump()
            context = self.events_repo.recent_user_context(
                user_id=raw["user_id"],
                before_epoch_ms=int(raw["epoch_ms"]),
            )
            scored = self.scorer.score(raw, context)
            inserted = self.events_repo.insert_if_new(
                event=raw,
                risk_score=scored.score,
                risk_level=scored.level,
            )
            if not inserted:
                deduplicated += 1
                results.append(
                    IngestEventResult(
                        event_id=raw["event_id"],
                        deduplicated=True,
                        risk_score=scored.score,
                        risk_level=scored.level,
                        mitre_technique=scored.mitre_technique,
                    )
                )
                continue

            alert_id: str | None = None
            incident_id: str | None = None
            if scored.level in {"Medium", "High"}:
                corr_id = raw["correlation_id"] or raw["event_id"]
                inc_title = self._incident_title(
                    raw["event_name"], scored.mitre_technique, raw["user_name"]
                )
                incident = self.incidents_repo.upsert_for_alert(
                    incident_id=f"inc-{secrets.token_hex(6)}",
                    correlation_id=corr_id,
                    title=inc_title,
                    user_id=raw["user_id"],
                    user_name=raw["user_name"],
                    risk_level=scored.level,
                    risk_score=scored.score,
                    mitre_technique=scored.mitre_technique,
                    event_time=raw["event_time"],
                )
                incident_id = incident["incident_id"]
                alert_id = f"alt-{secrets.token_hex(6)}"
                alert = self.alerts_repo.create(
                    {
                        "alert_id": alert_id,
                        "event_id": raw["event_id"],
                        "incident_id": incident_id,
                        "user_id": raw["user_id"],
                        "user_name": raw["user_name"],
                        "user_role": raw["user_role"],
                        "event_name": raw["event_name"],
                        "event_source": raw["event_source"],
                        "src_ip": raw["src_ip"],
                        "src_country": raw["src_country"],
                        "risk_score": scored.score,
                        "risk_level": scored.level,
                        "mitre_technique": scored.mitre_technique,
                        "reasons": scored.reasons,
                    }
                )
                alerts_created += 1
                self.bus.publish(alert)

            results.append(
                IngestEventResult(
                    event_id=raw["event_id"],
                    deduplicated=False,
                    risk_score=scored.score,
                    risk_level=scored.level,
                    alert_id=alert_id,
                    incident_id=incident_id,
                    mitre_technique=scored.mitre_technique,
                )
            )

        return IngestResponse(
            accepted=len(items) - deduplicated,
            deduplicated=deduplicated,
            alerts_created=alerts_created,
            results=results,
        )

    def _incident_title(self, event_name: str, mitre: str, user_name: str) -> str:
        card = self.playbooks.get(mitre) if mitre else None
        if card is not None:
            return f"{card['name']} involving {user_name}"
        return f"Suspicious {event_name} activity involving {user_name}"

    def get_alert_detail(self, alert_id: str) -> dict[str, Any]:
        alert = self.alerts_repo.get_by_id(alert_id)
        if alert is None:
            raise NotFoundError(f"Alert {alert_id} not found")
        incident = self.incidents_repo.get_by_id(alert["incident_id"])
        correlated = (
            self.events_repo.list_by_correlation(incident["correlation_id"])
            if incident is not None
            else []
        )
        playbook = (
            self.playbooks.get(alert["mitre_technique"]) if alert["mitre_technique"] else None
        )
        return {**alert, "playbook": playbook, "correlated_events": correlated}

    def update_alert_status(
        self,
        alert_id: str,
        status: str,
        assigned_to: str | None,
        resolution_note: str | None,
        actor_user_id: str,
    ) -> dict[str, Any]:
        updated = self.alerts_repo.update_status(
            alert_id=alert_id,
            status=status,
            assigned_to=assigned_to,
            resolution_note=resolution_note,
        )
        if updated is None:
            raise NotFoundError(f"Alert {alert_id} not found")
        self.audit_repo.record(
            actor_user_id=actor_user_id,
            action="alert.status_updated",
            target_type="alert",
            target_id=alert_id,
            details={"status": status, "assigned_to": assigned_to},
        )
        return updated
