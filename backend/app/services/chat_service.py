"""Grounded security assistant answering questions from live alerts and MITRE playbooks."""

from __future__ import annotations

from ..db.alert_repo import AlertRepository, IncidentRepository
from ..db.telemetry_repo import EventRepository
from ..schemas.alerts import ChatResponse
from .playbook_service import PlaybookService


class ChatService:
    """Provides deterministic, citation-backed incident guidance without requiring external keys."""

    def __init__(
        self,
        alerts_repo: AlertRepository,
        incidents_repo: IncidentRepository,
        events_repo: EventRepository,
        playbooks: PlaybookService,
    ) -> None:
        self.alerts_repo = alerts_repo
        self.incidents_repo = incidents_repo
        self.events_repo = events_repo
        self.playbooks = playbooks

    def answer(self, question: str, alert_id: str | None = None) -> ChatResponse:
        q = question.strip().lower()

        if alert_id:
            alert = self.alerts_repo.get_by_id(alert_id)
            if alert is not None:
                card = self.playbooks.get(alert["mitre_technique"])
                steps = (
                    list(card["resolution_steps"])
                    if card
                    else [
                        "Isolate the principal session and review correlated CloudTrail logs.",
                        "Confirm source IP and action legitimacy with the resource owner.",
                    ]
                )
                answer = (
                    f"Alert {alert['alert_id']} flagged {alert['event_name']} by {alert['user_name']} "
                    f"({alert['risk_level']} risk, score {alert['risk_score']}/100) from {alert['src_ip']} "
                    f"({alert['src_country']}). Key signals: {'; '.join(alert['reasons'])}."
                )
                return ChatResponse(
                    answer=answer,
                    mode="grounded_playbook",
                    cited_alert_ids=[alert["alert_id"]],
                    cited_techniques=[alert["mitre_technique"]] if alert["mitre_technique"] else [],
                    suggested_steps=steps,
                )

        # Check explicit MITRE technique ID lookup in question text
        for card in self.playbooks.list_all():
            tid = card["technique_id"]
            if tid.lower() in q:
                return ChatResponse(
                    answer=f"{tid} ({card['name']}, {card['tactic']}): {card['summary']}",
                    mode="grounded_playbook",
                    cited_techniques=[tid],
                    suggested_steps=list(card["resolution_steps"]),
                )

        # Summary questions grounded in current live DB state
        ev_sum = self.events_repo.summary_counts()
        al_sum = self.alerts_repo.summary_counts()
        top_alerts, _ = self.alerts_repo.list_alerts(risk_level="High", limit=3)
        cited_ids = [a["alert_id"] for a in top_alerts]
        cited_techs = sorted({a["mitre_technique"] for a in top_alerts if a["mitre_technique"]})

        if any(word in q for word in ("summary", "status", "overview", "today", "high", "risk")):
            summary_items = ", ".join(f"{a['event_name']} ({a['user_name']})" for a in top_alerts)
            top_line = (
                f"Top high-risk alerts: {summary_items}."
                if top_alerts
                else "No high-risk alerts are currently open."
            )
            return ChatResponse(
                answer=(
                    f"CloudGuard has ingested {ev_sum['total_events']} events and raised "
                    f"{al_sum['total_alerts']} alerts across {al_sum['open_incidents']} open incidents "
                    f"(High: {al_sum['by_risk_level'].get('High', 0)}, "
                    f"Medium: {al_sum['by_risk_level'].get('Medium', 0)}). {top_line}"
                ),
                mode="grounded_playbook",
                cited_alert_ids=cited_ids,
                cited_techniques=cited_techs,
                suggested_steps=[
                    "Triage open High alerts first inside /api/v1/alerts?risk_level=High.",
                    "Correlate related steps using the incident_id timeline view.",
                    "Rotate compromised credentials before marking alerts resolved.",
                ],
            )

        # Fallback keyword match over playbooks
        for card in self.playbooks.list_all():
            if any(tok in q for tok in card["name"].lower().split() if len(tok) > 4):
                return ChatResponse(
                    answer=f"{card['technique_id']} ({card['name']}): {card['summary']}",
                    mode="grounded_playbook",
                    cited_techniques=[card["technique_id"]],
                    suggested_steps=list(card["resolution_steps"]),
                )

        return ChatResponse(
            answer=(
                f"Currently tracking {al_sum['total_alerts']} alerts ({al_sum['open_incidents']} open incidents). "
                "Ask for a risk summary, pass an alert_id for tailored triage steps, or mention a MITRE ID like T1098.003."
            ),
            mode="grounded_playbook",
            cited_alert_ids=cited_ids,
            cited_techniques=cited_techs,
            suggested_steps=[
                "Query /api/v1/alerts?status=open to inspect active threats.",
                "Query /api/v1/playbooks to browse all remediation guides.",
            ],
        )
