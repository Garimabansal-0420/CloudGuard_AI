"""Alert, incident, playbook, dashboard metric, and chat schemas."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

RiskLevel = Literal["Low", "Medium", "High"]
AlertStatus = Literal["open", "investigating", "resolved", "false_positive"]


class PlaybookOut(BaseModel):
    technique_id: str
    name: str
    tactic: str
    severity: str
    summary: str
    resolution_steps: list[str]


class AlertOut(BaseModel):
    alert_id: str
    event_id: str
    incident_id: str
    user_id: str
    user_name: str
    user_role: str
    event_name: str
    event_source: str
    src_ip: str
    src_country: str
    risk_score: float
    risk_level: RiskLevel
    mitre_technique: str
    reasons: list[str]
    status: AlertStatus
    assigned_to: str | None
    resolution_note: str
    created_at: str
    updated_at: str


class AlertDetailOut(AlertOut):
    playbook: PlaybookOut | None = None
    correlated_events: list[dict[str, Any]] = Field(default_factory=list)


class AlertListResponse(BaseModel):
    items: list[AlertOut]
    total: int
    limit: int
    offset: int


class AlertStatusUpdate(BaseModel):
    status: AlertStatus
    assigned_to: str | None = Field(default=None, max_length=128)
    resolution_note: str | None = Field(default=None, max_length=1000)


class IncidentOut(BaseModel):
    incident_id: str
    correlation_id: str
    title: str
    primary_user_id: str
    primary_user_name: str
    risk_level: RiskLevel
    max_risk_score: float
    status: AlertStatus
    mitre_techniques: list[str]
    event_count: int
    first_seen: str
    last_seen: str
    updated_at: str


class IncidentListResponse(BaseModel):
    items: list[IncidentOut]
    total: int
    limit: int
    offset: int


class MetricsSummaryResponse(BaseModel):
    total_events: int
    events_by_source: dict[str, int]
    events_by_risk_level: dict[str, int]
    total_alerts: int
    alerts_by_status: dict[str, int]
    alerts_by_risk_level: dict[str, int]
    open_incidents: int
    scorer_mode: str


class TimelinePoint(BaseModel):
    bucket: str
    total: int
    high: int
    medium: int
    low: int


class RiskyUserOut(BaseModel):
    user_id: str
    user_name: str
    user_role: str
    event_count: int
    high_events: int
    medium_events: int
    max_risk_score: float
    avg_risk_score: float


class ChatRequest(BaseModel):
    question: str = Field(min_length=2, max_length=1000)
    alert_id: str | None = Field(default=None, max_length=128)


class ChatResponse(BaseModel):
    answer: str
    mode: Literal["grounded_playbook", "llm_augmented"]
    cited_alert_ids: list[str] = Field(default_factory=list)
    cited_techniques: list[str] = Field(default_factory=list)
    suggested_steps: list[str] = Field(default_factory=list)
