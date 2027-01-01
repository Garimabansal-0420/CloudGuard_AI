"""Dashboard KPI metrics, playbooks, and grounded security chat endpoints."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query

from ...schemas.alerts import (
    ChatRequest,
    ChatResponse,
    MetricsSummaryResponse,
    PlaybookOut,
    RiskyUserOut,
    TimelinePoint,
)
from ..deps import get_container, get_current_user

router = APIRouter(tags=["analytics_and_assistant"])


@router.get("/metrics/summary", response_model=MetricsSummaryResponse)
def metrics_summary(
    _user: Annotated[dict[str, Any], Depends(get_current_user)],
    container: Annotated[Any, Depends(get_container)],
) -> MetricsSummaryResponse:
    ev = container.events_repo.summary_counts()
    al = container.alerts_repo.summary_counts()
    return MetricsSummaryResponse(
        total_events=ev["total_events"],
        events_by_source=ev["by_source"],
        events_by_risk_level=ev["by_risk_level"],
        total_alerts=al["total_alerts"],
        alerts_by_status=al["by_status"],
        alerts_by_risk_level=al["by_risk_level"],
        open_incidents=al["open_incidents"],
        scorer_mode=container.scorer.mode,
    )


@router.get("/metrics/timeline", response_model=list[TimelinePoint])
def metrics_timeline(
    _user: Annotated[dict[str, Any], Depends(get_current_user)],
    container: Annotated[Any, Depends(get_container)],
    hours: int = Query(default=48, ge=1, le=336),
) -> list[TimelinePoint]:
    return [TimelinePoint(**row) for row in container.events_repo.hourly_timeline(limit=hours)]


@router.get("/metrics/risky-users", response_model=list[RiskyUserOut])
def metrics_risky_users(
    _user: Annotated[dict[str, Any], Depends(get_current_user)],
    container: Annotated[Any, Depends(get_container)],
    limit: int = Query(default=10, ge=1, le=50),
) -> list[RiskyUserOut]:
    return [RiskyUserOut(**row) for row in container.events_repo.top_risky_users(limit=limit)]


@router.get("/playbooks", response_model=list[PlaybookOut])
def list_playbooks(
    container: Annotated[Any, Depends(get_container)],
) -> list[PlaybookOut]:
    return [PlaybookOut(**card) for card in container.playbooks.list_all()]


@router.get("/playbooks/{technique_id}", response_model=PlaybookOut)
def get_playbook(
    technique_id: str,
    container: Annotated[Any, Depends(get_container)],
) -> PlaybookOut:
    return PlaybookOut(**container.playbooks.require(technique_id))


@router.post("/chat", response_model=ChatResponse)
def chat(
    body: ChatRequest,
    _user: Annotated[dict[str, Any], Depends(get_current_user)],
    container: Annotated[Any, Depends(get_container)],
) -> ChatResponse:
    return container.chat_service.answer(question=body.question, alert_id=body.alert_id)
