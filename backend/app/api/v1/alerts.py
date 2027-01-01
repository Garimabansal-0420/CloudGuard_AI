"""Alert triage, correlated incident timelines, and real-time SSE alert streaming."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query
from fastapi.responses import StreamingResponse

from ...core.errors import NotFoundError
from ...schemas.alerts import (
    AlertDetailOut,
    AlertListResponse,
    AlertOut,
    AlertStatus,
    AlertStatusUpdate,
    IncidentListResponse,
    IncidentOut,
    RiskLevel,
)
from ..deps import get_container, get_current_user, require_roles

router = APIRouter(tags=["alerts"])


@router.get("/alerts", response_model=AlertListResponse)
def list_alerts(
    _user: Annotated[dict[str, Any], Depends(get_current_user)],
    container: Annotated[Any, Depends(get_container)],
    risk_level: RiskLevel | None = None,
    status: AlertStatus | None = None,
    user_id: str | None = None,
    search: str | None = Query(default=None, max_length=120),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> AlertListResponse:
    items, total = container.alerts_repo.list_alerts(
        risk_level=risk_level,
        status=status,
        user_id=user_id,
        search=search,
        limit=limit,
        offset=offset,
    )
    return AlertListResponse(
        items=[AlertOut(**row) for row in items],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get("/alerts/stream")
async def stream_alerts(
    _user: Annotated[dict[str, Any], Depends(get_current_user)],
    container: Annotated[Any, Depends(get_container)],
) -> StreamingResponse:
    return StreamingResponse(
        container.event_bus.subscribe(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        },
    )


@router.get("/alerts/{alert_id}", response_model=AlertDetailOut)
def get_alert(
    alert_id: str,
    _user: Annotated[dict[str, Any], Depends(get_current_user)],
    container: Annotated[Any, Depends(get_container)],
) -> AlertDetailOut:
    return AlertDetailOut(**container.alert_service.get_alert_detail(alert_id))


@router.patch("/alerts/{alert_id}", response_model=AlertOut)
def update_alert(
    alert_id: str,
    body: AlertStatusUpdate,
    actor: Annotated[dict[str, Any], Depends(require_roles("analyst", "admin"))],
    container: Annotated[Any, Depends(get_container)],
) -> AlertOut:
    updated = container.alert_service.update_alert_status(
        alert_id=alert_id,
        status=body.status,
        assigned_to=body.assigned_to,
        resolution_note=body.resolution_note,
        actor_user_id=str(actor["id"]),
    )
    return AlertOut(**updated)


@router.get("/incidents", response_model=IncidentListResponse)
def list_incidents(
    _user: Annotated[dict[str, Any], Depends(get_current_user)],
    container: Annotated[Any, Depends(get_container)],
    status: AlertStatus | None = None,
    risk_level: RiskLevel | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> IncidentListResponse:
    items, total = container.incidents_repo.list_incidents(
        status=status,
        risk_level=risk_level,
        limit=limit,
        offset=offset,
    )
    return IncidentListResponse(
        items=[IncidentOut(**row) for row in items],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get("/incidents/{incident_id}")
def get_incident(
    incident_id: str,
    _user: Annotated[dict[str, Any], Depends(get_current_user)],
    container: Annotated[Any, Depends(get_container)],
) -> dict[str, Any]:
    incident = container.incidents_repo.get_by_id(incident_id)
    if incident is None:
        raise NotFoundError(f"Incident {incident_id} not found")
    events = container.events_repo.list_by_correlation(incident["correlation_id"], limit=200)
    return {**incident, "events": events}
