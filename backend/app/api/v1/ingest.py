"""Idempotent telemetry ingestion endpoint accepting single or batched events."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends

from ...schemas.events import BatchIngestRequest, EventIn, IngestResponse
from ..deps import get_container, verify_ingest_access

router = APIRouter(tags=["ingestion"])


@router.post("/ingest", response_model=IngestResponse, status_code=202)
def ingest(
    payload: EventIn | BatchIngestRequest,
    actor: Annotated[str, Depends(verify_ingest_access)],
    container: Annotated[Any, Depends(get_container)],
) -> IngestResponse:
    items = payload.events if isinstance(payload, BatchIngestRequest) else [payload]
    result = container.alert_service.ingest_events(items)
    result.extra = {"actor": actor, "scorer_mode": container.scorer.mode}
    return result
