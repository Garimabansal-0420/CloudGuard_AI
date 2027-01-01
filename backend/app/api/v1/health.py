"""Liveness and readiness probes for containers and load balancers."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Response

from ..deps import get_container

router = APIRouter(tags=["health"])


@router.get("/healthz")
def liveness() -> dict[str, str]:
    return {"status": "ok"}


@router.get("/readyz")
def readiness(
    response: Response,
    container: Annotated[Any, Depends(get_container)],
) -> dict[str, Any]:
    db_ok = container.db.ping()
    playbooks_ok = container.playbooks.count > 0
    ready = db_ok and playbooks_ok
    if not ready:
        response.status_code = 503
    return {
        "status": "ready" if ready else "degraded",
        "database": "ok" if db_ok else "error",
        "playbooks_loaded": container.playbooks.count,
        "scorer_mode": container.scorer.mode,
    }
