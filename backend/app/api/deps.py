"""Shared FastAPI Annotated dependencies for container access, auth, RBAC, and ingest."""

from __future__ import annotations

from collections.abc import Callable
from typing import Annotated, Any

from fastapi import Depends, Header, Request

from ..core.errors import ForbiddenError, UnauthorizedError
from ..core.security import decode_token, verify_api_key


def get_container(request: Request) -> Any:
    return request.app.state.container


def get_current_user(
    request: Request,
    authorization: Annotated[str | None, Header()] = None,
) -> dict[str, Any]:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise UnauthorizedError("Missing Bearer access token")
    raw_token = authorization.split(" ", 1)[1].strip()
    container = request.app.state.container
    payload = decode_token(raw_token, container.settings, expected_type="access")
    user = container.users_repo.get_by_id(str(payload["sub"]))
    if user is None or not user["is_active"]:
        raise UnauthorizedError("User account is inactive or no longer exists")
    return user


def require_roles(*allowed_roles: str) -> Callable[..., dict[str, Any]]:
    def _dependency(
        current_user: Annotated[dict[str, Any], Depends(get_current_user)],
    ) -> dict[str, Any]:
        if current_user["role"] not in allowed_roles:
            raise ForbiddenError(f"Role '{current_user['role']}' lacks access to this resource")
        return current_user

    return _dependency


def verify_ingest_access(
    request: Request,
    x_api_key: Annotated[str | None, Header(alias="X-API-Key")] = None,
    authorization: Annotated[str | None, Header()] = None,
) -> str:
    """Authorize ingestion via constant-time X-API-Key or analyst/admin Bearer token."""
    container = request.app.state.container
    if verify_api_key(x_api_key, container.settings.ingest_api_key):
        return "api_key"
    if authorization and authorization.lower().startswith("bearer "):
        user = get_current_user(request=request, authorization=authorization)
        if user["role"] in {"analyst", "admin"}:
            return str(user["id"])
        raise ForbiddenError("Only analysts, admins, or valid ingest API keys may push events")
    raise UnauthorizedError("Valid X-API-Key header or analyst Bearer token required")
