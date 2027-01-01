"""Authentication endpoints with Argon2id hashing and rotating refresh tokens."""

from __future__ import annotations

import secrets
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Response

from ...core.errors import ConflictError, UnauthorizedError
from ...core.security import (
    create_access_token,
    create_refresh_token,
    decode_token,
    hash_password,
    hash_token,
    needs_password_rehash,
    verify_password,
)
from ...schemas.auth import (
    LoginRequest,
    LogoutRequest,
    RefreshRequest,
    RegisterRequest,
    TokenPairResponse,
    UserResponse,
)
from ..deps import get_container, get_current_user

router = APIRouter(prefix="/auth", tags=["auth"])


def _to_user_response(user: dict[str, Any]) -> UserResponse:
    return UserResponse(
        id=str(user["id"]),
        email=str(user["email"]),
        full_name=str(user["full_name"]),
        role=user["role"],
        is_active=bool(user["is_active"]),
        created_at=str(user["created_at"]),
    )


def _issue_token_pair(
    container: Any, user: dict[str, Any], family_id: str | None = None
) -> TokenPairResponse:
    access, expires_in = create_access_token(
        subject=str(user["id"]),
        email=str(user["email"]),
        role=str(user["role"]),
        settings=container.settings,
    )
    fam = family_id or f"fam-{secrets.token_hex(8)}"
    refresh, jti, expires_at = create_refresh_token(
        subject=str(user["id"]),
        family_id=fam,
        settings=container.settings,
    )
    container.refresh_repo.store(
        jti=jti,
        user_id=str(user["id"]),
        family_id=fam,
        token_hash=hash_token(refresh),
        expires_at=expires_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
    )
    return TokenPairResponse(
        access_token=access,
        refresh_token=refresh,
        expires_in=expires_in,
        user=_to_user_response(user),
    )


@router.post("/register", response_model=TokenPairResponse, status_code=201)
def register(
    body: RegisterRequest,
    response: Response,
    container: Annotated[Any, Depends(get_container)],
) -> TokenPairResponse:
    response.headers["Cache-Control"] = "no-store"
    if container.users_repo.get_by_email(body.email) is not None:
        raise ConflictError("An account with this email already exists")

    # First registered user bootstraps admin access; subsequent signups default to viewer.
    role = "admin" if container.users_repo.count() == 0 else "viewer"
    user = container.users_repo.create(
        user_id=f"usr-{secrets.token_hex(6)}",
        email=body.email,
        full_name=body.full_name,
        role=role,
        password_hash=hash_password(body.password),
    )
    container.audit_repo.record(
        actor_user_id=user["id"],
        action="auth.register",
        target_type="user",
        target_id=user["id"],
        details={"role": role},
    )
    return _issue_token_pair(container, user)


@router.post("/login", response_model=TokenPairResponse)
def login(
    body: LoginRequest,
    response: Response,
    container: Annotated[Any, Depends(get_container)],
) -> TokenPairResponse:
    response.headers["Cache-Control"] = "no-store"
    user = container.users_repo.get_by_email(body.email)
    if user is None or not verify_password(body.password, str(user["password_hash"])):
        raise UnauthorizedError("Invalid email or password")
    if not user["is_active"]:
        raise UnauthorizedError("User account is disabled")
    if needs_password_rehash(str(user["password_hash"])):
        container.users_repo.update_password_hash(str(user["id"]), hash_password(body.password))
    return _issue_token_pair(container, user)


@router.post("/refresh", response_model=TokenPairResponse)
def refresh(
    body: RefreshRequest,
    response: Response,
    container: Annotated[Any, Depends(get_container)],
) -> TokenPairResponse:
    response.headers["Cache-Control"] = "no-store"
    payload = decode_token(body.refresh_token, container.settings, expected_type="refresh")
    jti = str(payload["jti"])
    family_id = str(payload["fam"])
    stored = container.refresh_repo.get_by_jti(jti)
    if stored is None:
        raise UnauthorizedError("Refresh token not recognized")

    # Reuse detection: revoke the entire token family if an already-revoked token is replayed.
    if stored["revoked_at"] is not None:
        container.refresh_repo.revoke_family(family_id)
        raise UnauthorizedError("Refresh token reuse detected; session revoked")

    user = container.users_repo.get_by_id(str(payload["sub"]))
    if user is None or not user["is_active"]:
        raise UnauthorizedError("User account is inactive")

    pair = _issue_token_pair(container, user, family_id=family_id)
    new_payload = decode_token(pair.refresh_token, container.settings, expected_type="refresh")
    container.refresh_repo.revoke(jti=jti, replaced_by_jti=str(new_payload["jti"]))
    return pair


@router.post("/logout", status_code=204)
def logout(
    body: LogoutRequest,
    container: Annotated[Any, Depends(get_container)],
) -> Response:
    payload = decode_token(body.refresh_token, container.settings, expected_type="refresh")
    container.refresh_repo.revoke_family(str(payload["fam"]))
    return Response(status_code=204)


@router.get("/me", response_model=UserResponse)
def me(
    current_user: Annotated[dict[str, Any], Depends(get_current_user)],
) -> UserResponse:
    return _to_user_response(current_user)
