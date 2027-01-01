"""End-to-end API, security, RBAC, correlation, ML hook, and rate-limit tests."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import joblib
import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sklearn.ensemble import IsolationForest

from app.core.config import Settings
from app.main import create_app


def _make_settings(tmp_path: Path, **overrides: Any) -> Settings:
    defaults: dict[str, Any] = {
        "app_env": "test",
        "database_path": tmp_path / "test.db",
        "jwt_secret_key": "test-jwt-secret-key-with-plenty-of-entropy-123456",
        "ingest_api_key": "test-ingest-api-key-value-987654",
        "rate_limit_default_per_minute": 500,
        "rate_limit_auth_per_minute": 50,
        "rate_limit_ingest_per_minute": 500,
    }
    defaults.update(overrides)
    return Settings(**defaults)


def _sample_event(
    event_id: str,
    event_time: str = "2026-12-18T21:42:00Z",
    epoch_ms: int = 1797630120000,
    **overrides: Any,
) -> dict[str, Any]:
    base: dict[str, Any] = {
        "event_id": event_id,
        "event_time": event_time,
        "epoch_ms": epoch_ms,
        "source": "cloudtrail",
        "event_category": "management",
        "event_type": "AwsApiCall",
        "correlation_id": "corr-100",
        "session_id": "sess-100",
        "user_id": "emp-103",
        "user_name": "rohan.verma",
        "user_role": "Developer",
        "department": "Engineering",
        "event_source": "iam.amazonaws.com",
        "event_name": "ListUsers",
        "aws_region": "ap-south-1",
        "resource_name": "iam-directory",
        "resource_sensitivity": "confidential",
        "status": "success",
        "src_ip": "198.51.100.10",
        "dst_ip": "192.0.2.11",
        "dst_port": 443,
        "src_country": "IN",
        "src_lat": 12.9716,
        "src_lon": 77.5946,
        "ip_scope": "corporate_office",
        "bytes_in": 1200,
        "bytes_out": 4200,
        "mfa_authenticated": 1,
    }
    base.update(overrides)
    return base


def test_production_settings_reject_dev_placeholders(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        Settings(app_env="production", database_path=tmp_path / "prod.db")


def test_health_readiness_and_security_headers(tmp_path: Path) -> None:
    app = create_app(_make_settings(tmp_path))
    with TestClient(app) as client:
        live = client.get("/healthz")
        assert live.status_code == 200
        assert live.json() == {"status": "ok"}
        assert live.headers["X-Content-Type-Options"] == "nosniff"
        assert live.headers["X-Frame-Options"] == "DENY"
        assert live.headers["X-Request-ID"].startswith("req-")

        ready = client.get("/readyz")
        assert ready.status_code == 200
        assert ready.json()["database"] == "ok"
        assert ready.json()["playbooks_loaded"] >= 20


def test_auth_rotation_reuse_detection_and_rbac(tmp_path: Path) -> None:
    app = create_app(_make_settings(tmp_path))
    with TestClient(app) as client:
        # First registered account becomes admin.
        admin_reg = client.post(
            "/api/v1/auth/register",
            json={
                "email": "admin@novafin.example",
                "full_name": "Admin User",
                "password": "StrongPassword123!",
            },
        )
        assert admin_reg.status_code == 201
        assert admin_reg.headers["Cache-Control"] == "no-store"
        admin_tokens = admin_reg.json()
        assert admin_tokens["user"]["role"] == "admin"

        # Duplicate email fails with 409 envelope.
        dup = client.post(
            "/api/v1/auth/register",
            json={
                "email": "admin@novafin.example",
                "full_name": "Dup User",
                "password": "StrongPassword123!",
            },
        )
        assert dup.status_code == 409
        assert dup.json()["error"]["code"] == "conflict"

        # Second account defaults to viewer.
        viewer_reg = client.post(
            "/api/v1/auth/register",
            json={
                "email": "viewer@novafin.example",
                "full_name": "Viewer User",
                "password": "ViewerPassword123!",
            },
        )
        assert viewer_reg.status_code == 201
        viewer_token = viewer_reg.json()["access_token"]
        assert viewer_reg.json()["user"]["role"] == "viewer"

        # Rotate refresh token once, then replay the old refresh token.
        old_refresh = admin_tokens["refresh_token"]
        rotated = client.post("/api/v1/auth/refresh", json={"refresh_token": old_refresh})
        assert rotated.status_code == 200
        new_refresh = rotated.json()["refresh_token"]
        assert new_refresh != old_refresh

        reused = client.post("/api/v1/auth/refresh", json={"refresh_token": old_refresh})
        assert reused.status_code == 401

        # Token family revocation invalidates the newer token as well.
        after_reuse = client.post("/api/v1/auth/refresh", json={"refresh_token": new_refresh})
        assert after_reuse.status_code == 401

        # Viewer cannot push events or update alerts.
        blocked_ingest = client.post(
            "/ingest",
            headers={"Authorization": f"Bearer {viewer_token}"},
            json=_sample_event("evt-v1"),
        )
        assert blocked_ingest.status_code == 403

        # Re-login as admin succeeds and returns profile.
        login = client.post(
            "/api/v1/auth/login",
            json={"email": "admin@novafin.example", "password": "StrongPassword123!"},
        )
        assert login.status_code == 200
        me = client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {login.json()['access_token']}"},
        )
        assert me.status_code == 200
        assert me.json()["email"] == "admin@novafin.example"


def test_ingest_correlation_alerts_playbooks_metrics_and_chat(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path)
    app = create_app(settings)
    with TestClient(app) as client:
        # Reject unauthenticated ingest.
        assert client.post("/ingest", json=_sample_event("evt-unauth")).status_code == 401

        admin = client.post(
            "/api/v1/auth/register",
            json={
                "email": "soc@novafin.example",
                "full_name": "SOC Lead",
                "password": "SocPassword123!",
            },
        ).json()
        viewer = client.post(
            "/api/v1/auth/register",
            json={
                "email": "read@novafin.example",
                "full_name": "Reader",
                "password": "ReadPassword123!",
            },
        ).json()
        admin_hdr = {"Authorization": f"Bearer {admin['access_token']}"}
        viewer_hdr = {"Authorization": f"Bearer {viewer['access_token']}"}
        key_hdr = {"X-API-Key": settings.ingest_api_key}

        batch = {
            "events": [
                _sample_event(
                    "evt-1", event_name="GetObject", resource_name="novafin-eng-artifacts"
                ),
                _sample_event(
                    "evt-2",
                    event_name="CreateUser",
                    src_ip="203.0.113.66",
                    src_country="NL",
                    ip_scope="anonymous_proxy",
                    mfa_authenticated=0,
                    epoch_ms=1797630180000,
                ),
                _sample_event(
                    "evt-3",
                    event_name="AttachUserPolicy",
                    src_ip="203.0.113.66",
                    src_country="NL",
                    ip_scope="anonymous_proxy",
                    mfa_authenticated=0,
                    epoch_ms=1797630240000,
                ),
            ]
        }
        resp = client.post("/ingest", headers=key_hdr, json=batch)
        assert resp.status_code == 202
        body = resp.json()
        assert body["accepted"] == 3
        assert body["deduplicated"] == 0
        assert body["alerts_created"] == 2

        # Replaying same batch is safely idempotent.
        replay = client.post("/api/v1/ingest", headers=key_hdr, json=batch)
        assert replay.status_code == 202
        assert replay.json()["accepted"] == 0
        assert replay.json()["deduplicated"] == 3
        assert replay.json()["alerts_created"] == 0

        # Both high-risk events correlate into one incident.
        incidents = client.get("/api/v1/incidents", headers=admin_hdr).json()
        assert incidents["total"] == 1
        assert incidents["items"][0]["risk_level"] == "High"
        assert incidents["items"][0]["event_count"] == 2

        alerts = client.get("/api/v1/alerts?risk_level=High", headers=admin_hdr).json()
        assert alerts["total"] == 2
        alert_id = alerts["items"][0]["alert_id"]

        detail = client.get(f"/api/v1/alerts/{alert_id}", headers=admin_hdr).json()
        assert detail["playbook"]["technique_id"] in {"T1098", "T1098.003"}
        assert len(detail["correlated_events"]) == 3

        # Viewer cannot modify alert status; admin can.
        assert (
            client.patch(
                f"/api/v1/alerts/{alert_id}",
                headers=viewer_hdr,
                json={"status": "resolved"},
            ).status_code
            == 403
        )
        patched = client.patch(
            f"/api/v1/alerts/{alert_id}",
            headers=admin_hdr,
            json={"status": "investigating", "resolution_note": "Checking IAM key owner"},
        )
        assert patched.status_code == 200
        assert patched.json()["status"] == "investigating"

        summary = client.get("/api/v1/metrics/summary", headers=admin_hdr).json()
        assert summary["total_events"] == 3
        assert summary["total_alerts"] == 2
        assert summary["open_incidents"] == 1

        timeline = client.get("/api/v1/metrics/timeline", headers=admin_hdr).json()
        assert len(timeline) >= 1
        risky = client.get("/api/v1/metrics/risky-users", headers=admin_hdr).json()
        assert risky[0]["user_id"] == "emp-103"

        playbook = client.get("/api/v1/playbooks/T1098.003")
        assert playbook.status_code == 200
        assert len(playbook.json()["resolution_steps"]) >= 3

        chat_resp = client.post(
            "/api/v1/chat",
            headers=admin_hdr,
            json={"question": "What should I do for this alert?", "alert_id": alert_id},
        )
        assert chat_resp.status_code == 200
        assert alert_id in chat_resp.json()["cited_alert_ids"]
        assert len(chat_resp.json()["suggested_steps"]) >= 2


def test_rate_limiter_enforces_429_and_retry_after(tmp_path: Path) -> None:
    app = create_app(_make_settings(tmp_path, rate_limit_auth_per_minute=2))
    with TestClient(app) as client:
        for _ in range(2):
            client.post(
                "/api/v1/auth/login",
                json={"email": "nobody@novafin.example", "password": "wrong"},
            )
        limited = client.post(
            "/api/v1/auth/login",
            json={"email": "nobody@novafin.example", "password": "wrong"},
        )
        assert limited.status_code == 429
        assert int(limited.headers["Retry-After"]) >= 1
        assert limited.json()["error"]["code"] == "rate_limited"


def test_hybrid_sklearn_joblib_scorer_loads_cleanly(tmp_path: Path) -> None:
    clf = IsolationForest(n_estimators=20, random_state=42)
    clf.fit([[1, 1, 1000, 3000, 5, 100, 443] for _ in range(20)])
    model_file = tmp_path / "iforest.joblib"
    joblib.dump(clf, model_file)

    settings = _make_settings(tmp_path, model_path=str(model_file))
    app = create_app(settings)
    with TestClient(app) as client:
        ready = client.get("/readyz").json()
        assert ready["scorer_mode"] == "hybrid_ml(iforest.joblib)"
        res = client.post(
            "/ingest",
            headers={"X-API-Key": settings.ingest_api_key},
            json=_sample_event("evt-ml-1"),
        )
        assert res.status_code == 202
        assert res.json()["accepted"] == 1
