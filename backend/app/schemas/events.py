"""Telemetry ingestion schemas matching simulation/data/events.ndjson.gz."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class EventIn(BaseModel):
    """Single normalized observable event accepted by POST /ingest."""

    model_config = ConfigDict(extra="ignore")

    event_id: str = Field(min_length=1, max_length=128)
    event_time: str = Field(min_length=10, max_length=64)
    epoch_ms: int = Field(ge=0)
    source: Literal["cloudtrail", "vpc_flow", "auth_endpoint"] = "cloudtrail"
    event_category: str = ""
    event_type: str = ""
    request_id: str = ""
    session_id: str = ""
    correlation_id: str = ""
    user_id: str = Field(default="unknown", max_length=128)
    user_name: str = Field(default="unknown", max_length=128)
    user_role: str = Field(default="Unknown", max_length=64)
    department: str = ""
    identity_type: str = ""
    access_key_id: str = ""
    mfa_authenticated: int = Field(default=0, ge=0, le=1)
    mfa_used: int = Field(default=0, ge=0, le=1)
    is_service_account: int = Field(default=0, ge=0, le=1)
    event_source: str = ""
    event_name: str = Field(min_length=1, max_length=128)
    read_only: int = Field(default=1, ge=0, le=1)
    aws_region: str = ""
    resource_arn: str = ""
    resource_type: str = ""
    resource_name: str = ""
    resource_sensitivity: str = "internal"
    status: Literal["success", "failure"] = "success"
    error_code: str = ""
    error_message: str = ""
    http_status: int = Field(default=200, ge=0, le=599)
    src_ip: str = ""
    dst_ip: str = ""
    src_port: int = Field(default=0, ge=0, le=65535)
    dst_port: int = Field(default=0, ge=0, le=65535)
    protocol: int = Field(default=6, ge=0, le=255)
    tcp_flags: int = Field(default=0, ge=0, le=255)
    flow_action: str = "ACCEPT"
    bytes_in: int = Field(default=0, ge=0)
    bytes_out: int = Field(default=0, ge=0)
    packets: int = Field(default=0, ge=0)
    duration_ms: int = Field(default=0, ge=0)
    src_country: str = ""
    src_city: str = ""
    src_asn: str = ""
    src_lat: float = 0.0
    src_lon: float = 0.0
    ip_scope: str = ""
    user_agent: str = ""
    user_agent_family: str = ""
    device_id: str = ""
    tls_version: str = ""
    auth_method: str = ""
    process_name: str = ""
    command_summary: str = ""
    target_path: str = ""


class BatchIngestRequest(BaseModel):
    events: list[EventIn] = Field(min_length=1, max_length=500)


class IngestEventResult(BaseModel):
    event_id: str
    deduplicated: bool
    risk_score: float
    risk_level: Literal["Low", "Medium", "High"]
    alert_id: str | None = None
    incident_id: str | None = None
    mitre_technique: str = ""


class IngestResponse(BaseModel):
    accepted: int
    deduplicated: int
    alerts_created: int
    results: list[IngestEventResult]
    extra: dict[str, Any] = Field(default_factory=dict)
