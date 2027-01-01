"""Typed domain models for the CloudGuard AI enterprise simulation engine."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


@dataclass(frozen=True)
class GeoEndpoint:
    ip: str
    country: str
    city: str
    asn: str
    org: str
    lat: float
    lon: float
    ip_scope: str


@dataclass(frozen=True)
class BucketResource:
    name: str
    sensitivity: str
    allowed_roles: tuple[str, ...]
    region: str


@dataclass(frozen=True)
class Ec2Resource:
    instance_id: str
    ip: str
    role: str
    subnet: str
    region: str


@dataclass(frozen=True)
class SecurityGroupResource:
    sg_id: str
    name: str


@dataclass(frozen=True)
class NamedResource:
    name: str
    sensitivity: str


@dataclass(frozen=True)
class KmsKeyResource:
    key_id: str
    alias: str
    sensitivity: str


@dataclass(frozen=True)
class RoleProfile:
    name: str
    work_hours_ist: tuple[int, int]
    weekend_prob: float
    daily_events_range: tuple[int, int]
    iam_role: str
    mfa_rate: float
    primary_user_agents: tuple[str, ...]
    normal_services: tuple[str, ...]
    normal_actions: tuple[tuple[str, str, bool, int], ...]
    network_dst_ips: tuple[str, ...]


@dataclass
class Principal:
    user_id: str
    username: str
    display_name: str
    role: str
    department: str
    is_service_account: bool
    office_key: str
    home_geo: GeoEndpoint
    device_id: str
    primary_user_agent: str
    access_key_id: str
    mfa_enabled: bool = True
    interval_hours: int | None = None
    ip_source: str | None = None


@dataclass
class ActiveSession:
    session_id: str
    principal: Principal
    identity_type: str
    access_key_id: str
    role_arn: str | None
    source_geo: GeoEndpoint
    user_agent: str
    mfa_authenticated: bool
    created_at: datetime


@dataclass
class GroundTruthLabel:
    event_id: str
    is_anomaly: int
    is_hard_negative: int
    anomaly_type: str
    mitre_technique: str
    scenario_id: str
    attack_stage: str
    severity_hint: str


@dataclass
class ScenarioRecord:
    scenario_id: str
    title: str
    kind: str  # "attack" or "benign_confounder"
    mitre_techniques: list[str]
    target_users: list[str]
    start_time: str
    end_time: str
    severity: str
    description: str
    event_ids: list[str] = field(default_factory=list)
    suppressed_during_trail_gap: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class EmittedEvent:
    sort_time: datetime
    unified: dict[str, Any]
    label: GroundTruthLabel
    cloudtrail_record: dict[str, Any] | None = None
    vpc_flow_record: dict[str, Any] | None = None
    auth_endpoint_record: dict[str, Any] | None = None


UNIFIED_COLUMNS: tuple[str, ...] = (
    "event_id",
    "event_time",
    "epoch_ms",
    "source",
    "event_category",
    "event_type",
    "request_id",
    "session_id",
    "correlation_id",
    "user_id",
    "user_name",
    "user_role",
    "department",
    "identity_type",
    "access_key_id",
    "mfa_authenticated",
    "mfa_used",
    "is_service_account",
    "event_source",
    "event_name",
    "read_only",
    "aws_region",
    "resource_arn",
    "resource_type",
    "resource_name",
    "resource_sensitivity",
    "status",
    "error_code",
    "error_message",
    "http_status",
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "protocol",
    "tcp_flags",
    "flow_action",
    "bytes_in",
    "bytes_out",
    "packets",
    "duration_ms",
    "src_country",
    "src_city",
    "src_asn",
    "src_lat",
    "src_lon",
    "ip_scope",
    "user_agent",
    "user_agent_family",
    "device_id",
    "tls_version",
    "auth_method",
    "process_name",
    "command_summary",
    "target_path",
)

VPC_FLOW_COLUMNS: tuple[str, ...] = (
    "event_id",
    "version",
    "account-id",
    "interface-id",
    "srcaddr",
    "dstaddr",
    "srcport",
    "dstport",
    "protocol",
    "packets",
    "bytes",
    "start",
    "end",
    "action",
    "log-status",
    "pkt-srcaddr",
    "pkt-dstaddr",
    "flow-direction",
    "tcp-flags",
    "duration-ms",
    "in-bytes",
    "out-bytes",
    "in-pkts",
    "out-pkts",
)

GROUND_TRUTH_COLUMNS: tuple[str, ...] = (
    "event_id",
    "event_time",
    "user_id",
    "is_anomaly",
    "is_hard_negative",
    "anomaly_type",
    "mitre_technique",
    "scenario_id",
    "attack_stage",
    "severity_hint",
)

FORBIDDEN_UNIFIED_FIELDS: frozenset[str] = frozenset(
    {
        "is_anomaly",
        "is_hard_negative",
        "label",
        "target",
        "anomaly_type",
        "mitre_technique",
        "scenario_id",
        "attack_stage",
        "severity_hint",
        "risk_score",
        "is_attacker",
        "compromised",
        "ground_truth",
    }
)
