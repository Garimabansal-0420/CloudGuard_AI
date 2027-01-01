"""Strict loader and integrity validator for company topology and playbooks."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from .models import (
    BucketResource,
    Ec2Resource,
    GeoEndpoint,
    KmsKeyResource,
    NamedResource,
    RoleProfile,
    SecurityGroupResource,
)


@dataclass(frozen=True)
class CompanyConfig:
    raw: dict[str, Any]
    name: str
    domain: str
    aws_account_id: str
    external_attacker_account_id: str
    primary_region: str
    secondary_region: str
    timezone_name: str
    timezone_offset_minutes: int
    simulation_start_date: str
    default_days: int
    vpc_id: str
    vpc_cidr: str
    cloudtrail_name: str
    guardduty_detector_id: str
    internal_subnets: dict[str, dict[str, str]]
    office_endpoints: dict[str, tuple[GeoEndpoint, ...]]
    vpn_gateways: tuple[GeoEndpoint, ...]
    ci_runner_endpoints: tuple[GeoEndpoint, ...]
    threat_endpoints: dict[str, GeoEndpoint]
    credential_spray_pool: tuple[GeoEndpoint, ...]
    aws_service_ips: dict[str, str]
    domestic_isp_cities: tuple[dict[str, Any], ...]
    buckets: tuple[BucketResource, ...]
    ec2_instances: tuple[Ec2Resource, ...]
    security_groups: tuple[SecurityGroupResource, ...]
    rds_snapshots: tuple[NamedResource, ...]
    secrets: tuple[NamedResource, ...]
    kms_keys: tuple[KmsKeyResource, ...]
    iam_roles: tuple[NamedResource, ...]
    role_profiles: dict[str, RoleProfile]
    employees_raw: tuple[dict[str, Any], ...]
    service_accounts_raw: tuple[dict[str, Any], ...]
    playbooks: dict[str, dict[str, Any]]


def _to_geo(entry: dict[str, Any], ip_override: str | None = None) -> GeoEndpoint:
    return GeoEndpoint(
        ip=ip_override or str(entry["ip"]),
        country=str(entry["country"]),
        city=str(entry["city"]),
        asn=str(entry["asn"]),
        org=str(entry["org"]),
        lat=float(entry["lat"]),
        lon=float(entry["lon"]),
        ip_scope=str(entry["ip_scope"]),
    )


def default_config_dir() -> Path:
    return Path(__file__).resolve().parent.parent / "config"


def load_company_config(
    company_path: Path | None = None,
    playbooks_path: Path | None = None,
) -> CompanyConfig:
    cfg_dir = default_config_dir()
    c_path = company_path or (cfg_dir / "company.yaml")
    p_path = playbooks_path or (cfg_dir / "mitre_playbooks.json")

    raw = yaml.safe_load(c_path.read_text(encoding="utf-8"))
    playbooks = json.loads(p_path.read_text(encoding="utf-8"))

    comp = raw["company"]
    net = raw["network"]
    res = raw["resources"]

    office_endpoints: dict[str, tuple[GeoEndpoint, ...]] = {}
    for key, loc in net["office_locations"].items():
        office_endpoints[key] = tuple(_to_geo(loc, ip_override=ip) for ip in loc["ips"])

    vpn_gateways = tuple(_to_geo(item) for item in net["vpn_gateways"])
    ci_runners = tuple(_to_geo(item) for item in net["ci_runner_ips"])

    threat_raw = net["external_threat_ips"]
    threat_endpoints: dict[str, GeoEndpoint] = {}
    for key, val in threat_raw.items():
        if key in {"credential_spray_pool", "aws_service_endpoint_ips"}:
            continue
        threat_endpoints[key] = _to_geo(val)

    spray_pool = tuple(_to_geo(item) for item in threat_raw["credential_spray_pool"])
    aws_service_ips = {str(k): str(v) for k, v in threat_raw["aws_service_endpoint_ips"].items()}

    buckets = tuple(
        BucketResource(
            name=str(b["name"]),
            sensitivity=str(b["sensitivity"]),
            allowed_roles=tuple(str(r) for r in b["allowed_roles"]),
            region=str(b["region"]),
        )
        for b in res["buckets"]
    )
    ec2_instances = tuple(
        Ec2Resource(
            instance_id=str(e["id"]),
            ip=str(e["ip"]),
            role=str(e["role"]),
            subnet=str(e["subnet"]),
            region=str(e["region"]),
        )
        for e in res["ec2_instances"]
    )
    security_groups = tuple(
        SecurityGroupResource(sg_id=str(sg["id"]), name=str(sg["name"]))
        for sg in res["security_groups"]
    )
    rds_snapshots = tuple(
        NamedResource(name=str(s["id"]), sensitivity=str(s["sensitivity"]))
        for s in res["rds_snapshots"]
    )
    secrets = tuple(
        NamedResource(name=str(s["name"]), sensitivity=str(s["sensitivity"]))
        for s in res["secrets"]
    )
    kms_keys = tuple(
        KmsKeyResource(
            key_id=str(k["id"]),
            alias=str(k["alias"]),
            sensitivity=str(k["sensitivity"]),
        )
        for k in res["kms_keys"]
    )
    iam_roles = tuple(
        NamedResource(name=str(r["name"]), sensitivity=str(r["sensitivity"]))
        for r in res["iam_roles"]
    )

    role_profiles: dict[str, RoleProfile] = {}
    for role_name, data in raw["roles"].items():
        wh = data["work_hours_ist"]
        dr = data["daily_events_range"]
        actions = tuple(
            (str(a[0]), str(a[1]), bool(a[2]), int(a[3])) for a in data["normal_actions"]
        )
        role_profiles[role_name] = RoleProfile(
            name=role_name,
            work_hours_ist=(int(wh[0]), int(wh[1])),
            weekend_prob=float(data["weekend_prob"]),
            daily_events_range=(int(dr[0]), int(dr[1])),
            iam_role=str(data["iam_role"]),
            mfa_rate=float(data["mfa_rate"]),
            primary_user_agents=tuple(str(u) for u in data["primary_user_agents"]),
            normal_services=tuple(str(s) for s in data["normal_services"]),
            normal_actions=actions,
            network_dst_ips=tuple(str(ip) for ip in data["network_dst_ips"]),
        )

    # Referential integrity checks
    for emp in raw["employees"]:
        if emp["role"] not in role_profiles:
            raise ValueError(f"Unknown employee role: {emp['role']}")
        if emp["office"] not in office_endpoints:
            raise ValueError(f"Unknown office location: {emp['office']}")

    known_buckets = {b.name for b in buckets}
    if "novafin-cloudtrail-logs" not in known_buckets:
        raise ValueError("Missing required CloudTrail bucket novafin-cloudtrail-logs")

    return CompanyConfig(
        raw=raw,
        name=str(comp["name"]),
        domain=str(comp["domain"]),
        aws_account_id=str(comp["aws_account_id"]),
        external_attacker_account_id=str(comp["external_attacker_account_id"]),
        primary_region=str(comp["primary_region"]),
        secondary_region=str(comp["secondary_region"]),
        timezone_name=str(comp["timezone_name"]),
        timezone_offset_minutes=int(comp["timezone_offset_minutes"]),
        simulation_start_date=str(comp["simulation_start_date"]),
        default_days=int(comp["default_days"]),
        vpc_id=str(comp["vpc_id"]),
        vpc_cidr=str(comp["vpc_cidr"]),
        cloudtrail_name=str(comp["cloudtrail_name"]),
        guardduty_detector_id=str(comp["guardduty_detector_id"]),
        internal_subnets={
            str(k): {str(sk): str(sv) for sk, sv in v.items()}
            for k, v in net["internal_subnets"].items()
        },
        office_endpoints=office_endpoints,
        vpn_gateways=vpn_gateways,
        ci_runner_endpoints=ci_runners,
        threat_endpoints=threat_endpoints,
        credential_spray_pool=spray_pool,
        aws_service_ips=aws_service_ips,
        domestic_isp_cities=tuple(net["domestic_isp_cities"]),
        buckets=buckets,
        ec2_instances=ec2_instances,
        security_groups=security_groups,
        rds_snapshots=rds_snapshots,
        secrets=secrets,
        kms_keys=kms_keys,
        iam_roles=iam_roles,
        role_profiles=role_profiles,
        employees_raw=tuple(raw["employees"]),
        service_accounts_raw=tuple(raw["service_accounts"]),
        playbooks=playbooks,
    )
