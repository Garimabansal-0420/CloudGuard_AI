"""Stateful enterprise AWS environment tracking identities, sessions, and defenses."""

from __future__ import annotations

import hashlib
import math
import random
from datetime import datetime
from typing import Any

from .config_loader import CompanyConfig
from .models import ActiveSession, BucketResource, GeoEndpoint, Principal

_BASE32_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    radius = 6371.0
    phi1 = math.radians(lat1)
    phi2 = math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dlambda = math.radians(lon2 - lon1)
    a = math.sin(dphi / 2.0) ** 2 + math.cos(phi1) * math.cos(phi2) * math.sin(dlambda / 2.0) ** 2
    return 2.0 * radius * math.atan2(math.sqrt(a), math.sqrt(1.0 - a))


class WorldState:
    """Maintains causal AWS control-plane and identity state across the simulation window."""

    def __init__(
        self,
        config: CompanyConfig,
        seed: int = 42,
        strict_aws_key_prefixes: bool = False,
    ) -> None:
        self.config = config
        self.seed = seed
        self.rng = random.Random(seed)
        self.strict_aws_key_prefixes = strict_aws_key_prefixes

        self._event_seq = 0
        self._corr_seq = 0
        self._sess_seq = 0
        self._key_seq = 0

        # Defense and logging control plane state
        self.cloudtrail_logging_enabled = True
        self.cloudtrail_gap_windows: list[tuple[datetime, datetime, str]] = []
        self.guardduty_enabled = True
        self.bucket_versioning: dict[str, str] = {b.name: "Enabled" for b in config.buckets}
        self.bucket_policies_modified: set[str] = set()
        self.open_security_groups: set[str] = set()
        self.rogue_iam_users: dict[str, dict[str, Any]] = {}
        self.rogue_iam_roles: dict[str, dict[str, Any]] = {}
        self.rogue_access_keys: dict[str, str] = {}
        self.attached_admin_principals: set[str] = set()
        self.launched_ec2_instances: dict[str, dict[str, Any]] = {}
        self.created_lambdas: dict[str, dict[str, Any]] = {}
        self.scheduled_kms_deletions: set[str] = set()
        self.deleted_snapshots: set[str] = set()
        self.shared_snapshots: dict[str, str] = {}

        # Identity tracking
        self.principals: dict[str, Principal] = {}
        self.employees: list[Principal] = []
        self.service_accounts: list[Principal] = []
        self.last_geo_by_user: dict[str, tuple[datetime, GeoEndpoint]] = {}
        self.sessions_by_key: dict[str, ActiveSession] = {}

        self._init_principals()

    def _deterministic_token(self, label: str, length: int = 14) -> str:
        digest = hashlib.sha256(f"{self.seed}:{label}".encode()).digest()
        out = []
        acc = 0
        bits = 0
        for byte in digest:
            acc = (acc << 8) | byte
            bits += 8
            while bits >= 5 and len(out) < length:
                bits -= 5
                out.append(_BASE32_CHARS[(acc >> bits) & 0x1F])
        return "".join(out)

    def make_access_key(self, tag: str, temporary: bool = False) -> str:
        self._key_seq += 1
        if self.strict_aws_key_prefixes:
            prefix = "ASIA" if temporary else "AKIA"
            suffix_len = 16
        else:
            # Avoid matching real AWS secret-scanning regexes in public git repos.
            prefix = "SIMSIA" if temporary else "SIMKIA"
            suffix_len = 14
        return prefix + self._deterministic_token(f"{tag}:{self._key_seq}", length=suffix_len)

    def next_event_id(self) -> str:
        self._event_seq += 1
        return f"evt-{self._event_seq:07d}"

    def next_request_id(self, salt: str = "") -> str:
        raw = hashlib.sha256(f"{self.seed}:req:{self._event_seq}:{salt}".encode()).hexdigest()
        return f"{raw[0:8]}-{raw[8:12]}-4{raw[13:16]}-a{raw[17:20]}-{raw[20:32]}"

    def next_correlation_id(self, prefix: str = "corr") -> str:
        self._corr_seq += 1
        return f"{prefix}-{self._corr_seq:06d}"

    def next_session_id(self, prefix: str = "sess") -> str:
        self._sess_seq += 1
        return f"{prefix}-{self._sess_seq:06d}"

    def _init_principals(self) -> None:
        cities = self.config.domestic_isp_cities
        for idx, emp in enumerate(self.config.employees_raw, start=1):
            city_info = cities[int(emp["home_city_idx"]) % len(cities)]
            home_ip = f"198.51.100.{100 + idx}"
            home_geo = GeoEndpoint(
                ip=home_ip,
                country=str(city_info["country"]),
                city=str(city_info["city"]),
                asn=str(city_info["asn"]),
                org=str(city_info["org"]),
                lat=float(city_info["lat"]),
                lon=float(city_info["lon"]),
                ip_scope="isp_domestic",
            )
            profile = self.config.role_profiles[str(emp["role"])]
            ua = self.rng.choice(profile.primary_user_agents)
            device_hash = self._deterministic_token(f"dev:{emp['id']}", length=8).lower()
            p = Principal(
                user_id=str(emp["id"]),
                username=str(emp["username"]),
                display_name=str(emp["name"]),
                role=str(emp["role"]),
                department=str(emp["dept"]),
                is_service_account=False,
                office_key=str(emp["office"]),
                home_geo=home_geo,
                device_id=f"dev-{device_hash}",
                primary_user_agent=ua,
                access_key_id=self.make_access_key(str(emp["id"]), temporary=False),
                mfa_enabled=True,
            )
            self.principals[p.user_id] = p
            self.employees.append(p)

        for idx, svc in enumerate(self.config.service_accounts_raw, start=1):
            ip_source = str(svc["ip_source"])
            home_geo = self.resolve_service_geo(ip_source, idx)
            p = Principal(
                user_id=str(svc["id"]),
                username=str(svc["username"]),
                display_name=str(svc["username"]),
                role=str(svc["role"]),
                department=str(svc["dept"]),
                is_service_account=True,
                office_key="automation",
                home_geo=home_geo,
                device_id=f"svc-host-{idx:02d}",
                primary_user_agent=str(svc["user_agent"]),
                access_key_id=self.make_access_key(str(svc["id"]), temporary=True),
                mfa_enabled=False,
                interval_hours=int(svc["interval_hours"]),
                ip_source=ip_source,
            )
            self.principals[p.user_id] = p
            self.service_accounts.append(p)

    def resolve_service_geo(self, ip_source: str, salt: int = 1) -> GeoEndpoint:
        if ip_source == "ci_runner":
            return self.config.ci_runner_endpoints[
                (salt - 1) % len(self.config.ci_runner_endpoints)
            ]
        subnet_map = {
            "internal_etl": ("etl", "10.42.40.15"),
            "internal_app": ("app", "10.42.10.13"),
            "internal_data": ("data", "10.42.20.21"),
            "internal_bastion": ("bastion", "10.42.30.10"),
        }
        _, ip = subnet_map.get(ip_source, ("app", "10.42.10.11"))
        return GeoEndpoint(
            ip=ip,
            country="IN",
            city="Mumbai",
            asn="AS16509",
            org="NovaFin AWS VPC",
            lat=19.0760,
            lon=72.8777,
            ip_scope="internal_vpc",
        )

    def pick_employee_by_role(self, role: str, index: int = 0) -> Principal:
        matches = [e for e in self.employees if e.role == role]
        return matches[index % len(matches)]

    def pick_service(self, username: str) -> Principal:
        for svc in self.service_accounts:
            if svc.username == username:
                return svc
        raise KeyError(f"Unknown service account: {username}")

    def pick_normal_geo(self, principal: Principal) -> GeoEndpoint:
        if principal.is_service_account:
            return principal.home_geo
        roll = self.rng.random()
        if roll < 0.62:
            return self.rng.choice(self.config.office_endpoints[principal.office_key])
        if roll < 0.88:
            return self.rng.choice(self.config.vpn_gateways)
        return principal.home_geo

    def buckets_for_role(self, role: str) -> list[BucketResource]:
        return [b for b in self.config.buckets if role in b.allowed_roles]

    def forbidden_buckets_for_role(self, role: str) -> list[BucketResource]:
        return [b for b in self.config.buckets if role not in b.allowed_roles]

    def is_in_cloudtrail_gap(self, ts: datetime) -> bool:
        return any(start <= ts <= end for start, end, _ in self.cloudtrail_gap_windows)

    def open_session(
        self,
        principal: Principal,
        source_geo: GeoEndpoint,
        user_agent: str,
        created_at: datetime,
        identity_type: str = "IAMUser",
        role_name: str | None = None,
        mfa_authenticated: bool = True,
        access_key_id: str | None = None,
        session_prefix: str = "sess",
    ) -> ActiveSession:
        role_arn = None
        if identity_type == "AssumedRole":
            rname = role_name or (
                self.config.role_profiles[principal.role].iam_role
                if principal.role in self.config.role_profiles
                else principal.username
            )
            role_arn = f"arn:aws:iam::{self.config.aws_account_id}:role/{rname}"
            key_id = access_key_id or self.make_access_key(
                f"sts:{principal.user_id}", temporary=True
            )
        else:
            key_id = access_key_id or principal.access_key_id

        sess = ActiveSession(
            session_id=self.next_session_id(session_prefix),
            principal=principal,
            identity_type=identity_type,
            access_key_id=key_id,
            role_arn=role_arn,
            source_geo=source_geo,
            user_agent=user_agent,
            mfa_authenticated=mfa_authenticated,
            created_at=created_at,
        )
        self.sessions_by_key[sess.session_id] = sess
        return sess

    def update_geo_history(self, user_id: str, ts: datetime, geo: GeoEndpoint) -> float | None:
        prev = self.last_geo_by_user.get(user_id)
        self.last_geo_by_user[user_id] = (ts, geo)
        if prev is None:
            return None
        prev_ts, prev_geo = prev
        delta_hours = abs((ts - prev_ts).total_seconds()) / 3600.0
        if delta_hours <= 0.001:
            return 0.0
        dist_km = haversine_km(prev_geo.lat, prev_geo.lon, geo.lat, geo.lon)
        return dist_km / delta_hours
