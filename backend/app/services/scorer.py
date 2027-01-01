"""Pluggable threat scorer supporting day-1 multi-signal rules and joblib ML models."""

from __future__ import annotations

import json
import math
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, Protocol

RiskLevel = Literal["Low", "Medium", "High"]

_UNEXPECTED_REGIONS = frozenset({"eu-west-3", "ap-northeast-1", "sa-east-1", "af-south-1"})
_MINING_PORTS = frozenset({3333, 4444, 14444, 5555, 8333})
_DESTRUCTIVE_ACTIONS = frozenset(
    {
        "StopLogging",
        "DeleteTrail",
        "DeactivateMFADevice",
        "UpdateDetector",
        "PutBucketVersioning",
        "DeleteDBSnapshot",
        "ScheduleKeyDeletion",
        "ModifyDBSnapshotAttribute",
        "AuthorizeSecurityGroupIngress",
    }
)
_PRIVESC_ACTIONS = frozenset(
    {"CreateUser", "CreateRole", "CreateAccessKey", "AttachUserPolicy", "AttachRolePolicy"}
)
_DISCOVERY_ACTIONS = frozenset(
    {"ListUsers", "ListRoles", "ListAttachedUserPolicies", "ListSecrets"}
)
_HIGH_SENSITIVITY_BUCKETS = frozenset(
    {
        "novafin-prod-kyc-pii",
        "novafin-prod-payroll",
        "novafin-hr-records",
        "novafin-prod-backups",
        "novafin-finance-invoices",
    }
)
_ROLE_ALLOWED_BUCKETS: dict[str, frozenset[str]] = {
    "Developer": frozenset(
        {"novafin-eng-artifacts", "novafin-staging-logs", "novafin-public-assets"}
    ),
    "DevOps": frozenset(
        {
            "novafin-eng-artifacts",
            "novafin-staging-logs",
            "novafin-analytics-warehouse",
            "novafin-prod-kyc-pii",
            "novafin-prod-backups",
            "novafin-cloudtrail-logs",
            "novafin-public-assets",
        }
    ),
    "DataAnalyst": frozenset(
        {"novafin-staging-logs", "novafin-analytics-warehouse", "novafin-public-assets"}
    ),
    "Finance": frozenset(
        {"novafin-finance-invoices", "novafin-prod-payroll", "novafin-public-assets"}
    ),
    "HR": frozenset({"novafin-hr-records", "novafin-prod-payroll", "novafin-public-assets"}),
    "Intern": frozenset({"novafin-eng-artifacts", "novafin-staging-logs", "novafin-public-assets"}),
    "ServiceCI": frozenset(
        {"novafin-eng-artifacts", "novafin-staging-logs", "novafin-public-assets"}
    ),
    "ServiceETL": frozenset(
        {"novafin-staging-logs", "novafin-analytics-warehouse", "novafin-prod-kyc-pii"}
    ),
    "ServiceBilling": frozenset({"novafin-finance-invoices"}),
    "ServiceBackup": frozenset({"novafin-prod-backups"}),
    "ServiceAudit": frozenset({"novafin-staging-logs", "novafin-cloudtrail-logs"}),
}


@dataclass(frozen=True)
class ScoreResult:
    score: float
    level: RiskLevel
    mitre_technique: str
    reasons: list[str]
    scorer_mode: str


class ThreatScorer(Protocol):
    mode: str

    def score(self, event: dict[str, Any], context: dict[str, Any]) -> ScoreResult: ...


def _haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    r = 6371.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.atan2(math.sqrt(a), math.sqrt(1 - a))


def _ist_hour(event_time: str) -> float:
    dt = datetime.strptime(event_time, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    total_min = (dt.hour * 60 + dt.minute + 330) % 1440
    return total_min / 60.0


def _tier(score: float, med: float, high: float) -> RiskLevel:
    if score >= high:
        return "High"
    if score >= med:
        return "Medium"
    return "Low"


class HeuristicThreatScorer:
    """Transparent multi-signal UEBA and cloud-security scorer calibrated to cut false positives."""

    mode = "heuristic_v1"

    def __init__(self, threshold_medium: float = 40.0, threshold_high: float = 70.0) -> None:
        self.threshold_medium = threshold_medium
        self.threshold_high = threshold_high

    def score(self, event: dict[str, Any], context: dict[str, Any]) -> ScoreResult:
        points = 0.0
        reasons: list[str] = []
        mitre = ""

        name = str(event.get("event_name", ""))
        src = str(event.get("source", ""))
        role = str(event.get("user_role", ""))
        ip_scope = str(event.get("ip_scope", ""))
        region = str(event.get("aws_region", ""))
        resource = str(event.get("resource_name", ""))
        sensitivity = str(event.get("resource_sensitivity", "internal"))
        status = str(event.get("status", "success"))
        bytes_out = int(event.get("bytes_out", 0))
        dst_port = int(event.get("dst_port", 0))
        is_svc = bool(int(event.get("is_service_account", 0)))
        ua = str(event.get("user_agent", "")).lower()
        cmd = str(event.get("command_summary", "")).lower()
        proc = str(event.get("process_name", "")).lower()
        mfa = bool(int(event.get("mfa_authenticated", 0)))
        flow_action = str(event.get("flow_action", "ACCEPT"))
        tcp_flags = int(event.get("tcp_flags", 0))

        hour_ist = _ist_hour(str(event["event_time"]))
        is_off_hours = hour_ist < 7.0 or hour_ist >= 20.5
        is_untrusted_ip = ip_scope in {"external_hosting", "anonymous_proxy"}
        is_trusted_corp = ip_scope in {"corporate_office", "corporate_vpn", "internal_vpc"}
        is_terraform = "terraform" in ua
        is_scanner = "scoutsuite" in ua or role == "ServiceAudit"

        # 1. Impossible travel check using causal prior SSO login
        last_sso = context.get("last_sso_login")
        if name == "SSOLogin" and status == "success" and last_sso is not None:
            prev_ms = int(last_sso["epoch_ms"])
            cur_ms = int(event["epoch_ms"])
            delta_h = (cur_ms - prev_ms) / 3_600_000.0
            if 0.0 < delta_h < 6.0:
                prev_raw = json.loads(last_sso["raw_json"])
                dist = _haversine_km(
                    float(prev_raw.get("src_lat", 0.0)),
                    float(prev_raw.get("src_lon", 0.0)),
                    float(event.get("src_lat", 0.0)),
                    float(event.get("src_lon", 0.0)),
                )
                if dist > 600.0 and (dist / delta_h) > 900.0:
                    points += 82.0
                    mitre = mitre or "T1078.004"
                    reasons.append(
                        f"Impossible travel detected ({dist:.0f} km in {delta_h * 60:.0f} min)"
                    )

        # 2. Untrusted proxy or hosting IP for cloud/auth calls
        if is_untrusted_ip:
            if name == "SSOLogin" and status == "failure":
                points += 46.0
                mitre = mitre or "T1110.004"
                reasons.append("Failed login from external hosting or anonymous proxy IP")
            else:
                points += 38.0
                mitre = mitre or "T1078.004"
                reasons.append(
                    f"Activity originated from {ip_scope} IP ({event.get('src_country')})"
                )

        # 3. CI/CD supply-chain deviation (service account from unexpected non-runner IP)
        if is_svc and role == "ServiceCI" and ip_scope != "ci_runner":
            points += 68.0
            mitre = mitre or "T1195"
            reasons.append("CI deployment role invoked outside approved managed runner IPs")

        # 4. Defense evasion and destructive control-plane operations
        if name in _DESTRUCTIVE_ACTIONS:
            if is_terraform and is_trusted_corp and name == "AuthorizeSecurityGroupIngress":
                points += 15.0
            else:
                points += 56.0
                if name in {"StopLogging", "DeleteTrail"}:
                    mitre = "T1562.008"
                elif name in {"DeactivateMFADevice", "UpdateDetector"}:
                    mitre = "T1562.006"
                elif name == "AuthorizeSecurityGroupIngress":
                    mitre = "T1562.007"
                elif name == "ScheduleKeyDeletion":
                    mitre = "T1486"
                elif name == "ModifyDBSnapshotAttribute":
                    mitre = "T1537"
                else:
                    mitre = "T1490"
                reasons.append(f"High-impact security control action: {name}")

        if name == "DeleteObject" and resource == "novafin-prod-backups" and not is_svc:
            points += 62.0
            mitre = "T1485"
            reasons.append("Manual object deletion targeting backup bucket")

        if name == "PutBucketPolicy" and not is_terraform:
            points += 54.0
            mitre = "T1537"
            reasons.append("Bucket policy modified outside approved IaC workflow")

        # 5. Privilege escalation and persistence
        if name in _PRIVESC_ACTIONS and not is_terraform:
            points += 52.0
            mitre = "T1098.003" if "Attach" in name else "T1098"
            reasons.append(f"IAM identity or privilege modification: {name}")

        # 6. Cross-role AssumeRole chaining and secrets harvesting
        if name == "AssumeRole" and (
            is_untrusted_ip or (role == "Developer" and "Prod" in resource)
        ):
            points += 48.0
            mitre = "T1550.001"
            reasons.append(f"Anomalous cross-role assumption targeting {resource}")

        if name in {"GetSecretValue", "GetParametersByPath"} and sensitivity == "restricted":
            points += 46.0
            mitre = "T1555.006"
            reasons.append(f"Restricted secret access: {resource}")

        # 7. Discovery bursts (discount authorized ServiceAudit scanner)
        if name in _DISCOVERY_ACTIONS and not is_scanner and (is_untrusted_ip or is_off_hours):
            points += 34.0
            mitre = mitre if mitre.startswith(("T1098", "T1555")) else "T1580"
            reasons.append(f"Unusual infrastructure discovery call: {name}")

        # 8. Unexpected region compute launches & cryptomining pools
        if region in _UNEXPECTED_REGIONS and name in {"RunInstances", "CreateFunction20150331"}:
            points += 64.0
            mitre = "T1648" if "Function" in name else "T1496"
            reasons.append(f"Compute launch in unapproved region {region}")

        if src == "vpc_flow" and dst_port in _MINING_PORTS:
            points += 76.0
            mitre = "T1496"
            reasons.append(f"Outbound flow to known mining pool port {dst_port}")

        # 9. Internal SYN port scan detection
        if src == "vpc_flow" and tcp_flags == 2 and flow_action == "REJECT":
            points += 48.0
            mitre = "T1046"
            reasons.append(f"Rejected internal SYN probe targeting port {dst_port}")

        # 10. Out-of-role restricted bucket reads (catches gradual corporate-IP insider!)
        allowed_buckets = _ROLE_ALLOWED_BUCKETS.get(role)
        if (
            name == "GetObject"
            and status == "success"
            and resource in _HIGH_SENSITIVITY_BUCKETS
            and allowed_buckets is not None
            and resource not in allowed_buckets
        ):
            points += 52.0 if not is_off_hours else 64.0
            mitre = mitre or "T1530"
            reasons.append(f"Out-of-role successful read from restricted bucket {resource}")

        # 11. Large outbound exfiltration to external non-AWS destinations
        dst_ip = str(event.get("dst_ip", ""))
        is_external_dst = dst_ip.startswith("203.0.113.") or (
            dst_ip != "" and not dst_ip.startswith(("10.42.", "192.0.2.", "198.51.100."))
        )
        if src == "vpc_flow" and bytes_out >= 50_000_000 and is_external_dst:
            points += 58.0
            mitre = "T1048"
            reasons.append(f"High-volume external egress ({bytes_out / 1_000_000:.1f} MB)")

        if name == "GetObject" and bytes_out >= 15_000_000 and is_untrusted_ip:
            points += 42.0
            mitre = mitre or "T1530"
            reasons.append(f"Bulk S3 download ({bytes_out / 1_000_000:.1f} MB) from untrusted IP")

        # 12. Endpoint defense evasion, staging, and curl exfiltration
        if src == "auth_endpoint":
            if "update-detector" in cmd or "stop-logging" in cmd:
                points += 78.0
                mitre = mitre or "T1562.006"
                reasons.append("Endpoint CLI command attempted to disable cloud defenses")
            elif proc == "tar" and bytes_out >= 50_000_000:
                points += 56.0
                mitre = mitre or "T1074.001"
                reasons.append("Large sensitive archive staged locally")
            elif proc == "curl" and bytes_out >= 50_000_000:
                points += 74.0
                mitre = mitre or "T1567"
                reasons.append("Large archive uploaded via curl to external endpoint")

        # 13. Contextual modifiers (off-hours + missing MFA on risky actions)
        if points >= 20.0 and is_off_hours and not is_svc:
            points += 10.0
            reasons.append("Occurred outside standard IST business hours")
        if points >= 20.0 and not mfa and not is_svc and src == "cloudtrail":
            points += 8.0
            reasons.append("Session lacked MFA authentication")

        # Explicitly keep routine trusted corporate/VPN SRE and ETL activity low risk.
        if points > 0 and is_trusted_corp and is_terraform and not is_untrusted_ip:
            points *= 0.4

        final_score = round(min(100.0, max(0.0, points)), 2)
        level = _tier(final_score, self.threshold_medium, self.threshold_high)
        if not reasons:
            reasons.append("Matches baseline behavioral profile")
        return ScoreResult(
            score=final_score,
            level=level,
            mitre_technique=mitre if level != "Low" else "",
            reasons=reasons,
            scorer_mode=self.mode,
        )


class SklearnModelScorer:
    """Optional drop-in scorer blending a trained joblib artifact with rule explanations."""

    def __init__(
        self,
        model_path: Path,
        fallback: HeuristicThreatScorer,
        blend_weight: float = 0.65,
    ) -> None:
        import joblib

        self.model = joblib.load(model_path)
        self.fallback = fallback
        self.blend_weight = blend_weight
        self.mode = f"hybrid_ml({model_path.name})"

    def _extract_numeric(self, event: dict[str, Any]) -> list[list[float]]:
        return [
            [
                float(event.get("mfa_authenticated", 0)),
                float(event.get("read_only", 1)),
                float(event.get("bytes_in", 0)),
                float(event.get("bytes_out", 0)),
                float(event.get("packets", 0)),
                float(event.get("duration_ms", 0)),
                float(event.get("dst_port", 0)),
            ]
        ]

    def score(self, event: dict[str, Any], context: dict[str, Any]) -> ScoreResult:
        base = self.fallback.score(event, context)
        features = self._extract_numeric(event)
        if hasattr(self.model, "predict_proba"):
            prob = float(self.model.predict_proba(features)[0][1])
            ml_score = prob * 100.0
        else:
            raw = float(self.model.decision_function(features)[0])
            ml_score = 100.0 / (1.0 + math.exp(5.0 * raw))
        blended = round(
            min(
                100.0,
                max(0.0, self.blend_weight * ml_score + (1.0 - self.blend_weight) * base.score),
            ),
            2,
        )
        level = _tier(blended, self.fallback.threshold_medium, self.fallback.threshold_high)
        reasons = list(base.reasons)
        reasons.append(f"ML anomaly score: {ml_score:.1f}/100")
        return ScoreResult(
            score=blended,
            level=level,
            mitre_technique=base.mitre_technique if level != "Low" else "",
            reasons=reasons,
            scorer_mode=self.mode,
        )


def build_scorer(
    model_path: str,
    blend_weight: float,
    threshold_medium: float,
    threshold_high: float,
) -> ThreatScorer:
    base = HeuristicThreatScorer(threshold_medium=threshold_medium, threshold_high=threshold_high)
    if model_path:
        path = Path(model_path)
        if path.is_file():
            return SklearnModelScorer(model_path=path, fallback=base, blend_weight=blend_weight)
    return base
