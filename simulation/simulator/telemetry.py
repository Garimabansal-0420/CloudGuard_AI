"""Builders for CloudTrail v1.09, VPC Flow Logs v5, Auth/Endpoint, and unified events."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from .models import ActiveSession, EmittedEvent, GeoEndpoint, GroundTruthLabel, Principal
from .world_state import WorldState


def iso_utc(ts: datetime) -> str:
    return ts.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def ua_family(user_agent: str) -> str:
    low = user_agent.lower()
    if "terraform" in low:
        return "terraform"
    if "scoutsuite" in low:
        return "security_scanner"
    if "cloudguardsensor" in low:
        return "sensor"
    if "aws-cli" in low:
        return "aws_cli"
    if "boto3" in low or "botocore" in low:
        return "boto3_sdk"
    if "aws-sdk-go" in low:
        return "aws_sdk_go"
    if "curl" in low:
        return "curl"
    if "chrome" in low or "safari" in low or "edg/" in low or "firefox" in low:
        return "browser"
    if "openssh" in low or "ssh" in low:
        return "ssh_client"
    return "other"


def _build_user_identity(
    state: WorldState,
    session: ActiveSession,
    service_invoker: str | None = None,
) -> dict[str, Any]:
    acct = state.config.aws_account_id
    p = session.principal
    if service_invoker:
        return {"type": "AWSService", "invokedBy": service_invoker}
    if session.identity_type == "AssumedRole" and session.role_arn:
        role_name = session.role_arn.rsplit("/", 1)[-1]
        return {
            "type": "AssumedRole",
            "principalId": f"AROA{p.user_id.upper().replace('-', '')}:{p.username}",
            "arn": f"arn:aws:sts::{acct}:assumed-role/{role_name}/{p.username}",
            "accountId": acct,
            "accessKeyId": session.access_key_id,
            "sessionContext": {
                "sessionIssuer": {
                    "type": "Role",
                    "principalId": f"AROA{role_name.upper()[:12]}",
                    "arn": session.role_arn,
                    "accountId": acct,
                    "userName": role_name,
                },
                "attributes": {
                    "creationDate": iso_utc(session.created_at),
                    "mfaAuthenticated": "true" if session.mfa_authenticated else "false",
                },
            },
        }
    return {
        "type": "IAMUser",
        "principalId": f"AIDA{p.user_id.upper().replace('-', '')}",
        "arn": f"arn:aws:iam::{acct}:user/{p.username}",
        "accountId": acct,
        "accessKeyId": session.access_key_id,
        "userName": p.username,
    }


def make_cloudtrail_event(
    state: WorldState,
    ts: datetime,
    session: ActiveSession,
    service: str,
    event_name: str,
    read_only: bool,
    region: str | None = None,
    resource_arn: str = "",
    resource_type: str = "",
    resource_name: str = "",
    resource_sensitivity: str = "internal",
    request_params: dict[str, Any] | None = None,
    response_elements: dict[str, Any] | None = None,
    status: str = "success",
    error_code: str = "",
    error_message: str = "",
    bytes_in: int = 0,
    bytes_out: int = 0,
    duration_ms: int = 0,
    correlation_id: str = "",
    event_category: str = "Management",
    label: GroundTruthLabel | None = None,
    override_geo: GeoEndpoint | None = None,
    override_ua: str | None = None,
    mfa_used: bool = False,
    tls_version: str = "TLSv1.3",
    respect_trail_gap: bool = True,
) -> EmittedEvent | None:
    if (
        respect_trail_gap
        and event_name not in {"StartLogging", "StopLogging"}
        and state.is_in_cloudtrail_gap(ts)
    ):
        return None

    # Real AWS CloudTrail classifies object-level S3 I/O and Lambda Invoke as Data events.
    if event_category == "Management" and (
        (service == "s3" and event_name in {"GetObject", "PutObject", "DeleteObject"})
        or (service == "lambda" and event_name == "Invoke")
    ):
        event_category = "Data"

    geo = override_geo or session.source_geo
    ua = override_ua or session.user_agent
    use_region = region or state.config.primary_region
    evt_id = state.next_event_id()
    req_id = state.next_request_id(event_name)
    corr = correlation_id or state.next_correlation_id("ct")
    event_source = f"{service}.amazonaws.com"
    event_type = "AwsConsoleSignIn" if event_name == "ConsoleLogin" else "AwsApiCall"
    http_status = (
        200
        if status == "success"
        else (403 if "Denied" in error_code or "Auth" in error_code else 400)
    )

    if bytes_in == 0 and bytes_out == 0:
        bytes_in = state.rng.randint(600, 3200)
        bytes_out = state.rng.randint(1200, 14000) if read_only else state.rng.randint(800, 4800)
    if duration_ms == 0:
        duration_ms = state.rng.randint(25, 340)

    dst_ip = state.config.aws_service_ips.get(service, state.config.aws_service_ips["s3"])
    user_identity = _build_user_identity(state, session)

    ct_record: dict[str, Any] = {
        "eventVersion": "1.09",
        "userIdentity": user_identity,
        "eventTime": iso_utc(ts),
        "eventSource": event_source,
        "eventName": event_name,
        "awsRegion": use_region,
        "sourceIPAddress": geo.ip,
        "userAgent": ua,
        "requestParameters": request_params or {},
        "responseElements": response_elements
        if response_elements is not None
        else (
            {"ConsoleLogin": "Success" if status == "success" else "Failure"}
            if event_name == "ConsoleLogin"
            else {}
        ),
        "requestID": req_id,
        "eventID": evt_id,
        "readOnly": read_only,
        "resources": (
            [{"accountId": state.config.aws_account_id, "type": resource_type, "ARN": resource_arn}]
            if resource_arn
            else []
        ),
        "eventType": event_type,
        "managementEvent": event_category == "Management",
        "recipientAccountId": state.config.aws_account_id,
        "eventCategory": event_category,
        "tlsDetails": {
            "tlsVersion": tls_version,
            "cipherSuite": "TLS_AES_128_GCM_SHA256"
            if tls_version == "TLSv1.3"
            else "ECDHE-RSA-AES128-GCM-SHA256",
            "clientProvidedHostHeader": f"{service}.{use_region}.amazonaws.com",
        },
        "additionalEventData": {
            "MFAUsed": "Yes" if (mfa_used or session.mfa_authenticated) else "No",
            "bytesTransferredIn": bytes_in,
            "bytesTransferredOut": bytes_out,
        },
    }
    if error_code:
        ct_record["errorCode"] = error_code
        ct_record["errorMessage"] = error_message

    gt = label or GroundTruthLabel(
        event_id=evt_id,
        is_anomaly=0,
        is_hard_negative=0,
        anomaly_type="normal",
        mitre_technique="",
        scenario_id="",
        attack_stage="",
        severity_hint="Low",
    )
    if gt.event_id != evt_id:
        gt = GroundTruthLabel(
            event_id=evt_id,
            is_anomaly=gt.is_anomaly,
            is_hard_negative=gt.is_hard_negative,
            anomaly_type=gt.anomaly_type,
            mitre_technique=gt.mitre_technique,
            scenario_id=gt.scenario_id,
            attack_stage=gt.attack_stage,
            severity_hint=gt.severity_hint,
        )

    unified = {
        "event_id": evt_id,
        "event_time": iso_utc(ts),
        "epoch_ms": int(ts.timestamp() * 1000),
        "source": "cloudtrail",
        "event_category": event_category.lower(),
        "event_type": event_type,
        "request_id": req_id,
        "session_id": session.session_id,
        "correlation_id": corr,
        "user_id": session.principal.user_id,
        "user_name": session.principal.username,
        "user_role": session.principal.role,
        "department": session.principal.department,
        "identity_type": session.identity_type,
        "access_key_id": session.access_key_id,
        "mfa_authenticated": int(session.mfa_authenticated),
        "mfa_used": int(mfa_used or session.mfa_authenticated),
        "is_service_account": int(session.principal.is_service_account),
        "event_source": event_source,
        "event_name": event_name,
        "read_only": int(read_only),
        "aws_region": use_region,
        "resource_arn": resource_arn,
        "resource_type": resource_type,
        "resource_name": resource_name,
        "resource_sensitivity": resource_sensitivity,
        "status": status,
        "error_code": error_code,
        "error_message": error_message,
        "http_status": http_status,
        "src_ip": geo.ip,
        "dst_ip": dst_ip,
        "src_port": state.rng.randint(40000, 65000),
        "dst_port": 443,
        "protocol": 6,
        "tcp_flags": 24,
        "flow_action": "ACCEPT" if status == "success" else "REJECT",
        "bytes_in": bytes_in,
        "bytes_out": bytes_out,
        "packets": max(2, (bytes_in + bytes_out) // 900),
        "duration_ms": duration_ms,
        "src_country": geo.country,
        "src_city": geo.city,
        "src_asn": geo.asn,
        "src_lat": geo.lat,
        "src_lon": geo.lon,
        "ip_scope": geo.ip_scope,
        "user_agent": ua,
        "user_agent_family": ua_family(ua),
        "device_id": session.principal.device_id
        if geo.ip_scope
        in {"corporate_office", "corporate_vpn", "isp_domestic", "internal_vpc", "ci_runner"}
        else "unknown-device",
        "tls_version": tls_version,
        "auth_method": "console_sso"
        if event_name == "ConsoleLogin"
        else ("sts_token" if session.identity_type == "AssumedRole" else "access_key"),
        "process_name": "",
        "command_summary": "",
        "target_path": "",
    }
    return EmittedEvent(sort_time=ts, unified=unified, label=gt, cloudtrail_record=ct_record)


def make_vpc_flow_event(
    state: WorldState,
    ts: datetime,
    principal: Principal | None,
    src_geo: GeoEndpoint,
    dst_ip: str,
    dst_port: int,
    bytes_in: int,
    bytes_out: int,
    packets: int,
    duration_ms: int,
    action: str = "ACCEPT",
    protocol: int = 6,
    tcp_flags: int = 24,
    flow_direction: str = "egress",
    interface_id: str = "eni-0f1a2b3c4d5e60101",
    correlation_id: str = "",
    session_id: str = "",
    resource_name: str = "",
    resource_sensitivity: str = "internal",
    label: GroundTruthLabel | None = None,
) -> EmittedEvent:
    evt_id = state.next_event_id()
    corr = correlation_id or state.next_correlation_id("net")
    src_port = state.rng.randint(36000, 64500)
    start_sec = int(ts.timestamp())
    end_sec = start_sec + max(1, duration_ms // 1000)
    total_bytes = bytes_in + bytes_out
    in_pkts = max(1, packets // 2)
    out_pkts = max(1, packets - in_pkts)

    vpc_rec = {
        "event_id": evt_id,
        "version": 5,
        "account-id": state.config.aws_account_id,
        "interface-id": interface_id,
        "srcaddr": src_geo.ip,
        "dstaddr": dst_ip,
        "srcport": src_port,
        "dstport": dst_port,
        "protocol": protocol,
        "packets": packets,
        "bytes": total_bytes,
        "start": start_sec,
        "end": end_sec,
        "action": action,
        "log-status": "OK",
        "pkt-srcaddr": src_geo.ip,
        "pkt-dstaddr": dst_ip,
        "flow-direction": flow_direction,
        "tcp-flags": tcp_flags,
        "duration-ms": duration_ms,
        "in-bytes": bytes_in,
        "out-bytes": bytes_out,
        "in-pkts": in_pkts,
        "out-pkts": out_pkts,
    }

    gt = label or GroundTruthLabel(
        event_id=evt_id,
        is_anomaly=0,
        is_hard_negative=0,
        anomaly_type="normal",
        mitre_technique="",
        scenario_id="",
        attack_stage="",
        severity_hint="Low",
    )
    if gt.event_id != evt_id:
        gt = GroundTruthLabel(
            event_id=evt_id,
            is_anomaly=gt.is_anomaly,
            is_hard_negative=gt.is_hard_negative,
            anomaly_type=gt.anomaly_type,
            mitre_technique=gt.mitre_technique,
            scenario_id=gt.scenario_id,
            attack_stage=gt.attack_stage,
            severity_hint=gt.severity_hint,
        )

    unified = {
        "event_id": evt_id,
        "event_time": iso_utc(ts),
        "epoch_ms": int(ts.timestamp() * 1000),
        "source": "vpc_flow",
        "event_category": "network",
        "event_type": "NetworkFlow",
        "request_id": state.next_request_id("flow"),
        "session_id": session_id,
        "correlation_id": corr,
        "user_id": principal.user_id if principal else "unknown",
        "user_name": principal.username if principal else "external-scanner",
        "user_role": principal.role if principal else "External",
        "department": principal.department if principal else "External",
        "identity_type": "NetworkHost",
        "access_key_id": "",
        "mfa_authenticated": 0,
        "mfa_used": 0,
        "is_service_account": int(principal.is_service_account) if principal else 0,
        "event_source": "vpcflow.amazonaws.com",
        "event_name": f"Flow_{flow_direction}_{action}",
        "read_only": 1,
        "aws_region": state.config.primary_region,
        "resource_arn": f"arn:aws:ec2:{state.config.primary_region}:{state.config.aws_account_id}:network-interface/{interface_id}",
        "resource_type": "AWS::EC2::NetworkInterface",
        "resource_name": resource_name or interface_id,
        "resource_sensitivity": resource_sensitivity,
        "status": "success" if action == "ACCEPT" else "failure",
        "error_code": "" if action == "ACCEPT" else "FLOW_REJECTED",
        "error_message": "" if action == "ACCEPT" else "Blocked by security group or NACL",
        "http_status": 0,
        "src_ip": src_geo.ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": protocol,
        "tcp_flags": tcp_flags,
        "flow_action": action,
        "bytes_in": bytes_in,
        "bytes_out": bytes_out,
        "packets": packets,
        "duration_ms": duration_ms,
        "src_country": src_geo.country,
        "src_city": src_geo.city,
        "src_asn": src_geo.asn,
        "src_lat": src_geo.lat,
        "src_lon": src_geo.lon,
        "ip_scope": src_geo.ip_scope,
        "user_agent": "",
        "user_agent_family": "network",
        "device_id": principal.device_id if principal else "external-host",
        "tls_version": "",
        "auth_method": "",
        "process_name": "",
        "command_summary": "",
        "target_path": "",
    }
    return EmittedEvent(sort_time=ts, unified=unified, label=gt, vpc_flow_record=vpc_rec)


def make_auth_endpoint_event(
    state: WorldState,
    ts: datetime,
    principal: Principal,
    src_geo: GeoEndpoint,
    event_name: str,
    event_category: str,
    status: str = "success",
    auth_method: str = "sso_oidc",
    mfa_used: bool = True,
    user_agent: str = "",
    process_name: str = "",
    command_summary: str = "",
    target_path: str = "",
    bytes_out: int = 0,
    error_code: str = "",
    error_message: str = "",
    session_id: str = "",
    correlation_id: str = "",
    device_id: str = "",
    label: GroundTruthLabel | None = None,
) -> EmittedEvent:
    evt_id = state.next_event_id()
    corr = correlation_id or state.next_correlation_id("ep")
    ua = user_agent or principal.primary_user_agent
    dev = device_id or (
        principal.device_id
        if src_geo.ip_scope
        in {"corporate_office", "corporate_vpn", "isp_domestic", "internal_vpc", "ci_runner"}
        else "unknown-device"
    )
    ep_rec = {
        "event_id": evt_id,
        "event_time": iso_utc(ts),
        "user_id": principal.user_id,
        "username": principal.username,
        "role": principal.role,
        "department": principal.department,
        "event_category": event_category,
        "event_name": event_name,
        "status": status,
        "auth_method": auth_method,
        "mfa_used": mfa_used,
        "src_ip": src_geo.ip,
        "src_country": src_geo.country,
        "src_city": src_geo.city,
        "src_asn": src_geo.asn,
        "ip_scope": src_geo.ip_scope,
        "device_id": dev,
        "user_agent": ua,
        "process_name": process_name,
        "command_summary": command_summary,
        "target_path": target_path,
        "bytes_out": bytes_out,
        "error_code": error_code,
        "error_message": error_message,
        "session_id": session_id,
        "correlation_id": corr,
    }

    gt = label or GroundTruthLabel(
        event_id=evt_id,
        is_anomaly=0,
        is_hard_negative=0,
        anomaly_type="normal",
        mitre_technique="",
        scenario_id="",
        attack_stage="",
        severity_hint="Low",
    )
    if gt.event_id != evt_id:
        gt = GroundTruthLabel(
            event_id=evt_id,
            is_anomaly=gt.is_anomaly,
            is_hard_negative=gt.is_hard_negative,
            anomaly_type=gt.anomaly_type,
            mitre_technique=gt.mitre_technique,
            scenario_id=gt.scenario_id,
            attack_stage=gt.attack_stage,
            severity_hint=gt.severity_hint,
        )

    unified = {
        "event_id": evt_id,
        "event_time": iso_utc(ts),
        "epoch_ms": int(ts.timestamp() * 1000),
        "source": "auth_endpoint",
        "event_category": event_category,
        "event_type": "IdentityOrEndpoint",
        "request_id": state.next_request_id(event_name),
        "session_id": session_id,
        "correlation_id": corr,
        "user_id": principal.user_id,
        "user_name": principal.username,
        "user_role": principal.role,
        "department": principal.department,
        "identity_type": "EmployeeEndpoint" if not principal.is_service_account else "ServiceHost",
        "access_key_id": "",
        "mfa_authenticated": int(mfa_used),
        "mfa_used": int(mfa_used),
        "is_service_account": int(principal.is_service_account),
        "event_source": "idp.novafin-cloud.example"
        if event_category == "auth"
        else "edr.novafin-cloud.example",
        "event_name": event_name,
        "read_only": int(event_name in {"SSOLogin", "VPNConnect", "VPNDisconnect", "MFAVerify"}),
        "aws_region": state.config.primary_region,
        "resource_arn": f"arn:novafin:endpoint::{state.config.aws_account_id}:device/{dev}",
        "resource_type": "Enterprise::Endpoint"
        if event_category == "endpoint"
        else "Enterprise::IdP",
        "resource_name": target_path or process_name or auth_method,
        "resource_sensitivity": "confidential"
        if ("kyc" in target_path or "payroll" in target_path or "hr" in target_path)
        else "internal",
        "status": status,
        "error_code": error_code,
        "error_message": error_message,
        "http_status": 200 if status == "success" else 401,
        "src_ip": src_geo.ip,
        "dst_ip": state.config.aws_service_ips["docs_saas"]
        if event_category == "endpoint"
        else state.config.office_endpoints["bengaluru_hq"][0].ip,
        "src_port": state.rng.randint(41000, 64000),
        "dst_port": 443,
        "protocol": 6,
        "tcp_flags": 24,
        "flow_action": "ACCEPT" if status == "success" else "REJECT",
        "bytes_in": state.rng.randint(400, 1800),
        "bytes_out": bytes_out or state.rng.randint(400, 2200),
        "packets": max(2, (bytes_out + 1200) // 1000),
        "duration_ms": state.rng.randint(15, 280),
        "src_country": src_geo.country,
        "src_city": src_geo.city,
        "src_asn": src_geo.asn,
        "src_lat": src_geo.lat,
        "src_lon": src_geo.lon,
        "ip_scope": src_geo.ip_scope,
        "user_agent": ua,
        "user_agent_family": ua_family(ua),
        "device_id": dev,
        "tls_version": "TLSv1.3",
        "auth_method": auth_method,
        "process_name": process_name,
        "command_summary": command_summary,
        "target_path": target_path,
    }
    return EmittedEvent(sort_time=ts, unified=unified, label=gt, auth_endpoint_record=ep_rec)
