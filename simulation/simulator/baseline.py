"""Role-based diurnal enterprise activity generator for normal baseline traffic."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from .config_loader import CompanyConfig
from .models import EmittedEvent, Principal
from .telemetry import make_auth_endpoint_event, make_cloudtrail_event, make_vpc_flow_event
from .world_state import WorldState


def _ist_to_utc(
    base_date: datetime, day_offset: int, hour_ist: float, tz_offset_min: int
) -> datetime:
    ist_dt = base_date + timedelta(days=day_offset, hours=hour_ist)
    return (ist_dt - timedelta(minutes=tz_offset_min)).replace(tzinfo=UTC)


def _sample_work_hour(state: WorldState, start_h: int, end_h: int) -> float:
    """Sample realistic workday time with morning peak, lunch dip, and afternoon peak."""
    roll = state.rng.random()
    if roll < 0.04:
        # Occasional early starter or late evening catch-up
        return (
            state.rng.uniform(max(6.5, start_h - 2.0), start_h)
            if state.rng.random() < 0.45
            else state.rng.uniform(end_h, min(22.5, end_h + 2.5))
        )
    if roll < 0.47:
        return state.rng.uniform(start_h + 0.15, min(13.0, end_h - 2.0))
    if roll < 0.55:
        return state.rng.uniform(13.0, 14.0)
    return state.rng.uniform(14.0, end_h - 0.1)


def _weighted_action(
    state: WorldState, actions: tuple[tuple[str, str, bool, int], ...]
) -> tuple[str, str, bool]:
    total = sum(w for _, _, _, w in actions)
    pick = state.rng.uniform(0.0, total)
    acc = 0.0
    for svc, name, ro, weight in actions:
        acc += weight
        if pick <= acc:
            return svc, name, ro
    svc, name, ro, _ = actions[-1]
    return svc, name, ro


def _resource_for_action(
    state: WorldState, principal: Principal, service: str, event_name: str
) -> tuple[str, str, str, str]:
    acct = state.config.aws_account_id
    region = state.config.primary_region
    if service == "s3":
        if event_name == "ListBuckets":
            return "arn:aws:s3:::*", "AWS::S3::Account", "all-buckets", "internal"
        allowed = state.buckets_for_role(principal.role) or list(state.config.buckets[:2])
        bucket = state.rng.choice(allowed)
        key_suffix = state.rng.choice(
            [
                "reports/daily.parquet",
                "logs/app.json.gz",
                "builds/release.tar.gz",
                "invoices/2026-12.csv",
                "exports/metrics.csv",
            ]
        )
        return (
            f"arn:aws:s3:::{bucket.name}/{key_suffix}",
            "AWS::S3::Object",
            bucket.name,
            bucket.sensitivity,
        )
    if service == "ec2":
        inst = state.rng.choice(state.config.ec2_instances)
        return (
            f"arn:aws:ec2:{region}:{acct}:instance/{inst.instance_id}",
            "AWS::EC2::Instance",
            inst.instance_id,
            "internal",
        )
    if service == "iam":
        role = state.rng.choice(state.config.iam_roles)
        return (
            f"arn:aws:iam::{acct}:role/{role.name}",
            "AWS::IAM::Role",
            role.name,
            role.sensitivity,
        )
    if service == "secretsmanager":
        # Normal developers only access staging webhook secret routinely.
        staging = [s for s in state.config.secrets if s.sensitivity == "internal"]
        sec = staging[0] if staging else state.config.secrets[0]
        return (
            f"arn:aws:secretsmanager:{region}:{acct}:secret:{sec.name}",
            "AWS::SecretsManager::Secret",
            sec.name,
            sec.sensitivity,
        )
    if service == "kms":
        key = state.rng.choice(state.config.kms_keys)
        return (
            f"arn:aws:kms:{region}:{acct}:key/{key.key_id}",
            "AWS::KMS::Key",
            key.alias,
            key.sensitivity,
        )
    if service == "rds":
        snap = state.rng.choice(state.config.rds_snapshots)
        return (
            f"arn:aws:rds:{region}:{acct}:snapshot:{snap.name}",
            "AWS::RDS::DBSnapshot",
            snap.name,
            snap.sensitivity,
        )
    if service == "lambda":
        fn = state.rng.choice(["payments-reconcile", "kyc-doc-parser", "webhook-dispatcher"])
        return (
            f"arn:aws:lambda:{region}:{acct}:function:{fn}",
            "AWS::Lambda::Function",
            fn,
            "internal",
        )
    if service == "logs":
        grp = state.rng.choice(["/aws/app/api-server", "/aws/app/payments", "/aws/lambda/webhook"])
        return (
            f"arn:aws:logs:{region}:{acct}:log-group:{grp}",
            "AWS::Logs::LogGroup",
            grp,
            "internal",
        )
    if service == "cloudwatch":
        return (
            f"arn:aws:cloudwatch:{region}:{acct}:namespace/NovaFinApp",
            "AWS::CloudWatch::Metric",
            "NovaFinApp",
            "internal",
        )
    return (
        f"arn:aws:sts::{acct}:caller-identity",
        "AWS::STS::Identity",
        "caller-identity",
        "internal",
    )


def generate_baseline_events(
    state: WorldState,
    config: CompanyConfig,
    days: int,
    density: float = 1.0,
) -> list[EmittedEvent]:
    """Generate realistic multi-day baseline activity for employees and service accounts."""
    base_date = datetime.strptime(config.simulation_start_date, "%Y-%m-%d")
    events: list[EmittedEvent] = []

    for day in range(days):
        day_date = base_date + timedelta(days=day)
        is_weekend = day_date.weekday() >= 5

        for emp in state.employees:
            profile = config.role_profiles[emp.role]
            if is_weekend and state.rng.random() > profile.weekend_prob:
                continue

            geo = state.pick_normal_geo(emp)
            start_h, end_h = profile.work_hours_ist
            login_hour = _sample_work_hour(state, start_h, end_h - 1)
            login_ts = _ist_to_utc(base_date, day, login_hour, config.timezone_offset_minutes)
            corr = state.next_correlation_id("work")
            mfa_ok = state.rng.random() < profile.mfa_rate

            session = state.open_session(
                principal=emp,
                source_geo=geo,
                user_agent=emp.primary_user_agent,
                created_at=login_ts,
                identity_type="AssumedRole",
                role_name=profile.iam_role,
                mfa_authenticated=mfa_ok,
                session_prefix="work",
            )

            # Rare natural human mistyped password before retrying successfully
            if state.rng.random() < 0.015:
                fail_ts = login_ts - timedelta(seconds=state.rng.randint(15, 75))
                events.append(
                    make_auth_endpoint_event(
                        state,
                        fail_ts,
                        emp,
                        geo,
                        event_name="SSOLogin",
                        event_category="auth",
                        status="failure",
                        auth_method="sso_oidc",
                        mfa_used=False,
                        error_code="INVALID_PASSWORD",
                        error_message="Password verification failed",
                        session_id=session.session_id,
                        correlation_id=corr,
                    )
                )

            events.append(
                make_auth_endpoint_event(
                    state,
                    login_ts,
                    emp,
                    geo,
                    event_name="SSOLogin",
                    event_category="auth",
                    status="success",
                    auth_method="sso_oidc",
                    mfa_used=mfa_ok,
                    session_id=session.session_id,
                    correlation_id=corr,
                )
            )
            state.update_geo_history(emp.user_id, login_ts, geo)

            if geo.ip_scope == "isp_domestic":
                vpn_ts = login_ts + timedelta(seconds=state.rng.randint(20, 120))
                events.append(
                    make_auth_endpoint_event(
                        state,
                        vpn_ts,
                        emp,
                        geo,
                        event_name="VPNConnect",
                        event_category="auth",
                        status="success",
                        auth_method="wireguard_cert",
                        mfa_used=True,
                        session_id=session.session_id,
                        correlation_id=corr,
                    )
                )

            if state.rng.random() < 0.55:
                cl_evt = make_cloudtrail_event(
                    state,
                    login_ts + timedelta(seconds=state.rng.randint(10, 90)),
                    session,
                    service="signin",
                    event_name="ConsoleLogin",
                    read_only=False,
                    resource_arn=f"arn:aws:iam::{config.aws_account_id}:user/{emp.username}",
                    resource_type="AWS::IAM::User",
                    resource_name=emp.username,
                    resource_sensitivity="internal",
                    mfa_used=mfa_ok,
                    correlation_id=corr,
                )
                if cl_evt is not None:
                    events.append(cl_evt)

            lo, hi = profile.daily_events_range
            count = max(6, int(state.rng.randint(lo, hi) * density * (0.45 if is_weekend else 1.0)))

            # Normal daily CloudTrail operations
            for _ in range(count):
                evt_hour = _sample_work_hour(state, max(login_hour, start_h), end_h)
                evt_ts = _ist_to_utc(base_date, day, evt_hour, config.timezone_offset_minutes)
                svc, action, ro = _weighted_action(state, profile.normal_actions)
                arn, rtype, rname, sens = _resource_for_action(state, emp, svc, action)

                status = "success"
                err_code = ""
                err_msg = ""
                # Rare benign AccessDenied mistakes (wrong bucket/region or missing flag)
                if svc == "s3" and action == "GetObject" and state.rng.random() < 0.012:
                    forbidden = state.forbidden_buckets_for_role(emp.role)
                    if forbidden:
                        fb = state.rng.choice(forbidden)
                        arn = f"arn:aws:s3:::{fb.name}/README.txt"
                        rname = fb.name
                        sens = fb.sensitivity
                        status = "failure"
                        err_code = "AccessDenied"
                        err_msg = (
                            f"User is not authorized to perform: s3:GetObject on resource {arn}"
                        )

                bytes_in = state.rng.randint(500, 4000)
                bytes_out = (
                    state.rng.randint(1500, 180_000)
                    if action == "GetObject"
                    else state.rng.randint(700, 16_000)
                )
                cl_evt = make_cloudtrail_event(
                    state,
                    evt_ts,
                    session,
                    service=svc,
                    event_name=action,
                    read_only=ro,
                    region=config.primary_region
                    if state.rng.random() < 0.94
                    else config.secondary_region,
                    resource_arn=arn,
                    resource_type=rtype,
                    resource_name=rname,
                    resource_sensitivity=sens,
                    request_params={"bucketName": rname}
                    if svc == "s3" and rname != "all-buckets"
                    else {},
                    status=status,
                    error_code=err_code,
                    error_message=err_msg,
                    bytes_in=bytes_in,
                    bytes_out=bytes_out,
                    correlation_id=corr,
                )
                if cl_evt is not None:
                    events.append(cl_evt)

            # Routine endpoint developer/office process executions
            ep_count = max(2, int(state.rng.randint(2, 5) * density))
            for _ in range(ep_count):
                evt_hour = _sample_work_hour(state, max(login_hour, start_h), end_h)
                evt_ts = _ist_to_utc(base_date, day, evt_hour, config.timezone_offset_minutes)
                if emp.role in {"Developer", "DevOps", "Intern"}:
                    proc, cmd, path = state.rng.choice(
                        [
                            ("git", "git pull origin main", "/workspace/novafin-api"),
                            ("aws", "aws s3 ls s3://novafin-eng-artifacts", "/home/user"),
                            ("python3", "python3 scripts/run_checks.py", "/workspace/novafin-api"),
                            ("ssh", "ssh ops-bastion.internal", "/etc/ssh"),
                        ]
                    )
                elif emp.role == "DataAnalyst":
                    proc, cmd, path = state.rng.choice(
                        [
                            (
                                "python3",
                                "python3 notebooks/cohort_summary.py",
                                "/workspace/analytics",
                            ),
                            (
                                "aws",
                                "aws s3 cp s3://novafin-analytics-warehouse/daily.parquet .",
                                "/workspace/analytics",
                            ),
                        ]
                    )
                else:
                    proc, cmd, path = state.rng.choice(
                        [
                            ("browser", "download quarterly invoice pdf", "/Users/Downloads"),
                            ("excel", "open monthly_reconciliation.xlsx", "/Users/Documents"),
                        ]
                    )
                events.append(
                    make_auth_endpoint_event(
                        state,
                        evt_ts,
                        emp,
                        geo,
                        event_name="ProcessExec",
                        event_category="endpoint",
                        status="success",
                        auth_method="",
                        mfa_used=False,
                        process_name=proc,
                        command_summary=cmd,
                        target_path=path,
                        bytes_out=state.rng.randint(2_000, 650_000),
                        session_id=session.session_id,
                        correlation_id=corr,
                    )
                )

            # Routine VPC Flow egress correlated with normal work day
            flow_count = max(
                4, int(state.rng.randint(6, 12) * density * (0.5 if is_weekend else 1.0))
            )
            subnet_info = config.internal_subnets["app"]
            for _ in range(flow_count):
                evt_hour = _sample_work_hour(state, max(login_hour, start_h), end_h)
                evt_ts = _ist_to_utc(base_date, day, evt_hour, config.timezone_offset_minutes)
                dst_ip = state.rng.choice(profile.network_dst_ips)
                dst_port = (
                    5432
                    if dst_ip.startswith("10.42.20")
                    else (22 if dst_ip == "10.42.30.10" else 443)
                )
                b_out = state.rng.randint(1_500, 220_000)
                b_in = state.rng.randint(4_000, 850_000)
                pkts = max(6, (b_in + b_out) // 1100)
                events.append(
                    make_vpc_flow_event(
                        state,
                        evt_ts,
                        emp,
                        geo,
                        dst_ip=dst_ip,
                        dst_port=dst_port,
                        bytes_in=b_in,
                        bytes_out=b_out,
                        packets=pkts,
                        duration_ms=state.rng.randint(200, 28_000),
                        action="ACCEPT",
                        tcp_flags=24,
                        flow_direction="egress",
                        interface_id=subnet_info["eni"],
                        session_id=session.session_id,
                        correlation_id=corr,
                    )
                )

        # Automated 24/7 service accounts (CI, ETL, billing, backup, audit, sensor)
        for svc_acct in state.service_accounts:
            interval = svc_acct.interval_hours or 6
            runs_per_day = max(1, 24 // interval)
            for run_idx in range(runs_per_day):
                run_hour = (run_idx * interval + state.rng.uniform(0.05, 0.45)) % 24.0
                run_ts = _ist_to_utc(base_date, day, run_hour, config.timezone_offset_minutes)
                corr = state.next_correlation_id("svc")
                session = state.open_session(
                    principal=svc_acct,
                    source_geo=svc_acct.home_geo,
                    user_agent=svc_acct.primary_user_agent,
                    created_at=run_ts,
                    identity_type="AssumedRole",
                    role_name=svc_acct.username,
                    mfa_authenticated=False,
                    session_prefix="svc",
                )
                api_calls = max(2, int(state.rng.randint(3, 6) * density))
                for step in range(api_calls):
                    ts = run_ts + timedelta(seconds=step * state.rng.randint(8, 35))
                    if svc_acct.username == "etl-nightly-role":
                        svc, action, ro = (
                            ("s3", "GetObject", True)
                            if step % 2 == 0
                            else ("s3", "PutObject", False)
                        )
                        b_out = state.rng.randint(4_000_000, 28_000_000)
                        b_in = state.rng.randint(2_000, 12_000)
                        bucket_name = "novafin-analytics-warehouse"
                        arn = f"arn:aws:s3:::{bucket_name}/batches/part-{step:03d}.parquet"
                        sens = "confidential"
                    elif svc_acct.username == "ci-deploy-role":
                        svc, action, ro = state.rng.choice(
                            [
                                ("s3", "PutObject", False),
                                ("lambda", "Invoke", False),
                                ("ec2", "DescribeInstances", True),
                            ]
                        )
                        b_out, b_in = (
                            state.rng.randint(20_000, 900_000),
                            state.rng.randint(10_000, 300_000),
                        )
                        bucket_name = "novafin-eng-artifacts"
                        arn = (
                            f"arn:aws:s3:::{bucket_name}/builds/app.zip"
                            if svc == "s3"
                            else f"arn:aws:ec2:{config.primary_region}:{config.aws_account_id}:instance/i-0a1b2c3d4e5f00101"
                        )
                        sens = "internal"
                    elif svc_acct.username == "backup-lambda-role":
                        svc, action, ro = (
                            ("s3", "PutObject", False)
                            if step % 2 == 0
                            else ("rds", "DescribeDBSnapshots", True)
                        )
                        b_out, b_in = (
                            state.rng.randint(2_000_000, 12_000_000),
                            state.rng.randint(4_000, 25_000),
                        )
                        bucket_name = "novafin-prod-backups"
                        arn = f"arn:aws:s3:::{bucket_name}/daily/db-{day:02d}.tar.gz"
                        sens = "restricted"
                    elif svc_acct.username == "billing-sync-role":
                        svc, action, ro = ("s3", "GetObject", True)
                        b_out, b_in = (
                            state.rng.randint(80_000, 950_000),
                            state.rng.randint(1_500, 6_000),
                        )
                        bucket_name = "novafin-finance-invoices"
                        arn = f"arn:aws:s3:::{bucket_name}/sync/ledger-{day:02d}.json"
                        sens = "confidential"
                    else:
                        svc, action, ro = state.rng.choice(
                            [
                                ("iam", "ListRoles", True),
                                ("s3", "ListBuckets", True),
                                ("ec2", "DescribeInstances", True),
                                ("logs", "FilterLogEvents", True),
                            ]
                        )
                        b_out, b_in = (
                            state.rng.randint(5_000, 48_000),
                            state.rng.randint(800, 2_400),
                        )
                        bucket_name = "novafin-cloudtrail-logs"
                        arn = (
                            f"arn:aws:iam::{config.aws_account_id}:root"
                            if svc == "iam"
                            else f"arn:aws:s3:::{bucket_name}"
                        )
                        sens = "internal"

                    svc_type_map = {
                        "s3": "AWS::S3::Object",
                        "iam": "AWS::IAM::Role",
                        "ec2": "AWS::EC2::Instance",
                        "lambda": "AWS::Lambda::Function",
                        "rds": "AWS::RDS::DBSnapshot",
                        "logs": "AWS::Logs::LogGroup",
                    }
                    cl_evt = make_cloudtrail_event(
                        state,
                        ts,
                        session,
                        service=svc,
                        event_name=action,
                        read_only=ro,
                        resource_arn=arn,
                        resource_type=svc_type_map.get(svc, f"AWS::{svc.upper()}::Resource"),
                        resource_name=bucket_name,
                        resource_sensitivity=sens,
                        bytes_in=b_in,
                        bytes_out=b_out,
                        correlation_id=corr,
                    )
                    if cl_evt is not None:
                        events.append(cl_evt)

                # Matching VPC Flow record for automated run
                dst_ip = (
                    config.aws_service_ips["s3"]
                    if svc_acct.username != "security-audit-role"
                    else config.aws_service_ips["iam"]
                )
                flow_out = (
                    state.rng.randint(8_000_000, 42_000_000)
                    if svc_acct.username in {"etl-nightly-role", "backup-lambda-role"}
                    else state.rng.randint(120_000, 2_500_000)
                )
                events.append(
                    make_vpc_flow_event(
                        state,
                        run_ts + timedelta(seconds=15),
                        svc_acct,
                        svc_acct.home_geo,
                        dst_ip=dst_ip,
                        dst_port=443,
                        bytes_in=state.rng.randint(10_000, 120_000),
                        bytes_out=flow_out,
                        packets=max(20, flow_out // 1400),
                        duration_ms=state.rng.randint(1_500, 35_000),
                        action="ACCEPT",
                        tcp_flags=24,
                        flow_direction="egress",
                        interface_id=config.internal_subnets["etl"]["eni"]
                        if svc_acct.username == "etl-nightly-role"
                        else config.internal_subnets["app"]["eni"],
                        session_id=session.session_id,
                        correlation_id=corr,
                    )
                )

    return events
