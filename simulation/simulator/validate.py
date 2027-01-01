"""Automated integrity, realism, causal consistency, and anti-leakage validator."""

from __future__ import annotations

import csv
import gzip
import json
import re
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any

from .models import (
    FORBIDDEN_UNIFIED_FIELDS,
    GROUND_TRUTH_COLUMNS,
    UNIFIED_COLUMNS,
    VPC_FLOW_COLUMNS,
)

_REAL_AWS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")


def _parse_iso(ts: str) -> datetime:
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ")


def validate_dataset(data_dir: Path, allow_real_aws_key_prefixes: bool = False) -> dict[str, Any]:
    """Validate generated dataset artifacts and raise AssertionError details on failures."""
    errors: list[str] = []
    warnings: list[str] = []

    required = [
        "events.csv",
        "events.ndjson.gz",
        "cloudtrail_records.ndjson.gz",
        "vpc_flow_logs.csv",
        "employee_auth_endpoint.ndjson.gz",
        "ground_truth.csv",
        "scenario_manifest.json",
        "splits.json",
        "dataset_report.json",
    ]
    for name in required:
        if not (data_dir / name).is_file():
            errors.append(f"Missing required artifact: {name}")
    if errors:
        return {"ok": False, "errors": errors, "warnings": warnings}

    # 1. Inspect events.csv schema, ordering, anti-leakage, and IDs
    event_ids: list[str] = []
    event_times: list[datetime] = []
    sources: Counter[str] = Counter()
    ct_times_in_unified: list[tuple[datetime, str]] = []
    secret_hits = 0

    with (data_dir / "events.csv").open(encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        header = tuple(reader.fieldnames or ())
        if header != UNIFIED_COLUMNS:
            errors.append(f"events.csv header mismatch: got {header}")
        leaked = FORBIDDEN_UNIFIED_FIELDS.intersection(header)
        if leaked:
            errors.append(f"Label leakage detected in events.csv columns: {sorted(leaked)}")

        prev_epoch = -1
        for row in reader:
            eid = row["event_id"]
            event_ids.append(eid)
            epoch = int(row["epoch_ms"])
            if epoch < prev_epoch:
                errors.append(f"Non-chronological event order at {eid}")
                break
            prev_epoch = epoch
            dt = _parse_iso(row["event_time"])
            event_times.append(dt)
            sources[row["source"]] += 1
            if row["source"] == "cloudtrail":
                ct_times_in_unified.append((dt, row["event_name"]))
            if not allow_real_aws_key_prefixes and _REAL_AWS_KEY_RE.search(row["access_key_id"]):
                secret_hits += 1

    if secret_hits > 0:
        errors.append(
            f"Found {secret_hits} values matching real AWS AKIA/ASIA secret-scanner regex"
        )
    if len(event_ids) != len(set(event_ids)):
        errors.append("Duplicate event_id values detected in events.csv")

    # 2. Check ground_truth.csv 1:1 alignment and anomaly ratios
    gt_ids: list[str] = []
    anomalies = 0
    hard_negs = 0
    with (data_dir / "ground_truth.csv").open(encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        if tuple(reader.fieldnames or ()) != GROUND_TRUTH_COLUMNS:
            errors.append("ground_truth.csv header mismatch")
        for row in reader:
            gt_ids.append(row["event_id"])
            is_a = int(row["is_anomaly"])
            is_hn = int(row["is_hard_negative"])
            if is_a == 1 and is_hn == 1:
                errors.append(f"Event {row['event_id']} marked both anomaly and hard negative")
            anomalies += is_a
            hard_negs += is_hn

    if gt_ids != event_ids:
        errors.append("ground_truth.csv event_id sequence does not match events.csv 1:1")

    anomaly_pct = 100.0 * anomalies / max(1, len(event_ids))
    if not (0.2 <= anomaly_pct <= 10.0):
        warnings.append(f"Unusual anomaly ratio: {anomaly_pct:.2f}%")

    # 3. Verify events.ndjson.gz count and absence of leaked label keys
    ndjson_count = 0
    with gzip.open(data_dir / "events.ndjson.gz", "rt", encoding="utf-8") as fh:
        for line in fh:
            obj = json.loads(line)
            if FORBIDDEN_UNIFIED_FIELDS.intersection(obj.keys()):
                errors.append(
                    f"Label leakage detected in events.ndjson.gz at {obj.get('event_id')}"
                )
                break
            ndjson_count += 1
    if ndjson_count != len(event_ids):
        errors.append(
            f"events.ndjson.gz row count ({ndjson_count}) != events.csv ({len(event_ids)})"
        )

    # 4. Verify CloudTrail schema & gap window enforcement
    manifest = json.loads((data_dir / "scenario_manifest.json").read_text(encoding="utf-8"))
    gaps = [
        (_parse_iso(g["start"]), _parse_iso(g["end"]))
        for g in manifest.get("cloudtrail_gap_windows", [])
    ]
    ct_count = 0
    ct_gap_violations = 0
    required_ct_keys = {
        "eventVersion",
        "userIdentity",
        "eventTime",
        "eventSource",
        "eventName",
        "awsRegion",
        "sourceIPAddress",
        "eventID",
        "requestID",
    }
    with gzip.open(data_dir / "cloudtrail_records.ndjson.gz", "rt", encoding="utf-8") as fh:
        for line in fh:
            rec = json.loads(line)
            missing = required_ct_keys - set(rec.keys())
            if missing:
                errors.append(f"CloudTrail record missing required keys: {sorted(missing)}")
                break
            t = _parse_iso(rec["eventTime"])
            if rec["eventName"] not in {"StopLogging", "StartLogging"} and any(
                s <= t <= e for s, e in gaps
            ):
                ct_gap_violations += 1
            ct_count += 1

    if ct_count != sources["cloudtrail"]:
        errors.append(
            f"cloudtrail_records count ({ct_count}) != unified cloudtrail ({sources['cloudtrail']})"
        )
    if ct_gap_violations > 0:
        errors.append(
            f"{ct_gap_violations} CloudTrail events leaked inside StopLogging blind-spot window"
        )

    # 5. Verify VPC flow log schema and count
    vpc_count = 0
    with (data_dir / "vpc_flow_logs.csv").open(encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        if tuple(reader.fieldnames or ()) != VPC_FLOW_COLUMNS:
            errors.append("vpc_flow_logs.csv header mismatch")
        for _ in reader:
            vpc_count += 1
    if vpc_count != sources["vpc_flow"]:
        errors.append(
            f"vpc_flow_logs count ({vpc_count}) != unified vpc_flow ({sources['vpc_flow']})"
        )

    # 6. Verify auth/endpoint stream count
    ep_count = 0
    with gzip.open(data_dir / "employee_auth_endpoint.ndjson.gz", "rt", encoding="utf-8") as fh:
        for line in fh:
            json.loads(line)
            ep_count += 1
    if ep_count != sources["auth_endpoint"]:
        errors.append(
            f"auth_endpoint count ({ep_count}) != unified auth_endpoint ({sources['auth_endpoint']})"
        )

    # 7. Check every manifest event ID exists in events.csv
    id_set = set(event_ids)
    for scen in manifest.get("scenarios", []):
        missing_ids = [eid for eid in scen["event_ids"] if eid not in id_set]
        if missing_ids:
            errors.append(
                f"Scenario {scen['scenario_id']} references missing event IDs: {missing_ids[:3]}"
            )

    # 8. Check splits sum to total events
    splits = json.loads((data_dir / "splits.json").read_text(encoding="utf-8"))
    split_total = sum(v["total"] for v in splits["splits"].values())
    if split_total != len(event_ids):
        errors.append(f"Split counts sum to {split_total}, expected {len(event_ids)}")

    return {
        "ok": len(errors) == 0,
        "total_events": len(event_ids),
        "anomaly_count": anomalies,
        "anomaly_rate_pct": round(anomaly_pct, 3),
        "hard_negative_count": hard_negs,
        "stream_counts": dict(sources),
        "cloudtrail_gap_violations": ct_gap_violations,
        "errors": errors,
        "warnings": warnings,
    }
