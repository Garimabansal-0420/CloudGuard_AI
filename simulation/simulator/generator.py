"""Orchestrates stateful simulation, chronological ordering, splits, and artifact exports."""

from __future__ import annotations

import csv
import gzip
import json
from collections import Counter
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from .baseline import generate_baseline_events
from .config_loader import CompanyConfig, load_company_config
from .models import (
    GROUND_TRUTH_COLUMNS,
    UNIFIED_COLUMNS,
    VPC_FLOW_COLUMNS,
    EmittedEvent,
    ScenarioRecord,
)
from .scenarios import get_cloudtrail_gap_window, inject_all_scenarios
from .world_state import WorldState


def _reindex_chronologically(
    events: list[EmittedEvent],
    manifests: list[ScenarioRecord],
) -> None:
    """Sort events by timestamp and assign monotonic chronological event IDs."""
    events.sort(key=lambda e: (e.sort_time, e.unified["source"], e.unified["event_name"]))
    id_map: dict[str, str] = {}
    for idx, evt in enumerate(events, start=1):
        old_id = evt.unified["event_id"]
        new_id = f"evt-{idx:07d}"
        id_map[old_id] = new_id
        evt.unified["event_id"] = new_id
        evt.label.event_id = new_id
        if evt.cloudtrail_record is not None:
            evt.cloudtrail_record["eventID"] = new_id
        if evt.vpc_flow_record is not None:
            evt.vpc_flow_record["event_id"] = new_id
        if evt.auth_endpoint_record is not None:
            evt.auth_endpoint_record["event_id"] = new_id

    for rec in manifests:
        rec.event_ids = [id_map[eid] for eid in rec.event_ids if eid in id_map]


def _compute_splits(
    config: CompanyConfig,
    days: int,
    events: list[EmittedEvent],
) -> dict[str, Any]:
    start_dt = datetime.strptime(config.simulation_start_date, "%Y-%m-%d").replace(tzinfo=UTC)
    train_days = max(1, int(round(days * 0.57)))
    val_days = max(1, int(round(days * 0.21)))
    if train_days + val_days >= days:
        val_days = max(1, days - train_days - 1)
    train_end = start_dt + timedelta(days=train_days)
    val_end = start_dt + timedelta(days=train_days + val_days)
    test_end = start_dt + timedelta(days=days + 1)

    split_stats: dict[str, dict[str, Any]] = {
        "train": {"total": 0, "anomalies": 0, "hard_negatives": 0, "scenarios": set()},
        "validation": {"total": 0, "anomalies": 0, "hard_negatives": 0, "scenarios": set()},
        "test": {"total": 0, "anomalies": 0, "hard_negatives": 0, "scenarios": set()},
    }
    for evt in events:
        if evt.sort_time < train_end:
            bucket = split_stats["train"]
        elif evt.sort_time < val_end:
            bucket = split_stats["validation"]
        else:
            bucket = split_stats["test"]
        bucket["total"] += 1
        bucket["anomalies"] += evt.label.is_anomaly
        bucket["hard_negatives"] += evt.label.is_hard_negative
        if evt.label.scenario_id:
            bucket["scenarios"].add(evt.label.scenario_id)

    for info in split_stats.values():
        info["scenarios"] = sorted(info["scenarios"])
        info["anomaly_rate_pct"] = round(100.0 * info["anomalies"] / max(1, info["total"]), 3)

    earliest_utc = (
        events[0].sort_time.strftime("%Y-%m-%dT%H:%M:%SZ")
        if events
        else start_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    )
    return {
        "strategy": "strict_chronological_no_future_leakage",
        "boundaries_utc": {
            "train_start": earliest_utc,
            "train_end_exclusive": train_end.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "validation_end_exclusive": val_end.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "test_end_inclusive": test_end.strftime("%Y-%m-%dT%H:%M:%SZ"),
        },
        "usage_note": (
            "For unsupervised models (Isolation Forest, Autoencoder), filter train rows to "
            "is_anomaly == 0 using ground_truth.csv. For supervised models, train directly on "
            "the train window and keep SCEN-006 and SCEN-010 unseen in test."
        ),
        "splits": split_stats,
    }


def _enrich_manifest(
    config: CompanyConfig,
    manifests: list[ScenarioRecord],
) -> list[dict[str, Any]]:
    enriched: list[dict[str, Any]] = []
    for rec in manifests:
        playbooks = [
            {
                "technique_id": tid,
                "name": config.playbooks[tid]["name"],
                "tactic": config.playbooks[tid]["tactic"],
                "resolution_steps": config.playbooks[tid]["resolution_steps"],
            }
            for tid in rec.mitre_techniques
            if tid in config.playbooks
        ]
        enriched.append(
            {
                "scenario_id": rec.scenario_id,
                "title": rec.title,
                "kind": rec.kind,
                "severity": rec.severity,
                "mitre_techniques": rec.mitre_techniques,
                "target_users": rec.target_users,
                "start_time": rec.start_time,
                "end_time": rec.end_time,
                "event_count": len(rec.event_ids),
                "event_ids": rec.event_ids,
                "suppressed_during_trail_gap": rec.suppressed_during_trail_gap,
                "description": rec.description,
                "metadata": rec.metadata,
                "playbooks": playbooks,
            }
        )
    return enriched


def generate_dataset(
    output_dir: Path,
    days: int = 14,
    seed: int = 42,
    density: float = 1.0,
    strict_aws_key_prefixes: bool = False,
    company_path: Path | None = None,
    playbooks_path: Path | None = None,
) -> dict[str, Any]:
    """Generate the complete multi-stream simulated dataset and write isolated artifacts."""
    if days < 3:
        raise ValueError("days must be at least 3 to preserve train/validation/test splits")

    config = load_company_config(company_path=company_path, playbooks_path=playbooks_path)
    state = WorldState(config=config, seed=seed, strict_aws_key_prefixes=strict_aws_key_prefixes)

    # Register CloudTrail logging gap before baseline generation so baseline
    # CloudTrail management events also drop realistically during StopLogging.
    gap_start, gap_end = get_cloudtrail_gap_window(config, days)
    state.cloudtrail_gap_windows.append((gap_start, gap_end, "SCEN-003"))

    baseline_events = generate_baseline_events(
        state=state, config=config, days=days, density=density
    )
    scenario_events, manifests = inject_all_scenarios(state=state, config=config, days=days)

    all_events = baseline_events + scenario_events
    _reindex_chronologically(all_events, manifests)

    output_dir.mkdir(parents=True, exist_ok=True)

    # 1. Unified normalized event CSV (zero labels)
    events_csv = output_dir / "events.csv"
    with events_csv.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(
            fh, fieldnames=UNIFIED_COLUMNS, extrasaction="raise", lineterminator="\n"
        )
        writer.writeheader()
        for evt in all_events:
            writer.writerow(evt.unified)

    # 2. Unified gzipped NDJSON stream for live replay and API ingestion
    events_ndjson_gz = output_dir / "events.ndjson.gz"
    with gzip.open(events_ndjson_gz, "wt", encoding="utf-8", compresslevel=6) as fh:
        for evt in all_events:
            fh.write(json.dumps(evt.unified, separators=(",", ":")) + "\n")

    # 3. Authentic CloudTrail v1.09 gzipped NDJSON records (S3-style export)
    ct_path = output_dir / "cloudtrail_records.ndjson.gz"
    ct_count = 0
    with gzip.open(ct_path, "wt", encoding="utf-8", compresslevel=6) as fh:
        for evt in all_events:
            if evt.cloudtrail_record is not None:
                fh.write(json.dumps(evt.cloudtrail_record, separators=(",", ":")) + "\n")
                ct_count += 1

    # 4. AWS VPC Flow Log v5 CSV (aligned conceptually with NetFlow v3 features)
    vpc_path = output_dir / "vpc_flow_logs.csv"
    vpc_count = 0
    with vpc_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(
            fh, fieldnames=VPC_FLOW_COLUMNS, extrasaction="raise", lineterminator="\n"
        )
        writer.writeheader()
        for evt in all_events:
            if evt.vpc_flow_record is not None:
                writer.writerow(evt.vpc_flow_record)
                vpc_count += 1

    # 5. Corporate IdP/SSO, VPN, and endpoint process logs
    ep_path = output_dir / "employee_auth_endpoint.ndjson.gz"
    ep_count = 0
    with gzip.open(ep_path, "wt", encoding="utf-8", compresslevel=6) as fh:
        for evt in all_events:
            if evt.auth_endpoint_record is not None:
                fh.write(json.dumps(evt.auth_endpoint_record, separators=(",", ":")) + "\n")
                ep_count += 1

    # 6. Strictly isolated ground truth labels (joined only by event_id)
    gt_path = output_dir / "ground_truth.csv"
    with gt_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(
            fh, fieldnames=GROUND_TRUTH_COLUMNS, extrasaction="raise", lineterminator="\n"
        )
        writer.writeheader()
        for evt in all_events:
            lbl = evt.label
            writer.writerow(
                {
                    "event_id": lbl.event_id,
                    "event_time": evt.unified["event_time"],
                    "user_id": evt.unified["user_id"],
                    "is_anomaly": lbl.is_anomaly,
                    "is_hard_negative": lbl.is_hard_negative,
                    "anomaly_type": lbl.anomaly_type,
                    "mitre_technique": lbl.mitre_technique,
                    "scenario_id": lbl.scenario_id,
                    "attack_stage": lbl.attack_stage,
                    "severity_hint": lbl.severity_hint,
                }
            )

    # 7. Enriched scenario manifest + playbooks
    manifest_data = {
        "company": config.name,
        "aws_account_id": config.aws_account_id,
        "seed": seed,
        "days": days,
        "cloudtrail_gap_windows": [
            {
                "start": s.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "end": e.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "scenario_id": sid,
            }
            for s, e, sid in state.cloudtrail_gap_windows
        ],
        "scenarios": _enrich_manifest(config, manifests),
    }
    manifest_path = output_dir / "scenario_manifest.json"
    manifest_path.write_text(json.dumps(manifest_data, indent=2) + "\n", encoding="utf-8")

    # 8. Chronological splits
    splits = _compute_splits(config, days, all_events)
    splits_path = output_dir / "splits.json"
    splits_path.write_text(json.dumps(splits, indent=2) + "\n", encoding="utf-8")

    # 9. Summary audit report
    source_counts = Counter(e.unified["source"] for e in all_events)
    anomaly_counts = Counter(e.label.anomaly_type for e in all_events if e.label.is_anomaly == 1)
    hard_neg_count = sum(1 for e in all_events if e.label.is_hard_negative == 1)
    total_anomalies = sum(1 for e in all_events if e.label.is_anomaly == 1)
    file_sizes = {
        p.name: p.stat().st_size
        for p in sorted(output_dir.iterdir())
        if p.is_file() and p.name != "dataset_report.json"
    }
    report = {
        "company": config.name,
        "seed": seed,
        "days": days,
        "density": density,
        "employees": len(state.employees),
        "service_accounts": len(state.service_accounts),
        "total_events": len(all_events),
        "stream_counts": {
            "cloudtrail": ct_count,
            "vpc_flow": vpc_count,
            "auth_endpoint": ep_count,
        },
        "source_distribution": dict(source_counts),
        "total_anomalies": total_anomalies,
        "anomaly_rate_pct": round(100.0 * total_anomalies / max(1, len(all_events)), 3),
        "hard_negative_events": hard_neg_count,
        "attack_scenarios": sum(1 for m in manifests if m.kind == "attack"),
        "benign_confounders": sum(1 for m in manifests if m.kind == "benign_confounder"),
        "anomaly_types": dict(sorted(anomaly_counts.items())),
        "suppressed_cloudtrail_actions_during_gap": sum(
            len(m.suppressed_during_trail_gap) for m in manifests
        ),
        "world_state_mutations": {
            "rogue_iam_users": sorted(state.rogue_iam_users.keys()),
            "rogue_iam_roles": sorted(state.rogue_iam_roles.keys()),
            "attached_admin_principals": sorted(state.attached_admin_principals),
            "open_security_groups": sorted(state.open_security_groups),
            "shared_snapshots": state.shared_snapshots,
            "deleted_snapshots": sorted(state.deleted_snapshots),
            "scheduled_kms_deletions": sorted(state.scheduled_kms_deletions),
            "launched_ec2_instances": sorted(state.launched_ec2_instances.keys()),
            "created_lambdas": sorted(state.created_lambdas.keys()),
            "bucket_versioning_suspended": [
                k for k, v in sorted(state.bucket_versioning.items()) if v == "Suspended"
            ],
        },
        "file_sizes_bytes": file_sizes,
        "total_size_mb": round(sum(file_sizes.values()) / (1024 * 1024), 3),
        "strict_aws_key_prefixes": strict_aws_key_prefixes,
    }
    report_path = output_dir / "dataset_report.json"
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report
