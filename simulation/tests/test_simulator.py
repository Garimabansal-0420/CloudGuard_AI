"""Focused verification suite for the CloudGuard AI enterprise simulation engine."""

from __future__ import annotations

import csv
import gzip
import hashlib
import json
import threading
from datetime import datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from simulator.config_loader import load_company_config
from simulator.generator import generate_dataset
from simulator.models import FORBIDDEN_UNIFIED_FIELDS
from simulator.replay import replay_events
from simulator.validate import validate_dataset
from simulator.world_state import WorldState, haversine_km


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_deterministic_generation_and_validation(tmp_path: Path) -> None:
    dir_a = tmp_path / "run_a"
    dir_b = tmp_path / "run_b"

    report_a = generate_dataset(dir_a, days=7, seed=123, density=0.6)
    report_b = generate_dataset(dir_b, days=7, seed=123, density=0.6)

    assert report_a["total_events"] == report_b["total_events"]
    assert _sha256(dir_a / "events.csv") == _sha256(dir_b / "events.csv")
    assert _sha256(dir_a / "ground_truth.csv") == _sha256(dir_b / "ground_truth.csv")
    assert _sha256(dir_a / "vpc_flow_logs.csv") == _sha256(dir_b / "vpc_flow_logs.csv")

    check = validate_dataset(dir_a)
    assert check["ok"], f"Validation errors: {check['errors']}"
    assert check["cloudtrail_gap_violations"] == 0
    assert report_a["attack_scenarios"] == 10
    assert report_a["benign_confounders"] == 6
    assert report_a["suppressed_cloudtrail_actions_during_gap"] >= 2


def test_anti_leakage_and_split_isolation(tmp_path: Path) -> None:
    out_dir = tmp_path / "dataset"
    generate_dataset(out_dir, days=14, seed=42, density=0.5)

    with (out_dir / "events.csv").open(encoding="utf-8") as fh:
        header = set(next(csv.reader(fh)))
    assert not FORBIDDEN_UNIFIED_FIELDS.intersection(header)

    with gzip.open(out_dir / "events.ndjson.gz", "rt", encoding="utf-8") as fh:
        first_obj = json.loads(fh.readline())
    assert not FORBIDDEN_UNIFIED_FIELDS.intersection(first_obj.keys())

    splits = json.loads((out_dir / "splits.json").read_text(encoding="utf-8"))
    test_scenarios = set(splits["splits"]["test"]["scenarios"])
    assert "SCEN-006" in test_scenarios
    assert "SCEN-010" in test_scenarios
    assert "SCEN-006" not in set(splits["splits"]["train"]["scenarios"])
    assert "SCEN-006" not in set(splits["splits"]["validation"]["scenarios"])
    assert "SCEN-010" not in set(splits["splits"]["train"]["scenarios"])
    assert "SCEN-010" not in set(splits["splits"]["validation"]["scenarios"])

    # Real CloudTrail distinguishes S3 object-level calls as Data events.
    with gzip.open(out_dir / "cloudtrail_records.ndjson.gz", "rt", encoding="utf-8") as fh:
        s3_get = next(json.loads(line) for line in fh if '"eventName":"GetObject"' in line)
    assert s3_get["eventCategory"] == "Data"
    assert s3_get["managementEvent"] is False
    assert b"\r\n" not in (out_dir / "vpc_flow_logs.csv").read_bytes()


def test_impossible_travel_physics_and_cloudtrail_gap(tmp_path: Path) -> None:
    out_dir = tmp_path / "physics"
    generate_dataset(out_dir, days=14, seed=42, density=0.5)

    manifest = json.loads((out_dir / "scenario_manifest.json").read_text(encoding="utf-8"))
    s1 = next(s for s in manifest["scenarios"] if s["scenario_id"] == "SCEN-001")
    s3 = next(s for s in manifest["scenarios"] if s["scenario_id"] == "SCEN-003")

    assert len(s3["suppressed_during_trail_gap"]) == 2

    target_user = s1["target_users"][0]
    with (out_dir / "events.csv").open(encoding="utf-8") as fh:
        user_logins = [
            row
            for row in csv.DictReader(fh)
            if row["user_id"] == target_user
            and row["event_name"] == "SSOLogin"
            and row["status"] == "success"
        ]

    # Confirm the victim has an office login followed within minutes by an overseas login.
    max_speed_kmh = 0.0
    for prev, cur in zip(user_logins, user_logins[1:], strict=False):
        t0 = datetime.strptime(prev["event_time"], "%Y-%m-%dT%H:%M:%SZ")
        t1 = datetime.strptime(cur["event_time"], "%Y-%m-%dT%H:%M:%SZ")
        dt_h = (t1 - t0).total_seconds() / 3600.0
        if 0 < dt_h < 1.0:
            dist = haversine_km(
                float(prev["src_lat"]),
                float(prev["src_lon"]),
                float(cur["src_lat"]),
                float(cur["src_lon"]),
            )
            max_speed_kmh = max(max_speed_kmh, dist / dt_h)
    assert max_speed_kmh > 1000.0


def test_world_state_key_prefix_policy() -> None:
    cfg = load_company_config()
    safe_state = WorldState(cfg, seed=7, strict_aws_key_prefixes=False)
    strict_state = WorldState(cfg, seed=7, strict_aws_key_prefixes=True)

    assert safe_state.make_access_key("u1", temporary=False).startswith("SIMKIA")
    assert safe_state.make_access_key("u1", temporary=True).startswith("SIMSIA")
    assert strict_state.make_access_key("u1", temporary=False).startswith("AKIA")
    assert strict_state.make_access_key("u1", temporary=True).startswith("ASIA")


def test_replay_posts_scenario_to_http_ingest(tmp_path: Path) -> None:
    out_dir = tmp_path / "rep"
    generate_dataset(out_dir, days=7, seed=9, density=0.4)

    received: list[dict[str, object]] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            received.append(body)
            self.send_response(202)
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        res = replay_events(
            data_dir=out_dir,
            url=f"http://127.0.0.1:{port}/ingest",
            speed=1e12,
            batch_size=3,
            scenario_id="SCEN-002",
        )
    finally:
        server.shutdown()
        server.server_close()

    assert res["events_processed"] == 9
    assert res["batches"] == 3
    assert len(received) == 3
