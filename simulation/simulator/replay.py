"""Chronological live replay and demo scenario injector for FastAPI /ingest endpoints."""

from __future__ import annotations

import gzip
import json
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any


def _load_events(
    data_dir: Path, scenario_id: str | None = None, limit: int | None = None
) -> list[dict[str, Any]]:
    allowed_ids: set[str] | None = None
    if scenario_id:
        manifest = json.loads((data_dir / "scenario_manifest.json").read_text(encoding="utf-8"))
        match = [s for s in manifest["scenarios"] if s["scenario_id"] == scenario_id]
        if not match:
            available = ", ".join(s["scenario_id"] for s in manifest["scenarios"])
            raise ValueError(f"Unknown scenario {scenario_id}. Available: {available}")
        allowed_ids = set(match[0]["event_ids"])

    out: list[dict[str, Any]] = []
    with gzip.open(data_dir / "events.ndjson.gz", "rt", encoding="utf-8") as fh:
        for line in fh:
            obj = json.loads(line)
            if allowed_ids is not None and obj["event_id"] not in allowed_ids:
                continue
            out.append(obj)
            if limit is not None and len(out) >= limit:
                break
    return out


def _post_batch(
    url: str,
    batch: list[dict[str, Any]],
    api_key: str | None = None,
    timeout: float = 10.0,
    retries: int = 2,
) -> int:
    payload = json.dumps({"events": batch} if len(batch) > 1 else batch[0]).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["X-API-Key"] = api_key

    last_err: Exception | None = None
    for attempt in range(retries + 1):
        req = urllib.request.Request(url, data=payload, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return int(resp.status)
        except urllib.error.URLError as exc:
            last_err = exc
            if attempt < retries:
                time.sleep(0.5 * (attempt + 1))
    raise RuntimeError(f"Failed posting to {url}: {last_err}")


def replay_events(
    data_dir: Path,
    url: str | None = None,
    speed: float = 600.0,
    batch_size: int = 1,
    scenario_id: str | None = None,
    limit: int | None = None,
    dry_run: bool = False,
    api_key: str | None = None,
    max_sleep_sec: float = 0.5,
) -> dict[str, Any]:
    """Stream events sequentially in dry-run mode or over HTTP POST to an ingestion API."""
    if speed <= 0:
        raise ValueError("speed must be positive")
    if batch_size < 1:
        raise ValueError("batch_size must be at least 1")

    events = _load_events(data_dir=data_dir, scenario_id=scenario_id, limit=limit)
    sent = 0
    batches = 0
    prev_epoch_ms: int | None = None

    for start in range(0, len(events), batch_size):
        chunk = events[start : start + batch_size]
        cur_epoch_ms = int(chunk[0]["epoch_ms"])
        if prev_epoch_ms is not None and not dry_run and speed < 1e9:
            delta_sec = max(0.0, (cur_epoch_ms - prev_epoch_ms) / 1000.0) / speed
            if delta_sec > 0:
                time.sleep(min(delta_sec, max_sleep_sec))
        prev_epoch_ms = cur_epoch_ms

        if dry_run or not url:
            if sent < 5:
                sys.stdout.write(json.dumps(chunk[0]) + "\n")
        else:
            status = _post_batch(url=url, batch=chunk, api_key=api_key)
            if status >= 300:
                raise RuntimeError(f"Unexpected HTTP status {status} from {url}")
        sent += len(chunk)
        batches += 1

    return {
        "events_processed": sent,
        "batches": batches,
        "scenario_id": scenario_id or "all",
        "dry_run": dry_run or not bool(url),
    }
