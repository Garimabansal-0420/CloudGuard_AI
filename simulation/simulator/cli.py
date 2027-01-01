"""Command-line interface for the CloudGuard AI enterprise simulation engine."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .generator import generate_dataset
from .live_aws_runner import run_live_aws_probe
from .replay import replay_events
from .validate import validate_dataset

SCALE_PRESETS = {
    "small": (7, 0.7),
    "medium": (14, 1.0),
    "large": (30, 1.0),
}


def _default_data_dir() -> Path:
    return Path(__file__).resolve().parent.parent / "data"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cloudguard-sim",
        description="Stateful AWS and enterprise threat simulation toolkit for CloudGuard AI.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    gen = sub.add_parser(
        "generate", help="Generate multi-stream dataset and isolated ground truth."
    )
    gen.add_argument(
        "-o", dest="output_dir", type=Path, default=_default_data_dir(), help="Output directory."
    )
    gen.add_argument(
        "-p",
        dest="preset",
        choices=sorted(SCALE_PRESETS.keys()),
        default="medium",
        help="Scale preset.",
    )
    gen.add_argument(
        "-d", dest="days", type=int, default=None, help="Override simulation duration in days."
    )
    gen.add_argument("-s", dest="seed", type=int, default=42, help="Deterministic PRNG seed.")
    gen.add_argument(
        "--density", type=float, default=None, help="Override baseline event density multiplier."
    )
    gen.add_argument(
        "--strict-aws-key-prefixes",
        action="store_true",
        help="Emit AKIA/ASIA prefixes locally (avoid committing files generated with this flag).",
    )

    val = sub.add_parser("validate", help="Run schema, causal, and anti-leakage checks.")
    val.add_argument(
        "-i", dest="data_dir", type=Path, default=_default_data_dir(), help="Dataset directory."
    )
    val.add_argument(
        "--allow-real-aws-key-prefixes", action="store_true", help="Permit AKIA/ASIA patterns."
    )

    rep = sub.add_parser(
        "replay", help="Replay generated events chronologically to an HTTP endpoint."
    )
    rep.add_argument(
        "-i", dest="data_dir", type=Path, default=_default_data_dir(), help="Dataset directory."
    )
    rep.add_argument("-u", dest="url", type=str, default=None, help="Target HTTP POST ingest URL.")
    rep.add_argument("--speed", type=float, default=600.0, help="Time compression multiplier.")
    rep.add_argument("--batch-size", type=int, default=1, help="Number of events per HTTP POST.")
    rep.add_argument("--scenario", type=str, default=None, help="Replay only a single scenario ID.")
    rep.add_argument("--limit", type=int, default=None, help="Maximum number of events to replay.")
    rep.add_argument("--api-key", type=str, default=None, help="Optional X-API-Key header.")
    rep.add_argument(
        "--dry-run", action="store_true", help="Print sample events without making HTTP requests."
    )

    ls = sub.add_parser("list-scenarios", help="List injected attacks and benign confounders.")
    ls.add_argument(
        "-i", dest="data_dir", type=Path, default=_default_data_dir(), help="Dataset directory."
    )

    live = sub.add_parser(
        "live-aws", help="Run optional real boto3 probe against Moto or LocalStack."
    )
    live.add_argument(
        "-o", dest="output_path", type=Path, default=_default_data_dir() / "live_aws_probe.ndjson"
    )
    live.add_argument(
        "-u",
        dest="endpoint_url",
        type=str,
        default=None,
        help="LocalStack endpoint URL if running.",
    )

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "generate":
        preset_days, preset_density = SCALE_PRESETS[args.preset]
        days = args.days if args.days is not None else preset_days
        density = args.density if args.density is not None else preset_density
        report = generate_dataset(
            output_dir=args.output_dir,
            days=days,
            seed=args.seed,
            density=density,
            strict_aws_key_prefixes=args.strict_aws_key_prefixes,
        )
        print(json.dumps(report, indent=2))
        return 0

    if args.command == "validate":
        result = validate_dataset(
            data_dir=args.data_dir,
            allow_real_aws_key_prefixes=args.allow_real_aws_key_prefixes,
        )
        print(json.dumps(result, indent=2))
        return 0 if result["ok"] else 1

    if args.command == "replay":
        summary = replay_events(
            data_dir=args.data_dir,
            url=args.url,
            speed=args.speed,
            batch_size=args.batch_size,
            scenario_id=args.scenario,
            limit=args.limit,
            dry_run=args.dry_run,
            api_key=args.api_key,
        )
        print(json.dumps(summary, indent=2), file=sys.stderr)
        return 0

    if args.command == "list-scenarios":
        manifest = json.loads(
            (args.data_dir / "scenario_manifest.json").read_text(encoding="utf-8")
        )
        for s in manifest["scenarios"]:
            mitre = ", ".join(s["mitre_techniques"]) or "benign"
            print(
                f"{s['scenario_id']:8s} | {s['kind']:17s} | {s['severity']:6s} | {s['event_count']:3d} evts | {mitre} | {s['title']}"
            )
        return 0

    if args.command == "live-aws":
        res = run_live_aws_probe(output_path=args.output_path, endpoint_url=args.endpoint_url)
        print(json.dumps(res, indent=2))
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
