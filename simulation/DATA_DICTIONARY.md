# CloudGuard AI Simulation Data Dictionary

This document describes every artifact generated inside `simulation/data/` for the fictional company **NovaFin Cloud Technologies Pvt. Ltd.** (AWS account `482917365014`, primary region `ap-south-1`, DR region `us-east-1`, VPC `10.42.0.0/16`).

## Artifact Overview

| File | Format | Purpose | Contains Labels? |
| :--- | :--- | :--- | :--- |
| `events.csv` | CSV | Unified normalized multi-source event stream for preprocessing and ML | No (strictly clean) |
| `events.ndjson.gz` | Gzipped NDJSON | Same unified events formatted for live HTTP `/ingest` replay | No (strictly clean) |
| `cloudtrail_records.ndjson.gz` | Gzipped NDJSON | Authentic AWS CloudTrail v1.09 management and data event envelopes | No |
| `vpc_flow_logs.csv` | CSV | AWS VPC Flow Log v5 network records with directional byte and packet totals | No |
| `employee_auth_endpoint.ndjson.gz` | Gzipped NDJSON | Corporate IdP/SSO logins, WireGuard VPN connections, and endpoint process events | No |
| `ground_truth.csv` | CSV | Isolated evaluation labels joined strictly by `event_id` | Yes |
| `scenario_manifest.json` | JSON | Timeline index of 10 attack campaigns, 6 benign confounders, CloudTrail gaps, and playbooks | Yes (reference) |
| `splits.json` | JSON | Strict chronological train, validation, and test UTC boundaries | Summary only |
| `dataset_report.json` | JSON | Machine-readable generation stats, sizes, and state mutations | Summary only |

## Safety Conventions

* **IP Addressing**: External and office IPs intentionally use RFC 5737 documentation blocks (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) paired with deterministic GeoIP metadata. Internal AWS VPC traffic uses `10.42.0.0/16`. No real third-party host is targeted or attributed.
* **Synthetic Key Prefixes**: Default access keys use `SIMKIA` (static) and `SIMSIA` (STS temporary) instead of `AKIA` and `ASIA` so GitHub secret scanning does not flag test logs as leaked production keys. Pass the strict prefix flag locally only when testing parsers that enforce exact 20-char AWS prefixes.
* **CloudTrail Logging Gap**: During `SCEN-003`, `cloudtrail:StopLogging` genuinely suppresses CloudTrail management events for 28 minutes inside `cloudtrail_records.ndjson.gz` and `events.csv`. Unsilenced endpoint and VPC Flow telemetry remains present during that window, and suppressed CloudTrail actions are documented under `suppressed_during_trail_gap` in `scenario_manifest.json`.

## Unified Event Schema (`events.csv` and `events.ndjson.gz`)

| Group | Columns | Notes |
| :--- | :--- | :--- |
| Identity and Time | `event_id`, `event_time`, `epoch_ms`, `source`, `event_category`, `event_type`, `request_id`, `session_id`, `correlation_id` | `event_id` is strictly monotonic and chronological (`evt-0000001` onward) |
| Principal | `user_id`, `user_name`, `user_role`, `department`, `identity_type`, `access_key_id`, `mfa_authenticated`, `mfa_used`, `is_service_account` | Observable IAM and corporate directory attributes |
| Action and Resource | `event_source`, `event_name`, `read_only`, `aws_region`, `resource_arn`, `resource_type`, `resource_name`, `resource_sensitivity` | Resource sensitivity mirrors AWS Macie or tag classification (`public`, `internal`, `confidential`, `restricted`) |
| Outcome | `status`, `error_code`, `error_message`, `http_status` | Includes realistic benign `AccessDenied` and `INVALID_PASSWORD` noise |
| Network and Geo | `src_ip`, `dst_ip`, `src_port`, `dst_port`, `protocol`, `tcp_flags`, `flow_action`, `bytes_in`, `bytes_out`, `packets`, `duration_ms`, `src_country`, `src_city`, `src_asn`, `src_lat`, `src_lon`, `ip_scope` | Derived from TCP headers and GeoIP enrichment |
| Client and Endpoint | `user_agent`, `user_agent_family`, `device_id`, `tls_version`, `auth_method`, `process_name`, `command_summary`, `target_path` | Endpoint fields populated for `auth_endpoint` rows |

## Mapping to `member-2-data-collection` NetFlow v3 Features

The `NetFlow_v2_Features.csv` and `NetFlow_v3_Features.csv` files on branch `member-2-data-collection` document the UQ NetFlow v3 schema (`UQ:ece9b83`). The table below maps our `vpc_flow_logs.csv` and unified `events.csv` fields to those NetFlow definitions so preprocessing code can bridge both datasets cleanly.

| UQ NetFlow v3 Feature | `vpc_flow_logs.csv` | `events.csv` |
| :--- | :--- | :--- |
| `IPV4_SRC_ADDR` | `srcaddr` | `src_ip` |
| `IPV4_DST_ADDR` | `dstaddr` | `dst_ip` |
| `L4_SRC_PORT` | `srcport` | `src_port` |
| `L4_DST_PORT` | `dstport` | `dst_port` |
| `PROTOCOL` | `protocol` | `protocol` |
| `IN_BYTES` | `in-bytes` | `bytes_in` |
| `OUT_BYTES` | `out-bytes` | `bytes_out` |
| `IN_PKTS` | `in-pkts` | `packets` (total) |
| `OUT_PKTS` | `out-pkts` | `packets` (total) |
| `FLOW_DURATION_MILLISECONDS` | `duration-ms` | `duration_ms` |
| `TCP_FLAGS` | `tcp-flags` | `tcp_flags` |
| `FLOW_START_MILLISECONDS` | `start * 1000` | `epoch_ms` |
| `FLOW_END_MILLISECONDS` | `end * 1000` | `epoch_ms + duration_ms` |

## Ground Truth Schema (`ground_truth.csv`)

| Column | Type | Meaning |
| :--- | :--- | :--- |
| `event_id` | string | Exact 1:1 foreign key matching `events.csv` |
| `event_time` | ISO UTC string | Redundant timestamp check |
| `user_id` | string | Actor principal ID |
| `is_anomaly` | `0` or `1` | Binary evaluation target (`1` for attack campaign events only) |
| `is_hard_negative` | `0` or `1` | `1` for realistic benign confounders (`BEN-001` to `BEN-006`) used to measure false positive rate |
| `anomaly_type` | string | Category (`normal`, `normal_hard_negative`, `impossible_travel`, `iam_privesc`, `insider_threat`, etc.) |
| `mitre_technique` | string | MITRE ATT&CK Cloud/Enterprise ID (for example `T1098.003`, `T1562.008`, `T1537`) |
| `scenario_id` | string | Campaign identifier (`SCEN-001` to `SCEN-010`, `BEN-001` to `BEN-006`, or empty) |
| `attack_stage` | string | Kill-chain phase (`initial_access`, `discovery`, `persistence`, `defense_evasion`, `exfiltration`, `impact`, etc.) |
| `severity_hint` | string | `Low`, `Medium`, or `High` reference severity |

## Anti-Leakage Evaluation Snippet

```python
import json
import pandas as pd

events = pd.read_csv("simulation/data/events.csv")
labels = pd.read_csv("simulation/data/ground_truth.csv")
splits = json.loads(open("simulation/data/splits.json").read())

df = events.merge(labels[["event_id", "is_anomaly", "is_hard_negative", "scenario_id"]], on="event_id")
train_end = splits["boundaries_utc"]["train_end_exclusive"]
val_end = splits["boundaries_utc"]["validation_end_exclusive"]

train_df = df[df["event_time"] < train_end]
val_df = df[(df["event_time"] >= train_end) & (df["event_time"] < val_end)]
test_df = df[df["event_time"] >= val_end]

# Measure false positive rate specifically on realistic hard negatives
hard_neg_df = test_df[test_df["is_hard_negative"] == 1]
```
