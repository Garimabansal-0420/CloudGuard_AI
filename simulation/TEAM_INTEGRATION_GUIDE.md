# CloudGuard AI Team Integration Guide

This guide is the exact integration contract for using `simulation/` across preprocessing, ML modeling, backend APIs, dashboard alerts, and documentation.

## Hard Rules (Read Before Writing Code)

1. **Zero label leakage**: Never pass any column from `ground_truth.csv` (`is_anomaly`, `is_hard_negative`, `anomaly_type`, `mitre_technique`, `scenario_id`, `attack_stage`, `severity_hint`) as an ML input feature.
2. **No random train/test splits**: Always split chronologically using `simulation/data/splits.json`. Random shuffling leaks future attack behavior into training.
3. **Keep `SCEN-006` and `SCEN-010` unseen**: Both scenarios live strictly inside the `test` split (`SCEN-006` is the gradual corporate-IP insider, `SCEN-010` is the CI/CD supply-chain token abuse).
4. **Join strictly on `event_id`**: `events.csv` and `ground_truth.csv` align 1:1 by monotonic chronological `event_id` (`evt-0000001` onward).
5. **Preserve safe prefixes**: Synthetic keys use `SIMKIA` and `SIMSIA` and IPs use RFC 5737 documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) plus VPC `10.42.0.0/16`. Do not replace them with real keys or public IPs.
6. **Respect the CloudTrail blind spot**: During `SCEN-003`, CloudTrail management logs stop for 28 minutes. Real detections should rely on correlated `vpc_flow` and `auth_endpoint` rows during that gap.

## File Map

| Path | Role |
| :--- | :--- |
| `simulation/data/events.csv` | 14,948 unified observable events (no labels) |
| `simulation/data/events.ndjson.gz` | Same events compressed for live streaming to `/ingest` |
| `simulation/data/cloudtrail_records.ndjson.gz` | Raw AWS CloudTrail v1.09 records |
| `simulation/data/vpc_flow_logs.csv` | Raw AWS VPC Flow Log v5 records |
| `simulation/data/employee_auth_endpoint.ndjson.gz` | IdP/SSO, VPN, and endpoint process records |
| `simulation/data/ground_truth.csv` | Isolated labels joined only by `event_id` |
| `simulation/data/splits.json` | Exact UTC boundaries for `train`, `validation`, `test` |
| `simulation/data/scenario_manifest.json` | Timeline index of `SCEN-001` to `SCEN-010` and `BEN-001` to `BEN-006` |
| `simulation/config/mitre_playbooks.json` | Remediation steps keyed by MITRE technique ID |
| `simulation/data/dataset_report.json` | Audit summary, counts, and world-state mutations |

## Exact Commands

Run from `simulation/`:

```bash
# Regenerate default 14-day dataset (12.4 MB, ~1.2 seconds)
python3 -m simulator.cli generate -p medium -s 42

# Validate schema, chronological order, gap window, and anti-leakage
python3 -m simulator.cli validate

# List all injected attack campaigns and benign confounders
python3 -m simulator.cli list-scenarios

# Run unit tests
pytest

# Dry-run live replay of one attack scenario
python3 -m simulator.cli replay --scenario SCEN-002 --dry-run --limit 3

# Stream live events to a local FastAPI /ingest endpoint
python3 -m simulator.cli replay -u http://localhost:8000/ingest --speed 600
```

## Role-by-Role Starter Snippets

### 1. Arpit (Preprocessing & Feature Engineering)

Load raw observable events only, sort by `epoch_ms`, and build causal rolling features (never look ahead into future timestamps):

```python
import pandas as pd

events = pd.read_csv("simulation/data/events.csv").sort_values("epoch_ms").reset_index(drop=True)
events["event_dt"] = pd.to_datetime(events["event_time"], utc=True)

# IST hour (UTC+05:30) matches employee business-hour baseline
ist_dt = events["event_dt"] + pd.Timedelta(hours=5, minutes=30)
events["hour_ist"] = ist_dt.dt.hour
events["is_weekend"] = (ist_dt.dt.dayofweek >= 5).astype(int)
events["is_off_hours"] = ((events["hour_ist"] < 8) | (events["hour_ist"] > 20)).astype(int)
events["is_failure"] = (events["status"] == "failure").astype(int)
events["is_sensitive_resource"] = events["resource_sensitivity"].isin(
    ["confidential", "restricted"]
).astype(int)
events["is_external_ip"] = events["ip_scope"].isin(
    ["external_hosting", "anonymous_proxy"]
).astype(int)
events["total_bytes"] = events["bytes_in"] + events["bytes_out"]
```

To map VPC Flow features to `NetFlow_v3_Features.csv` on `member-2-data-collection`, see the table in `simulation/DATA_DICTIONARY.md`.

### 2. Garima (ML Training & Evaluation)

Use `splits.json` strictly so evaluation reflects real unseen attacks and realistic false positives:

```python
import json
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import classification_report

events = pd.read_csv("simulation/data/events.csv")
labels = pd.read_csv("simulation/data/ground_truth.csv")
splits = json.loads(open("simulation/data/splits.json").read())

df = events.merge(
    labels[["event_id", "is_anomaly", "is_hard_negative", "scenario_id"]],
    on="event_id",
)

train_end = splits["boundaries_utc"]["train_end_exclusive"]
val_end = splits["boundaries_utc"]["validation_end_exclusive"]

feature_cols = [
    "mfa_authenticated",
    "read_only",
    "bytes_in",
    "bytes_out",
    "packets",
    "duration_ms",
    "dst_port",
]

train_clean = df[(df["event_time"] < train_end) & (df["is_anomaly"] == 0)]
test_df = df[df["event_time"] >= val_end]

model = IsolationForest(n_estimators=200, contamination=0.02, random_state=42)
model.fit(train_clean[feature_cols].fillna(0))

preds = (model.predict(test_df[feature_cols].fillna(0)) == -1).astype(int)
print(classification_report(test_df["is_anomaly"], preds, digits=3))

# Check false positive rate specifically on realistic benign confounders
hn_mask = test_df["is_hard_negative"] == 1
if hn_mask.any():
    fpr_hn = preds[hn_mask].mean()
    print(f"Hard-negative FPR: {fpr_hn:.3f}")
```

### 3. Sumit (Backend FastAPI `/ingest` Contract)

`replay.py` posts either a single event JSON object (when batch size is `1`) or `{"events": [...]}` (when batch size is greater than `1`) to `POST /ingest`.

Minimal single-event payload shape:

```json
{
  "event_id": "evt-0007060",
  "event_time": "2026-12-18T21:42:00Z",
  "epoch_ms": 1797630120000,
  "source": "cloudtrail",
  "event_category": "management",
  "event_type": "AwsApiCall",
  "correlation_id": "atk-000712",
  "user_id": "emp-103",
  "user_name": "rohan.verma",
  "user_role": "Developer",
  "event_source": "sts.amazonaws.com",
  "event_name": "GetCallerIdentity",
  "aws_region": "ap-south-1",
  "resource_name": "caller-identity",
  "resource_sensitivity": "internal",
  "status": "success",
  "src_ip": "203.0.113.66",
  "src_country": "NL",
  "ip_scope": "anonymous_proxy",
  "bytes_in": 2980,
  "bytes_out": 6461
}
```

### 4. Akshatra (Dashboard Alerts & Remediation Steps)

After the backend flags an event and assigns a risk tier (`Low`, `Medium`, `High`), look up resolution steps post-detection from `simulation/config/mitre_playbooks.json`:

```python
import json

playbooks = json.loads(open("simulation/config/mitre_playbooks.json").read())
technique_id = "T1098.003"
card = playbooks[technique_id]
# card["name"], card["tactic"], card["severity"], card["summary"], card["resolution_steps"]
```

Group related events into one incident timeline view using `correlation_id` or `session_id` so multi-step attacks display as a single story instead of noisy isolated rows.

### 5. Suhani (Research & Documentation)

Use `simulation/data/dataset_report.json` for exact numbers (14,948 events, 158 anomalies at 1.057%, 52 hard negatives, 10 attack campaigns, 6 benign confounders) and `simulation/DATA_DICTIONARY.md` for schema tables, CloudTrail v1.09 fidelity, and NetFlow v3 mapping.
