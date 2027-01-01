# CloudGuard AI Enterprise Simulation Environment

This module provides a deterministic, stateful enterprise cloud environment for testing CloudGuard AI's preprocessing pipeline, threat detection models, ingestion backend, and alerting dashboard without incurring AWS costs or running heavy container stacks.

It models **NovaFin Cloud Technologies Pvt. Ltd.**, a fictional Bengaluru and Mumbai fintech company with 32 employees across 6 roles (`Developer`, `DevOps`, `DataAnalyst`, `Finance`, `HR`, `Intern`), 6 automated service roles (`ci-deploy-role`, `etl-nightly-role`, `billing-sync-role`, `backup-lambda-role`, `security-audit-role`, `cloudguard-sensor-role`), AWS IAM/STS session tracking, realistic IST to UTC diurnal work patterns, and correlated multi-source telemetry:

1. **AWS CloudTrail v1.09** management and data events (`cloudtrail_records.ndjson.gz`)
2. **AWS VPC Flow Logs v5** aligned conceptually with UQ NetFlow v3 features (`vpc_flow_logs.csv`)
3. **Corporate IdP/SSO, VPN, and endpoint process logs** (`employee_auth_endpoint.ndjson.gz`)
4. **Unified normalized event feed** with zero label leakage (`events.csv` and `events.ndjson.gz`)
5. **Isolated evaluation ground truth** joined strictly by `event_id` (`ground_truth.csv`)

## Injected Scenarios

* **10 Multi-Step MITRE ATT&CK Attack Campaigns (`SCEN-001` to `SCEN-010`)**:
  * Credential stuffing and impossible travel takeover (`T1110.004`, `T1078.004`, `T1530`)
  * Leaked IAM access key discovery and `AdministratorAccess` privilege escalation (`T1552.001`, `T1580`, `T1098.003`)
  * Defense evasion with MFA removal, GuardDuty disabling, and a real 28-minute CloudTrail `StopLogging` gap (`T1562.006`, `T1562.008`)
  * Bulk S3 PII/payroll exfiltration and cross-account RDS snapshot sharing (`T1530`, `T1537`, `T1048`)
  * Multi-region GPU EC2 and Lambda cryptomining hijack (`T1496`, `T1648`)
  * Gradual 3-day malicious insider pre-resignation theft using valid corporate IP and MFA (`T1078`, `T1530`, `T1074.001`, `T1567`)
  * Ransomware prep via S3 versioning suspension, snapshot deletion, and KMS key deletion scheduling (`T1485`, `T1486`, `T1490`)
  * Cross-role `AssumeRole` chaining and Secrets Manager dumping (`T1550.001`, `T1555.006`)
  * Security group exposure to `0.0.0.0/0` and internal subnet TCP port scanning (`T1562.007`, `T1046`)
  * Held-out test-set CI/CD supply-chain token abuse (`T1195`, `T1098`, `T1555.006`, `T1530`)
* **6 Benign Confounders / Hard Negatives (`BEN-001` to `BEN-006`)**:
  * Late-night on-call SRE VPN remediation, quarterly security audit, high-volume nightly ETL, intern onboarding typos, scheduled Terraform IAM/SG change, and Finance month-end invoice spike.

## Quick Start

From the `simulation/` directory (Python 3.11+ and `PyYAML` only):

```bash
# 1. Generate the default 14-day reproducible dataset (runs in ~1 second)
python3 -m simulator.cli generate -p medium -s 42

# 2. Verify schema, chronological order, CloudTrail gap realism, and zero label leakage
python3 -m simulator.cli validate

# 3. List all injected attack campaigns and benign confounders
python3 -m simulator.cli list-scenarios

# 4. Dry-run replay or stream live events to FastAPI /ingest
python3 -m simulator.cli replay -u http://localhost:8000/ingest
```

Use `-p small` (7 days) for rapid prototyping or `-p large` (30 days) for larger training experiments. Pass a single scenario ID to replay to trigger one live attack sequence during demos.

## Optional Real AWS Backend Probe

The core engine needs zero Docker containers or cloud credentials, making it fast on 16 GB laptops. If you also want to execute genuine `boto3` IAM/STS/S3 API calls against in-process Moto or a running LocalStack container:

```bash
pip install -e '.[real-aws]'
python3 -m simulator.cli live-aws
```

## Team Integration Guide

* **Arpit (Preprocessing)**: Load `simulation/data/events.csv`, engineer causal time-window features (per-user API rate, new region/IP flags, impossible travel velocity, off-hour activity, byte ratios), and join `ground_truth.csv` only after splitting using `splits.json`.
* **Garima (ML Modeling)**: Train unsupervised baselines on `train` filtered to `is_anomaly == 0`, or supervised classifiers on the `train` window. Evaluate recall on unseen `SCEN-006` and `SCEN-010` in `test`, and false positive rate on `is_hard_negative == 1`.
* **Sumit (Backend)**: Wire FastAPI `/ingest` to accept single or batched JSON objects matching `events.ndjson.gz`, score events, persist alerts, and serve remediation guidance from `config/mitre_playbooks.json`.
* **Akshatra (Dashboard and Alerts)**: Display live risk tiers, correlated event timelines via `correlation_id`, MITRE technique badges, and step-by-step resolution actions from `config/mitre_playbooks.json` or `scenario_manifest.json`.
* **Suhani (Research and Docs)**: Reference `DATA_DICTIONARY.md` and `dataset_report.json` for methodology, MITRE ATT&CK coverage, and NetFlow v3 feature alignment.

## Tests and Linting

```bash
pytest
ruff check simulator tests
```
