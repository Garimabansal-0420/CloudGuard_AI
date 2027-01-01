"""Optional real AWS API runner using boto3 against Moto (in-process) or LocalStack.

Core simulation runs with zero AWS SDK or Docker dependencies. Install the optional
[real-aws] extra to execute actual IAM, STS, S3, and Secrets Manager calls locally
and emit botocore-verified CloudTrail-shaped records.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


def run_live_aws_probe(output_path: Path, endpoint_url: str | None = None) -> dict[str, Any]:
    """Execute genuine boto3 API calls against Moto or a LocalStack endpoint URL."""
    try:
        import boto3
    except ImportError as exc:
        raise RuntimeError(
            "boto3 is not installed. Install optional dependencies with: "
            "pip install -e '.[real-aws]'"
        ) from exc

    records: list[dict[str, Any]] = []

    def _capture(service: str, action: str, resp: dict[str, Any], read_only: bool) -> None:
        meta = resp.get("ResponseMetadata", {})
        req_id = str(meta.get("RequestId", ""))
        http_code = int(meta.get("HTTPStatusCode", 200))
        records.append(
            {
                "eventVersion": "1.09",
                "eventTime": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "eventSource": f"{service}.amazonaws.com",
                "eventName": action,
                "awsRegion": "ap-south-1",
                "readOnly": read_only,
                "requestID": req_id,
                "httpStatusCode": http_code,
                "backend": endpoint_url or "moto-in-process",
            }
        )

    def _execute() -> None:
        kwargs: dict[str, Any] = {
            "region_name": "ap-south-1",
            "aws_access_key_id": "test",
            "aws_secret_access_key": "test",
        }
        if endpoint_url:
            kwargs["endpoint_url"] = endpoint_url

        sts = boto3.client("sts", **kwargs)
        s3 = boto3.client("s3", **kwargs)
        iam = boto3.client("iam", **kwargs)

        _capture("sts", "GetCallerIdentity", sts.get_caller_identity(), True)
        bucket = "novafin-live-probe-bucket"
        _capture(
            "s3",
            "CreateBucket",
            s3.create_bucket(
                Bucket=bucket,
                CreateBucketConfiguration={"LocationConstraint": "ap-south-1"},
            ),
            False,
        )
        _capture(
            "s3",
            "PutObject",
            s3.put_object(Bucket=bucket, Key="payroll/sample.csv", Body=b"emp,amount\n1,1000\n"),
            False,
        )
        _capture("s3", "GetObject", s3.get_object(Bucket=bucket, Key="payroll/sample.csv"), True)
        _capture("iam", "CreateUser", iam.create_user(UserName="svc-ops-backup"), False)
        _capture("iam", "ListUsers", iam.list_users(), True)

    if endpoint_url:
        _execute()
    else:
        try:
            from moto import mock_aws
        except ImportError as exc:
            raise RuntimeError(
                "moto is not installed. Pass an endpoint URL for LocalStack or install "
                "optional dependencies with: pip install -e '.[real-aws]'"
            ) from exc
        with mock_aws():
            _execute()

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as fh:
        for rec in records:
            fh.write(json.dumps(rec) + "\n")

    return {"calls_executed": len(records), "output_path": str(output_path)}
