import argparse
import json
import sys
from pathlib import Path
from typing import Any

from redact import redact_obj


def evaluate_plan(plan: dict[str, Any]) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    changes = plan.get("resource_changes", [])

    for entry in changes:
        address = entry.get("address", "unknown_resource")
        resource_type = entry.get("type", "unknown")
        change = entry.get("change", {})
        actions = change.get("actions", [])
        after = change.get("after", {}) or {}

        if "delete" in actions and "create" in actions:
            findings.append({
                "severity": "HIGH",
                "check": "DESTRUCTIVE_REPLACE",
                "resource": address,
                "detail": f"Resource '{address}' ({resource_type}) will be replaced (destroy + create).",
            })
        elif "delete" in actions:
            findings.append({
                "severity": "HIGH",
                "check": "RESOURCE_DESTRUCTION",
                "resource": address,
                "detail": f"Resource '{address}' ({resource_type}) is scheduled for deletion.",
            })

        if entry.get("drift_detected") is True:
            findings.append({
                "severity": "MEDIUM",
                "check": "STATE_DRIFT_DETECTED",
                "resource": address,
                "detail": f"Out-of-band drift detected on '{address}'.",
            })

        if resource_type in {"aws_db_instance", "aws_ebs_volume", "aws_s3_bucket"}:
            encrypted = after.get("encrypted", after.get("server_side_encryption_enabled"))
            if encrypted is False:
                findings.append({
                    "severity": "HIGH",
                    "check": "ENCRYPTION_DISABLED",
                    "resource": address,
                    "detail": f"Encryption is disabled on '{address}'.",
                })

        for rule in after.get("ingress", []):
            cidr_blocks = rule.get("cidr_blocks", [])
            to_port = rule.get("to_port")
            if "0.0.0.0/0" in cidr_blocks and to_port in {22, 3389, -1, None}:
                findings.append({
                    "severity": "CRITICAL",
                    "check": "OPEN_ADMIN_INGRESS",
                    "resource": address,
                    "detail": f"0.0.0.0/0 ingress detected on port {to_port} for '{address}'.",
                })

    return findings


def main() -> int:
    parser = argparse.ArgumentParser(description="Read-only Terraform plan & drift checker.")
    parser.add_argument("--plan", required=True, help="Path to Terraform plan JSON fixture.")
    parser.add_argument("--fail-on-high", action="store_true", help="Exit 1 on HIGH/CRITICAL findings.")
    args = parser.parse_args()

    plan_path = Path(args.plan)
    if not plan_path.exists():
        print(json.dumps({"error": f"File not found: {plan_path}"}), file=sys.stderr)
        return 2

    plan_data = json.loads(plan_path.read_text(encoding="utf-8"))
    findings = redact_obj(evaluate_plan(plan_data))

    report = {
        "project": "terraform-state-drift-checker",
        "mode": "read-only-fixture",
        "total_findings": len(findings),
        "findings": findings,
    }
    print(json.dumps(report, indent=2))

    if args.fail_on_high and any(f["severity"] in {"HIGH", "CRITICAL"} for f in findings):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())