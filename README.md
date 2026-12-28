# terraform-state-drift-checker

Lightweight, read-only Python CLI for auditing Terraform plan JSON fixtures for drift, destructive replacements, disabled encryption, and open admin ingress — with `redact.py` sanitization and GitHub Actions CI.

## Quick Start (Offline)
python3 checker.py --plan sample_tfplan.json
# terraform-state-drift-checker

Read-only Python CLI for auditing Terraform plan JSON fixtures for out-of-band state drift, destructive replacements (`delete` + `create`), disabled encryption (`RDS`/`EBS`/`S3`), and open admin ingress (`0.0.0.0/0` on SSH/RDP/all ports) — with centralized `redact.py` sanitization and GitHub Actions CI.

## Architecture

- PR / Push to `main` -> GitHub Actions (`.github/workflows/tf-audit.yml`, Python 3.11)
- Input fixture (`sample_tfplan.json`, offline, zero live AWS writes) -> `checker.py` (drift, replace, encryption, ingress rules)
- Output sanitization (`redact.py`) -> masks AWS Account IDs, ARNs, access keys, emails, and IPv4 addresses
- CI gate (`--fail-on-high`) -> exits `1` on `HIGH`/`CRITICAL` findings, `0` otherwise

## Quick Start (Offline)

python3 checker.py --plan sample_tfplan.json

Strict CI gate (exits `1` on `HIGH` or `CRITICAL` findings):

python3 checker.py --plan sample_tfplan.json --fail-on-high

## Checks Included

| Severity | Check | What It Flags |
| :--- | :--- | :--- |
| `CRITICAL` | `OPEN_ADMIN_INGRESS` | `0.0.0.0/0` ingress on ports `22`, `3389`, `-1`, or `None` |
| `HIGH` | `DESTRUCTIVE_REPLACE` | Resource scheduled for `delete` + `create` |
| `HIGH` | `RESOURCE_DESTRUCTION` | Resource scheduled for deletion |
| `HIGH` | `ENCRYPTION_DISABLED` | Encryption disabled on `aws_db_instance`, `aws_ebs_volume`, or `aws_s3_bucket` |
| `MEDIUM` | `STATE_DRIFT_DETECTED` | `drift_detected: true` on a resource change |

## Privacy & Redaction (`redact.py`)

Before printing JSON reports, `redact_obj()` masks 12-digit AWS Account IDs, ARNs, access keys (`AKIA...` / `ASIA...`), email addresses, and IPv4 addresses.

## CI / CD

Workflow lives at `.github/workflows/tf-audit.yml` and runs on `pull_request` and `push` to `main` using Python 3.11 with zero live AWS credentials.
