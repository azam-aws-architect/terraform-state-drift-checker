# terraform-state-drift-checker

Lightweight, read-only Python CLI for auditing Terraform plan JSON fixtures for drift, destructive replacements, disabled encryption, and open admin ingress — with `redact.py` sanitization and GitHub Actions CI.

## Quick Start (Offline)
python3 checker.py --plan sample_tfplan.json