# Book248 Zero-Dependency Python Lab — Self-Hosted Docker, VPS & n8n Production Security (2027)

Companion zero-dependency Python 3.11+ laboratory for ***Self-Hosted Docker, VPS & n8n Production Security Handbook 2027: Zero-Trust Hardening, Automated Backups, and Incident Defense*** by **Laabe Studio**.

## Modules Included

1. **`docker_vps_zero_trust_auditor.py`** — 18-rule (`VPS001`–`VPS018`) Dockerfile, Compose, `sshd_config`, UFW, and `sysctl` Zero-Trust auditor with OASIS SARIF 2.1.0 & JSON CLI export.
2. **`n8n_production_hardening_guard.py`** — 12-rule (`N8N001`–`N8N012`) self-hosted n8n environment & workflow auditor, constant-time HMAC-SHA256 webhook replay guard, and strict IPv4/IPv6 SSRF egress blocker.
3. **`backup_encryption_incident_engine.py`** — Encrypt-then-MAC PBKDF2-HMAC-SHA256 backup envelopes, 3-2-1-1-0 backup policy compliance checker, HMAC-SHA256 chained forensic timeline, and deterministic incident containment planner.
4. **`test_selfhosted_docker_vps_n8n_suite.py`** — Complete stdlib-only unit test suite (`216` independent tests, zero hardcoded secrets).

## Quick Run (Zero External Dependencies, Zero Bytecode)

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
PYTHONDONTWRITEBYTECODE=1 python3 -B docker_vps_zero_trust_auditor.py --list-rules
```

## Production Upgrade Path

Need turnkey Ansible/Terraform VPS hardening playbooks, hardened Docker Compose + Caddy + PostgreSQL + Redis + n8n Queue Mode templates, automated encrypted Restic/Borg + S3 Object Lock restore drills, and CI/CD SARIF gates?
- Upgrade to **`LS-152` ($29)** — *Self-Hosted Docker, VPS & n8n Production Hardening Pro Kit* at https://laabe-studio.pages.dev/
