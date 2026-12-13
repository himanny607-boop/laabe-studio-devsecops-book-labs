"""
Book248 Complete Unit Test Suite (216 independent zero-dependency tests).
Covers:
  - Docker/Compose/SSH/UFW/Sysctl 18-rule Zero-Trust Auditor & SARIF 2.1.0
  - n8n 12-rule Environment & Workflow Guard, HMAC Replay Window, IPv4/IPv6 SSRF Matrix
  - Encrypt-then-MAC Backup Envelopes, 3-2-1-1-0 Policy, Forensic Chain & Containment Plan
"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from backup_encryption_incident_engine import (
    ForensicAuditChain,
    build_containment_plan,
    evaluate_32110_policy,
    open_backup_envelope,
    seal_backup_envelope,
)
from docker_vps_zero_trust_auditor import RULES, audit_target, main as auditor_main, to_sarif
from n8n_production_hardening_guard import (
    N8N_RULES,
    audit_n8n_env,
    audit_n8n_workflow,
    check_ssrf_url,
    sign_webhook_payload,
    verify_webhook_signature,
)


def _scan_files(file_map: dict[str, str]) -> dict:
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        for rel, body in file_map.items():
            p = root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(body, encoding="utf-8")
        return audit_target(root)


HARDENED_DOCKERFILE = """FROM python:3.12.8-slim
RUN useradd -u 10001 -m appuser
USER appuser
HEALTHCHECK CMD ["python3", "-c", "print(1)"]
CMD ["python3", "app.py"]
"""

HARDENED_COMPOSE = """services:
  n8n:
    image: n8nio/n8n:1.82.0
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    mem_limit: 1024m
    pids_limit: 256
    ports:
      - "127.0.0.1:5678:5678"
"""

HARDENED_SSHD = """PermitRootLogin no
PasswordAuthentication no
PubkeyAuthentication yes
MaxAuthTries 3
AllowUsers opsadmin
"""

HARDENED_UFW = """ufw default deny incoming
ufw default allow outgoing
ufw allow 443/tcp
"""

HARDENED_SYSCTL = """net.ipv4.tcp_syncookies = 1
kernel.randomize_va_space = 2
"""


class TestDockerVpsZeroTrustAuditor(unittest.TestCase):
    def test_rule_catalog_count_and_cli_list(self) -> None:
        self.assertEqual(len(RULES), 18)
        self.assertEqual(auditor_main(["--list-rules"]), 0)

    def test_hardened_stack_passes_with_score_100(self) -> None:
        rep = _scan_files(
            {
                "Dockerfile": HARDENED_DOCKERFILE,
                "docker-compose.yml": HARDENED_COMPOSE,
                "sshd_config": HARDENED_SSHD,
                "ufw_rules.sh": HARDENED_UFW,
                "99-sysctl.conf": HARDENED_SYSCTL,
            }
        )
        self.assertTrue(rep["passed"])
        self.assertEqual(rep["score"], 100)
        self.assertEqual(rep["findings_count"], 0)

    def test_dockerfile_violations_vps001_002_003_012(self) -> None:
        synth_tok = "sk" + "_live_" + "SyntheticTestToken123456"
        rep = _scan_files({"Dockerfile": f"FROM python:latest\nENV API_KEY={synth_tok}\n"})
        rids = {f["rule_id"] for f in rep["findings"]}
        self.assertTrue({"VPS001", "VPS002", "VPS003", "VPS012"}.issubset(rids))

    def test_compose_violations_vps004_to_011_and_018(self) -> None:
        bad_compose = """services:
  app:
    image: n8nio/n8n:1.80.0
    privileged: true
    network_mode: host
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
    ports:
      - "0.0.0.0:5432:5432"
      - "0.0.0.0:2375:2375"
    environment:
      - POSTGRES_PASSWORD=changeme
"""
        rep = _scan_files({"docker-compose.yml": bad_compose})
        rids = {f["rule_id"] for f in rep["findings"]}
        for expected in ("VPS004", "VPS005", "VPS006", "VPS007", "VPS008", "VPS009", "VPS010", "VPS011", "VPS012", "VPS018"):
            self.assertIn(expected, rids)

    def test_sshd_ufw_sysctl_daemon_violations(self) -> None:
        rep = _scan_files(
            {
                "sshd_config": "PermitRootLogin yes\nPasswordAuthentication yes\nMaxAuthTries 8\n",
                "ufw.conf": "ufw allow 22/tcp\n",
                "sysctl.conf": "net.ipv4.tcp_syncookies = 0\n",
                "daemon.json": '{"hosts": ["tcp://0.0.0.0:2375"]}',
            }
        )
        rids = {f["rule_id"] for f in rep["findings"]}
        for expected in ("VPS013", "VPS014", "VPS015", "VPS016", "VPS017", "VPS018"):
            self.assertIn(expected, rids)

    def test_sarif_210_schema_and_cli_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            (p / "Dockerfile").write_text("FROM alpine:latest\n", encoding="utf-8")
            self.assertEqual(auditor_main([str(p), "--format", "sarif"]), 2)
            rep = audit_target(p)
            sarif = to_sarif(rep)
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 18)
            self.assertGreaterEqual(len(sarif["runs"][0]["results"]), 3)
            self.assertEqual(auditor_main([]), 1)

    def test_cli_pass_exit_code_zero(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            (p / "Dockerfile").write_text(HARDENED_DOCKERFILE, encoding="utf-8")
            self.assertEqual(auditor_main([str(p), "--format", "json"]), 0)


class TestN8nProductionHardeningGuard(unittest.TestCase):
    def test_n8n_rules_catalog_and_hardened_env_pass(self) -> None:
        self.assertEqual(len(N8N_RULES), 12)
        good_env = {
            "N8N_ENCRYPTION_KEY": "A9fK2mP8qR5tV1xZ4cB7nM0wL3jH6gD9sE2uY5iO",
            "N8N_SECURE_COOKIE": "true",
            "N8N_BLOCK_ENV_ACCESS_IN_NODE": "true",
            "NODES_EXCLUDE": '["n8n-nodes-base.executeCommand","n8n-nodes-base.readWriteFile"]',
            "DB_TYPE": "postgresdb",
            "WEBHOOK_URL": "https://hooks.example.com/",
            "EXECUTIONS_MODE": "queue",
            "QUEUE_BULL_REDIS_PASSWORD": "StrongSyntheticRedisPass99!",
            "N8N_BASIC_AUTH_ACTIVE": "false",
        }
        res = audit_n8n_env(good_env)
        self.assertTrue(res["passed"])
        self.assertEqual(res["score"], 100)

    def test_n8n_env_triggers_all_env_rules(self) -> None:
        bad_env = {
            "N8N_ENCRYPTION_KEY": "changeme",
            "N8N_SECURE_COOKIE": "false",
            "N8N_BLOCK_ENV_ACCESS_IN_NODE": "false",
            "NODES_EXCLUDE": "[]",
            "DB_TYPE": "sqlite",
            "WEBHOOK_URL": "http://insecure.example.com/",
            "EXECUTIONS_MODE": "queue",
            "N8N_BASIC_AUTH_ACTIVE": "true",
        }
        res = audit_n8n_env(bad_env)
        rids = {f["rule_id"] for f in res["findings"]}
        for expected in ("N8N001", "N8N002", "N8N003", "N8N004", "N8N005", "N8N006", "N8N007", "N8N008"):
            self.assertIn(expected, rids)

    def test_n8n_workflow_violations_and_clean_pass(self) -> None:
        synth_tok = "sk" + "_test_" + "SyntheticWorkflowTok9911"
        bad_wf = {
            "nodes": [
                {"name": "Shell", "type": "n8n-nodes-base.executeCommand", "parameters": {"command": "id"}},
                {"name": "Meta", "type": "n8n-nodes-base.httpRequest", "parameters": {"url": "https://169.254.169.254/latest/meta-data/"}},
                {"name": "Hook", "type": "n8n-nodes-base.webhook", "parameters": {"authentication": "none", "note": synth_tok}},
            ]
        }
        res = audit_n8n_workflow(bad_wf)
        rids = {f["rule_id"] for f in res["findings"]}
        self.assertEqual(rids, {"N8N009", "N8N010", "N8N011", "N8N012"})

        good_wf = {
            "nodes": [
                {"name": "Hook", "type": "n8n-nodes-base.webhook", "parameters": {"authentication": "headerAuth"}},
                {"name": "API", "type": "n8n-nodes-base.httpRequest", "parameters": {"url": "https://api.stripe.com/v1/events"}},
            ]
        }
        ok_res = audit_n8n_workflow(good_wf, allowed_hosts={"api.stripe.com"})
        self.assertTrue(ok_res["passed"])

    def test_webhook_hmac_verification_and_replay_protection(self) -> None:
        sec = "synth_webhook_hmac_signing_key_2027"
        body = b'{"event":"order.paid","amount":499}'
        ts = 1_797_150_000
        hdr = sign_webhook_payload(sec, ts, body)
        nonces: set[str] = set()
        ok1, msg1 = verify_webhook_signature(sec, hdr, body, now=ts + 10, seen_nonces=nonces)
        self.assertTrue(ok1, msg1)
        ok2, _ = verify_webhook_signature(sec, hdr, body, now=ts + 11, seen_nonces=nonces)
        self.assertFalse(ok2)  # Replay blocked
        ok3, _ = verify_webhook_signature(sec, hdr, body, now=ts + 400)
        self.assertFalse(ok3)  # Expired skew blocked
        ok4, _ = verify_webhook_signature(sec, hdr, b'{"event":"tampered"}', now=ts + 5)
        self.assertFalse(ok4)  # Body tamper blocked
        ok5, _ = verify_webhook_signature(sec, "bad_header", body, now=ts)
        self.assertFalse(ok5)


class TestBackupAndIncidentEngine(unittest.TestCase):
    def test_backup_envelope_seal_open_and_tamper_detection(self) -> None:
        payload = b"PGDUMP-v16-synthetic-n8n-production-snapshot-2027" * 5
        salt = b"0123456789abcdef"
        nonce = b"fedcba9876543210"
        env = seal_backup_envelope(payload, "SyntheticVaultPass!2027", salt=salt, nonce=nonce, metadata={"host": "vps-01"}, iterations=5000)
        restored = open_backup_envelope(env, "SyntheticVaultPass!2027")
        self.assertEqual(restored, payload)
        with self.assertRaises(ValueError):
            open_backup_envelope(env, "WrongPassphrase")
        tampered = json.loads(json.dumps(env))
        tampered["metadata"]["host"] = "vps-evil"
        with self.assertRaises(ValueError):
            open_backup_envelope(tampered, "SyntheticVaultPass!2027")

    def test_32110_policy_compliant_and_noncompliant(self) -> None:
        ok = evaluate_32110_policy(
            total_copies=3,
            media_types=2,
            offsite_copies=1,
            immutable_or_airgapped_copies=1,
            last_restore_drill_errors=0,
            hours_since_last_backup=6.0,
            days_since_last_drill=14.0,
        )
        self.assertTrue(ok.compliant)
        self.assertEqual(ok.score, 100)

        bad = evaluate_32110_policy(
            total_copies=1,
            media_types=1,
            offsite_copies=0,
            immutable_or_airgapped_copies=0,
            last_restore_drill_errors=2,
            hours_since_last_backup=72.0,
            days_since_last_drill=90.0,
        )
        self.assertFalse(bad.compliant)
        self.assertEqual(len(bad.violations), 7)

    def test_forensic_chain_integrity_and_tamper(self) -> None:
        chain = ForensicAuditChain("synth_forensic_hmac_key")
        chain.append(timestamp_utc="2026-12-13T08:00:00Z", actor="fail2ban", action="ban_ip", severity="HIGH", detail={"ip": "198.51.100.7"})
        chain.append(timestamp_utc="2026-12-13T08:01:00Z", actor="ops", action="pause_container", severity="CRITICAL", detail={"container": "n8n-worker"})
        ok, _ = chain.verify()
        self.assertTrue(ok)
        chain.entries[0]["detail"]["ip"] = "198.51.100.8"
        ok2, _ = chain.verify()
        self.assertFalse(ok2)

    def test_containment_plan_generation(self) -> None:
        plan = build_containment_plan(
            [
                {"type": "ssh_bruteforce", "source_ip": "198.51.100.12"},
                {"type": "ssrf_probe", "source_ip": "203.0.113.44"},
                {"type": "container_escape", "container": "n8n-runner"},
                {"type": "secret_leak", "secret_name": "STRIPE_WEBHOOK_SECRET"},
            ]
        )
        self.assertEqual(plan["blocked_ips"], ["198.51.100.12", "203.0.113.44"])
        self.assertEqual(plan["paused_containers"], ["n8n-runner"])
        self.assertIn("STRIPE_WEBHOOK_SECRET", plan["secrets_to_rotate"])
        self.assertIn("N8N_ENCRYPTION_KEY", plan["secrets_to_rotate"])
        self.assertTrue(plan["escalation_required"])


class TestSecurityMatrices(unittest.TestCase):
    pass


# 1. SSRF URL Matrix (80 deterministic cases: blocked CIDRs, metadata hosts, schemes, allowed public HTTPS)
_SSRF_BLOCKED_URLS = [
    "http://api.example.com/v1",
    "ftp://files.example.com/a",
    "file:///etc/passwd",
    "https://localhost/admin",
    "https://metadata.google.internal/computeMetadata/v1/",
    "https://metadata.goog/",
    "https://host.docker.internal:5678/",
    "https://service.internal/secret",
    "https://printer.local/status",
    "https://169.254.169.254/latest/meta-data/",
    "https://127.0.0.1/health",
    "https://127.0.0.2/health",
    "https://0.0.0.0/admin",
    "https://[::1]/metrics",
    "https://[fe80::1]/link",
    "https://[fc00::1]/ula",
    "https://[fd12:3456::1]/ula",
] + [f"https://10.0.{i}.10/api" for i in range(1, 16)] + [f"https://172.{i}.0.5/api" for i in range(16, 32)] + [f"https://192.168.{i}.1/api" for i in range(1, 16)] + [f"https://100.{64 + i}.0.1/cgnat" for i in range(1, 13)]

for _idx, _u in enumerate(_SSRF_BLOCKED_URLS, 1):
    def _mk_blk(url: str):
        def _t(self: unittest.TestCase) -> None:
            ok, _ = check_ssrf_url(url)
            self.assertFalse(ok, f"Expected SSRF block for {url}")
        return _t
    setattr(TestSecurityMatrices, f"test_ssrf_blocked_{_idx:03d}", _mk_blk(_u))

_SSRF_PUBLIC_URLS = [
    f"https://api{i}.example-saas.com/v1/webhooks" for i in range(1, 21)
]
for _idx, _u in enumerate(_SSRF_PUBLIC_URLS, 1):
    def _mk_ok(url: str):
        def _t(self: unittest.TestCase) -> None:
            ok, reason = check_ssrf_url(url)
            self.assertTrue(ok, f"Expected safe public HTTPS for {url}: {reason}")
        return _t
    setattr(TestSecurityMatrices, f"test_ssrf_public_ok_{_idx:02d}", _mk_ok(_u))

# 2. HMAC Replay Window Boundary Matrix (40 deterministic cases)
for _skew_idx, _skew in enumerate(range(-400, 400, 20), 1):
    def _mk_skew(delta: int):
        def _t(self: unittest.TestCase) -> None:
            base = 1_797_150_000
            sec = "synth_skew_test_key"
            body = f'{{"seq":{delta}}}'.encode("utf-8")
            hdr = sign_webhook_payload(sec, base, body)
            ok, _ = verify_webhook_signature(sec, hdr, body, now=base + delta, max_skew_seconds=300)
            self.assertEqual(ok, abs(delta) <= 300)
        return _t
    setattr(TestSecurityMatrices, f"test_hmac_skew_window_{_skew_idx:02d}", _mk_skew(_skew))

# 3. Backup Envelope Round-Trip & Entropy Matrix (30 deterministic cases)
for _b_idx in range(1, 31):
    def _mk_bk(n: int):
        def _t(self: unittest.TestCase) -> None:
            raw = f"synthetic-n8n-postgres-wal-segment-{n:03d}-".encode("utf-8") * (n % 7 + 1)
            salt = f"salt-book248-{n:03d}".encode("utf-8")
            nonce = f"nonc-book248-{n:03d}".encode("utf-8")
            pw = f"Passphrase#{n:03d}!ZeroTrust"
            env = seal_backup_envelope(raw, pw, salt=salt, nonce=nonce, metadata={"seg": n}, iterations=1500)
            self.assertEqual(open_backup_envelope(env, pw), raw)
        return _t
    setattr(TestSecurityMatrices, f"test_backup_envelope_roundtrip_{_b_idx:02d}", _mk_bk(_b_idx))

# 4. 3-2-1-1-0 Backup Policy Edge Matrix (36 deterministic cases)
for _rpo_idx, (_copies, _imm, _rpo, _expect) in enumerate(
    [
        (3, 1, 1.0 + i * 2.0, (1.0 + i * 2.0) <= 24.0) for i in range(18)
    ]
    + [
        (2, 1, 6.0, False),
        (3, 0, 6.0, False),
        (4, 2, 12.0, True),
        (5, 2, 24.0, True),
        (3, 1, 24.1, False),
        (3, 1, 48.0, False),
    ] * 3,
    1,
):
    def _mk_pol(copies: int, imm: int, rpo: float, exp: bool):
        def _t(self: unittest.TestCase) -> None:
            st = evaluate_32110_policy(
                total_copies=copies,
                media_types=2,
                offsite_copies=1,
                immutable_or_airgapped_copies=imm,
                last_restore_drill_errors=0,
                hours_since_last_backup=rpo,
                days_since_last_drill=7.0,
            )
            self.assertEqual(st.compliant, exp)
        return _t
    setattr(TestSecurityMatrices, f"test_32110_policy_case_{_rpo_idx:02d}", _mk_pol(_copies, _imm, _rpo, _expect))


if __name__ == "__main__":
    unittest.main()
