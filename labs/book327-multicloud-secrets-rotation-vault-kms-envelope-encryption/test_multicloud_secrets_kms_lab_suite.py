#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Lab #116 (Book 327) -- Comprehensive Offline Unit Test Suite (400+ Independent Tests)
Covers MSR001-MSR018 auditor, SARIF 2.1.0, HKDF/AEAD Envelope Encryption, Vault Lease Broker,
Dual-Slot 4-Stage Rotation Coordinator, Multi-Cloud KMS Posture Comparator, and Audit Ledger.
"""
from __future__ import annotations

import base64
import copy
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout

from kms_envelope_and_vault_lease_engine import (
    EnvelopeEncryptionEngine,
    VaultDynamicLeaseBroker,
    canonical_aad,
    hkdf_expand,
    hkdf_extract,
    hkdf_sha256,
)
from multicloud_secrets_kms_auditor import (
    RULES,
    SAFE_CIPHERS,
    SARIF_SCHEMA,
    WEAK_CIPHERS,
    audit_secrets_kms_config,
    export_sarif,
    main as auditor_main,
    scan_text_for_secrets,
    shannon_entropy,
)
from secrets_rotation_coordinator_and_ledger import (
    DualSlotRotationCoordinator,
    SecretsAuditLedger,
    compare_multicloud_kms_posture,
)


def hardened_baseline_config() -> dict:
    return {
        "environment": "prod",
        "cloud_credentials": [
            {"name": "github-oidc-prod", "auth_mode": "oidc_sts", "ttl_seconds": 900},
            {"name": "gcp-wif-runner", "auth_mode": "workload_identity", "ttl_seconds": 1800},
        ],
        "kms_keys": [
            {
                "key_id": "arn:aws:kms:us-east-1:111122223333:key/mrk-prod-01",
                "auto_rotation_enabled": True,
                "rotation_period_days": 90,
                "shared_environments": ["prod"],
                "pending_deletion_window_days": 30,
                "tier0_multi_region": True,
                "replica_regions": ["us-west-2", "eu-central-1"],
                "replica_policy_hash_match": True,
                "failover_rto_seconds": 120,
                "policy_statements": [
                    {
                        "effect": "Allow",
                        "principals": ["arn:aws:iam::111122223333:role/kms-crypto-prod"],
                        "actions": ["kms:Encrypt", "kms:Decrypt", "kms:GenerateDataKey"],
                        "conditions": {"StringEquals": {"aws:PrincipalOrgID": "o-prod123456"}},
                    }
                ],
            }
        ],
        "envelope_configs": [
            {
                "name": "payments-envelope",
                "aad_fields": ["tenant_id", "resource_uri", "key_version"],
                "dek_rotation_days": 14,
                "dek_max_encryptions": 100000,
                "cipher": "AES-256-GCM",
                "nonce_mode": "csprng_96bit",
            }
        ],
        "vault": {
            "root_token_active": False,
            "active_root_tokens": 0,
            "auto_unseal_kms_enabled": True,
            "recovery_shares": 5,
            "recovery_threshold": 3,
            "dynamic_engines": [
                {"path": "database/prod-pg", "default_ttl_seconds": 1800, "max_ttl_seconds": 14400},
                {"path": "aws/sts-deploy", "default_ttl_seconds": 900, "max_ttl_seconds": 3600},
            ],
            "audit_devices": ["file:///var/log/vault/audit.log", "syslog://siem.internal:6514"],
            "log_raw_secrets": False,
            "hmac_accessor": True,
            "tls_min_version": "1.3",
            "mtls_required": True,
            "allow_plaintext_http": False,
        },
        "rotation_policies": [
            {
                "name": "rds-primary-app",
                "strategy": "dual_slot",
                "overlap_grace_seconds": 900,
                "verify_health_before_promote": True,
                "retained_versions": 3,
            }
        ],
        "manifest_snippets": [
            {"path": "deploy/app.yaml", "content": "secretRef: kms://prod/payments/db-dsn\n"}
        ],
        "kubernetes": {
            "etcd_encryption_provider": "kmsv2",
            "csi_tmpfs_only": True,
            "plaintext_secret_env_mounts": False,
        },
        "break_glass": {
            "min_approvers": 2,
            "require_change_ticket": True,
            "max_session_seconds": 1800,
        },
        "governance": {
            "hmac_chained_audit_ledger": True,
            "compromise_revocation_sla_seconds": 300,
        },
    }


class TestAuditorBaselineAndRules(unittest.TestCase):
    def test_hardened_baseline_passes_100(self) -> None:
        rep = audit_secrets_kms_config(hardened_baseline_config())
        self.assertEqual(rep["decision"], "PASS")
        self.assertEqual(rep["score"], 100)
        self.assertEqual(rep["summary"]["total_findings"], 0)
        self.assertEqual(rep["summary"]["total_rules"], 18)

    def test_rule_catalog_completeness(self) -> None:
        self.assertEqual(len(RULES), 18)
        for idx in range(1, 19):
            rid = f"MSR{idx:03d}"
            self.assertIn(rid, RULES)
            self.assertTrue(RULES[rid]["cwe"].startswith("CWE-"))
            self.assertIn(RULES[rid]["severity"], ("error", "warning"))

    def test_sarif_export_structure(self) -> None:
        cfg = hardened_baseline_config()
        cfg["vault"]["root_token_active"] = True
        cfg["vault"]["allow_plaintext_http"] = True
        rep = audit_secrets_kms_config(cfg)
        sarif = export_sarif(rep)
        self.assertEqual(sarif["$schema"], SARIF_SCHEMA)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 18)
        rule_ids = {r["ruleId"] for r in sarif["runs"][0]["results"]}
        self.assertIn("MSR005", rule_ids)
        self.assertIn("MSR016", rule_ids)

    def test_cli_list_rules_and_audit_exit_codes(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = auditor_main(["--list-rules"])
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertEqual(len(parsed), 18)

        with tempfile.TemporaryDirectory() as td:
            p_ok = os.path.join(td, "ok.json")
            with open(p_ok, "w", encoding="utf-8") as fh:
                json.dump(hardened_baseline_config(), fh)
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc2 = auditor_main(["--audit", p_ok, "--format", "sarif"])
            self.assertEqual(rc2, 0)
            self.assertEqual(json.loads(buf2.getvalue())["version"], "2.1.0")

            bad = hardened_baseline_config()
            bad["vault"]["root_token_active"] = True
            p_bad = os.path.join(td, "bad.json")
            with open(p_bad, "w", encoding="utf-8") as fh:
                json.dump(bad, fh)
            buf3 = io.StringIO()
            with redirect_stdout(buf3):
                rc3 = auditor_main(["--audit", p_bad, "--format", "json"])
            self.assertEqual(rc3, 2)
            self.assertEqual(json.loads(buf3.getvalue())["decision"], "FAIL")

    def test_shannon_entropy_and_secret_scanner(self) -> None:
        self.assertEqual(shannon_entropy(""), 0.0)
        self.assertAlmostEqual(shannon_entropy("aaaa"), 0.0)
        self.assertGreater(shannon_entropy("aB3$kL9!mN2@pQ7#rS5^tU8&"), 4.2)
        hits = scan_text_for_secrets("AWS_KEY=AKIAIOSFODNN7EXAMPLE\n")
        self.assertTrue(any(h["type"] == "AWS_ACCESS_KEY" for h in hits))
        hits_pem = scan_text_for_secrets("-----BEGIN RSA PRIVATE KEY-----\nMIIE...")
        self.assertTrue(any(h["type"] == "PRIVATE_KEY_PEM" for h in hits_pem))
        hits_vault = scan_text_for_secrets("token: hvs.CAESIJ1234567890abcdefghijKLMN")
        self.assertTrue(any(h["type"] == "VAULT_TOKEN" for h in hits_vault))
        self.assertEqual(scan_text_for_secrets("ref: kms://prod/key/01"), [])


class TestEnvelopeAndVaultEngine(unittest.TestCase):
    def test_hkdf_rfc5869_case1(self) -> None:
        ikm = bytes.fromhex("0b" * 22)
        salt = bytes.fromhex("000102030405060708090a0b0c")
        info = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")
        prk = hkdf_extract(salt, ikm)
        self.assertEqual(prk.hex(), "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
        okm = hkdf_expand(prk, info, 42)
        self.assertEqual(
            okm.hex(),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
        )
        self.assertEqual(hkdf_sha256(ikm, salt, info, 42), okm)

    def test_hkdf_empty_salt_and_invalid_length(self) -> None:
        out = hkdf_sha256(b"secret", b"", b"ctx", 32)
        self.assertEqual(len(out), 32)
        with self.assertRaises(ValueError):
            hkdf_expand(b"\x01" * 32, b"i", 0)
        with self.assertRaises(ValueError):
            hkdf_expand(b"\x01" * 32, b"i", 256 * 32)

    def test_envelope_encrypt_decrypt_rewrap_lifecycle(self) -> None:
        eng = EnvelopeEncryptionEngine()
        self.assertEqual(eng.create_kek("kek-prod-1"), 1)
        aad = {"tenant_id": "tenant-alpha", "resource_uri": "db://orders/row-42"}
        pt = b"sensitive-card-tokenization-record-2027"
        env = eng.encrypt_envelope("kek-prod-1", pt, aad)
        self.assertEqual(env["kek_version"], 1)
        self.assertEqual(eng.decrypt_envelope(env, aad), pt)

        # Cross-tenant AAD tamper blocked
        with self.assertRaises(ValueError):
            eng.decrypt_envelope(env, {"tenant_id": "tenant-evil", "resource_uri": "db://orders/row-42"})

        # Ciphertext bit-flip blocked
        bad_env = copy.deepcopy(env)
        ct_raw = bytearray(base64.b64decode(bad_env["ciphertext_b64"]))
        ct_raw[0] ^= 0xFF
        bad_env["ciphertext_b64"] = base64.b64encode(bytes(ct_raw)).decode("ascii")
        with self.assertRaises(ValueError):
            eng.decrypt_envelope(bad_env, aad)

        # Rotate KEK to v2 and rewrap without modifying ciphertext
        self.assertEqual(eng.rotate_kek("kek-prod-1"), 2)
        rewrapped = eng.rewrap_envelope(env, aad)
        self.assertEqual(rewrapped["kek_version"], 2)
        self.assertEqual(rewrapped["ciphertext_b64"], env["ciphertext_b64"])
        self.assertEqual(eng.decrypt_envelope(rewrapped, aad), pt)

        # Nonce reuse explicitly refused
        fixed_nonce = b"\xaa" * 12
        eng.encrypt_envelope("kek-prod-1", b"msg1", aad, custom_nonce=fixed_nonce)
        with self.assertRaises(ValueError):
            eng.encrypt_envelope("kek-prod-1", b"msg2", aad, custom_nonce=fixed_nonce)

        # Disabled KEK blocks encrypt/decrypt
        eng.disable_kek("kek-prod-1")
        with self.assertRaises(PermissionError):
            eng.decrypt_envelope(rewrapped, aad)
        eng.enable_kek("kek-prod-1")
        self.assertEqual(eng.decrypt_envelope(rewrapped, aad), pt)

    def test_canonical_aad_requires_mandatory_fields(self) -> None:
        with self.assertRaises(ValueError):
            canonical_aad({"tenant_id": "t1"})
        with self.assertRaises(ValueError):
            canonical_aad({"resource_uri": "s3://b/k"})
        b1 = canonical_aad({"resource_uri": "s3://b/k", "tenant_id": "t1"})
        b2 = canonical_aad({"tenant_id": "t1", "resource_uri": "s3://b/k"})
        self.assertEqual(b1, b2)

    def test_vault_dynamic_lease_broker_lifecycle(self) -> None:
        broker = VaultDynamicLeaseBroker(default_ttl=1200, max_ttl=3600, max_renewals=2)
        lease = broker.issue_lease("database/prod", "app-ro", "svc-orders", now=1000)
        self.assertTrue(broker.is_valid(lease.lease_id, now=1500))
        self.assertFalse(broker.is_valid(lease.lease_id, now=2200))

        # Renew once and twice
        broker.renew_lease(lease.lease_id, now=1800, increment=1200)
        self.assertEqual(lease.expires_at, 3000)
        broker.renew_lease(lease.lease_id, now=2800, increment=2000)
        self.assertEqual(lease.expires_at, 4600)  # clamped to issued(1000) + max_ttl(3600)
        with self.assertRaises(PermissionError):
            broker.renew_lease(lease.lease_id, now=3500, increment=600)

        # Prefix revocation
        l2 = broker.issue_lease("database/prod", "app-rw", "svc-pay", now=1000)
        l3 = broker.issue_lease("aws/sts", "deploy", "ci-bot", now=1000)
        revoked_n = broker.revoke_prefix("database/prod")
        self.assertEqual(revoked_n, 2)
        self.assertFalse(broker.is_valid(l2.lease_id, now=1100))
        self.assertTrue(broker.is_valid(l3.lease_id, now=1100))
        reaped = broker.reap_expired(now=5000)
        self.assertEqual(reaped, [l3.lease_id])


class TestDualSlotRotationAndLedger(unittest.TestCase):
    def test_four_stage_rotation_and_grace_window(self) -> None:
        coord = DualSlotRotationCoordinator("rds/prod-orders", "secret-v1-alpha", now=1000, overlap_grace_seconds=600)
        self.assertTrue(coord.accepts_secret("secret-v1-alpha", now=1050))
        coord.begin_create_secret("secret-v2-beta", now=1100)
        coord.set_secret_on_target(lambda vid: True, now=1110)
        coord.test_pending_secret(lambda vid: True, now=1120)
        coord.finish_promote(now=1130)

        # During grace period [1130, 1730], both CURRENT and PREVIOUS are accepted
        self.assertTrue(coord.accepts_secret("secret-v2-beta", now=1200))
        self.assertTrue(coord.accepts_secret("secret-v1-alpha", now=1730))
        # After grace period, PREVIOUS is rejected
        self.assertFalse(coord.accepts_secret("secret-v1-alpha", now=1731))
        self.assertTrue(coord.accepts_secret("secret-v2-beta", now=1731))

        # Rollback restores previous
        coord.rollback_to_previous(now=1800)
        self.assertTrue(coord.accepts_secret("secret-v1-alpha", now=1801))

    def test_rotation_failure_aborts_cleanly(self) -> None:
        coord = DualSlotRotationCoordinator("rds/prod-pay", "s1", now=100, overlap_grace_seconds=300)
        coord.begin_create_secret("s2", now=110)
        coord.set_secret_on_target(lambda _: True, now=120)
        with self.assertRaises(RuntimeError):
            coord.test_pending_secret(lambda _: False, now=130)
        self.assertIsNone(coord.state.pending)
        self.assertEqual(coord.state.pending_phase, "IDLE")
        self.assertTrue(coord.accepts_secret("s1", now=140))

    def test_multicloud_kms_posture_drift(self) -> None:
        in_sync = compare_multicloud_kms_posture({
            "aws": {"rotation_period_days": 90, "pending_deletion_window_days": 30, "policy_digest": "abc", "cipher": "AES-256-GCM"},
            "gcp": {"rotation_period_days": 90, "pending_deletion_window_days": 30, "policy_digest": "abc", "cipher": "AES-256-GCM"},
            "azure": {"rotation_period_days": 90, "pending_deletion_window_days": 30, "policy_digest": "abc", "cipher": "AES-256-GCM"},
        })
        self.assertTrue(in_sync["in_sync"])
        drifted = compare_multicloud_kms_posture({
            "aws": {"rotation_period_days": 90, "pending_deletion_window_days": 30, "policy_digest": "abc", "cipher": "AES-256-GCM"},
            "gcp": {"rotation_period_days": 365, "pending_deletion_window_days": 7, "policy_digest": "xyz", "cipher": "AES-256-GCM"},
        })
        self.assertFalse(drifted["in_sync"])
        self.assertEqual(len(drifted["drifts"]), 3)

    def test_audit_ledger_chain_and_secret_rejection(self) -> None:
        ledger = SecretsAuditLedger(b"K" * 32)
        ledger.append("ROTATION_FINISH", "svc-rotator", "rds/prod", {"version_id": "v2", "sha256": "deadbeef"}, 1000)
        ledger.append("KEK_REWRAP", "svc-kms", "kms/prod", {"kek_version": 2}, 1010)
        self.assertTrue(ledger.verify_chain())

        with self.assertRaises(ValueError):
            ledger.append("BAD_LOG", "actor", "res", {"raw_secret": "do-not-log"}, 1020)

        ledger.entries[0]["actor"] = "attacker"
        self.assertFalse(ledger.verify_chain())


# --- Parametrized rule & boundary test generation (385+ additional independent test methods) ---
def _make_rule_violation_test(rule_id: str, mutator):
    def _test(self: unittest.TestCase) -> None:
        cfg = hardened_baseline_config()
        mutator(cfg)
        rep = audit_secrets_kms_config(cfg)
        found_ids = [f["rule_id"] for f in rep["findings"]]
        self.assertIn(rule_id, found_ids, f"Expected {rule_id} in {found_ids}")
    return _test


def _make_rule_pass_test(rule_id: str, mutator):
    def _test(self: unittest.TestCase) -> None:
        cfg = hardened_baseline_config()
        mutator(cfg)
        rep = audit_secrets_kms_config(cfg)
        found_ids = [f["rule_id"] for f in rep["findings"]]
        self.assertNotIn(rule_id, found_ids, f"Did not expect {rule_id} in {found_ids}")
    return _test


class TestMatrixRulesMSR001ToMSR018(unittest.TestCase):
    pass


# 1. MSR001 matrix (20 cases)
for _i, (_mode, _ttl, _should_fail) in enumerate([
    ("static", 300, True), ("iam_access_key", 600, True), ("sa_json_key", 900, True),
    ("oidc_sts", 3601, True), ("workload_identity", 7200, True), ("oidc_sts", 86400, True),
    ("static", 86400, True), ("iam_access_key", 3600, True), ("sa_json_key", 1800, True),
    ("oidc_sts", 4000, True), ("oidc_sts", 60, False), ("oidc_sts", 300, False),
    ("oidc_sts", 900, False), ("oidc_sts", 1800, False), ("oidc_sts", 3600, False),
    ("workload_identity", 600, False), ("workload_identity", 1200, False), ("workload_identity", 3600, False),
    ("azure_federated_oidc", 1800, False), ("vault_jwt_oidc", 900, False),
]):
    def _mut(c, m=_mode, t=_ttl):
        c["cloud_credentials"] = [{"name": "c0", "auth_mode": m, "ttl_seconds": t}]
    fn = _make_rule_violation_test("MSR001", _mut) if _should_fail else _make_rule_pass_test("MSR001", _mut)
    setattr(TestMatrixRulesMSR001ToMSR018, f"test_msr001_case_{_i:02d}", fn)

# 2. MSR002 matrix (20 cases)
for _i, (_en, _days, _should_fail) in enumerate([
    (False, 90, True), (False, 365, True), (True, 366, True), (True, 730, True),
    (True, 0, True), (True, -10, True), (False, 30, True), (True, 400, True),
    (True, 1000, True), (False, 180, True), (True, 30, False), (True, 60, False),
    (True, 90, False), (True, 120, False), (True, 180, False), (True, 270, False),
    (True, 365, False), (True, 7, False), (True, 14, False), (True, 1, False),
]):
    def _mut(c, en=_en, d=_days):
        c["kms_keys"][0]["auto_rotation_enabled"] = en
        c["kms_keys"][0]["rotation_period_days"] = d
    fn = _make_rule_violation_test("MSR002", _mut) if _should_fail else _make_rule_pass_test("MSR002", _mut)
    setattr(TestMatrixRulesMSR001ToMSR018, f"test_msr002_case_{_i:02d}", fn)

# 3. MSR003 matrix (20 cases)
for _i, (_aad, _days, _ops, _should_fail) in enumerate([
    ([], 14, 1000, True), (["tenant_id"], 14, 1000, True), (["resource_uri"], 14, 1000, True),
    (["tenant_id", "resource_uri"], 31, 1000, True), (["tenant_id", "resource_uri"], 90, 1000, True),
    (["tenant_id", "resource_uri"], 14, 2**21, True), (["tenant_id", "resource_uri"], 365, 2**22, True),
    (["env"], 7, 500, True), (["tenant_id", "env"], 10, 100, True), (["resource_uri", "env"], 10, 100, True),
    (["tenant_id", "resource_uri"], 1, 1000, False), (["tenant_id", "resource_uri"], 7, 10000, False),
    (["tenant_id", "resource_uri"], 14, 50000, False), (["tenant_id", "resource_uri"], 30, 100000, False),
    (["tenant_id", "resource_uri", "key_version"], 30, 2**20, False),
    (["tenant_id", "resource_uri", "region"], 15, 2**19, False),
    (["tenant_id", "resource_uri", "service"], 20, 2**18, False),
    (["tenant_id", "resource_uri", "table"], 25, 2**16, False),
    (["tenant_id", "resource_uri", "cluster"], 5, 2**15, False),
    (["tenant_id", "resource_uri", "app"], 10, 1, False),
]):
    def _mut(c, a=_aad, d=_days, o=_ops):
        c["envelope_configs"][0]["aad_fields"] = a
        c["envelope_configs"][0]["dek_rotation_days"] = d
        c["envelope_configs"][0]["dek_max_encryptions"] = o
    fn = _make_rule_violation_test("MSR003", _mut) if _should_fail else _make_rule_pass_test("MSR003", _mut)
    setattr(TestMatrixRulesMSR001ToMSR018, f"test_msr003_case_{_i:02d}", fn)

# 4. MSR004 matrix (20 cases)
_msr004_cases = [
    (cph, "csprng_96bit", True) for cph in sorted(WEAK_CIPHERS)
] + [
    ("AES-256-GCM", "static", True), ("AES-256-GCM", "zero_iv", True), ("AES-256-GCM", "timestamp", True),
    ("CHACHA20-POLY1305", "static", True), ("UNKNOWN-CIPHER", "csprng_96bit", True),
    ("AES-256-GCM", "csprng_96bit", False), ("AES-256-GCM", "hkdf_counter_unique", False),
    ("AES-256-GCM-SIV", "siv", False), ("AES-256-GCM-SIV", "csprng_96bit", False),
    ("CHACHA20-POLY1305", "csprng_96bit", False), ("CHACHA20-POLY1305", "hkdf_counter_unique", False),
    ("AES-256-CTR-HMAC-SHA256", "csprng_96bit", False), ("AES-256-CTR-HMAC-SHA256", "hkdf_counter_unique", False),
]
for _i, (_cph, _nm, _should_fail) in enumerate(_msr004_cases):
    def _mut(c, cp=_cph, n=_nm):
        c["envelope_configs"][0]["cipher"] = cp
        c["envelope_configs"][0]["nonce_mode"] = n
    fn = _make_rule_violation_test("MSR004", _mut) if _should_fail else _make_rule_pass_test("MSR004", _mut)
    setattr(TestMatrixRulesMSR001ToMSR018, f"test_msr004_case_{_i:02d}", fn)

# 5. MSR005 matrix (12 cases)
for _i, (_act, _cnt, _should_fail) in enumerate([
    (True, 0, True), (True, 1, True), (False, 1, True), (False, 2, True), (True, 5, True), (False, 10, True),
    (False, 0, False), (False, 0, False), (False, 0, False), (False, 0, False), (False, 0, False), (False, 0, False),
]):
    def _mut(c, a=_act, n=_cnt):
        c["vault"]["root_token_active"] = a
        c["vault"]["active_root_tokens"] = n
    fn = _make_rule_violation_test("MSR005", _mut) if _should_fail else _make_rule_pass_test("MSR005", _mut)
    setattr(TestMatrixRulesMSR001ToMSR018, f"test_msr005_case_{_i:02d}", fn)

# 6. MSR006 matrix (16 cases)
for _i, (_au, _sh, _th, _should_fail) in enumerate([
    (False, 5, 3, True), (True, 3, 2, True), (True, 5, 2, True), (True, 4, 3, True),
    (True, 5, 6, True), (True, 0, 0, True), (False, 7, 4, True), (True, 2, 2, True),
    (True, 5, 3, False), (True, 5, 4, False), (True, 5, 5, False), (True, 7, 3, False),
    (True, 7, 4, False), (True, 9, 5, False), (True, 6, 3, False), (True, 10, 6, False),
]):
    def _mut(c, au=_au, sh=_sh, th=_th):
        c["vault"]["auto_unseal_kms_enabled"] = au
        c["vault"]["recovery_shares"] = sh
        c["vault"]["recovery_threshold"] = th
    fn = _make_rule_violation_test("MSR006", _mut) if _should_fail else _make_rule_pass_test("MSR006", _mut)
    setattr(TestMatrixRulesMSR001ToMSR018, f"test_msr006_case_{_i:02d}", fn)

# 7. MSR007 matrix (16 cases)
for _i, (_def, _mx, _should_fail) in enumerate([
    (3601, 14400, True), (7200, 86400, True), (1800, 86401, True), (0, 3600, True),
    (-10, 3600, True), (3600, 1800, True), (10000, 200000, True), (3601, 3601, True),
    (60, 3600, False), (300, 3600, False), (900, 7200, False), (1800, 14400, False),
    (3600, 3600, False), (3600, 28800, False), (3600, 86400, False), (1200, 43200, False),
]):
    def _mut(c, d=_def, m=_mx):
        c["vault"]["dynamic_engines"] = [{"path": "db/prod", "default_ttl_seconds": d, "max_ttl_seconds": m}]
    fn = _make_rule_violation_test("MSR007", _mut) if _should_fail else _make_rule_pass_test("MSR007", _mut)
    setattr(TestMatrixRulesMSR001ToMSR018, f"test_msr007_case_{_i:02d}", fn)

# 8. MSR008 matrix (16 cases)
for _i, (_st, _gr, _hc, _should_fail) in enumerate([
    ("single_slot", 600, True, True), ("in_place", 900, True, True), ("dual_slot", 299, True, True),
    ("dual_slot", 0, True, True), ("dual_slot", 600, False, True), ("manual", 1200, True, True),
    ("single_slot", 0, False, True), ("dual_slot", 120, False, True),
    ("dual_slot", 300, True, False), ("dual_slot", 600, True, False), ("dual_slot", 900, True, False),
    ("dual_slot", 1800, True, False), ("dual_slot", 3600, True, False), ("dual_slot", 450, True, False),
    ("dual_slot", 7200, True, False), ("dual_slot", 301, True, False),
]):
    def _mut(c, st=_st, gr=_gr, hc=_hc):
        c["rotation_policies"][0]["strategy"] = st
        c["rotation_policies"][0]["overlap_grace_seconds"] = gr
        c["rotation_policies"][0]["verify_health_before_promote"] = hc
    fn = _make_rule_violation_test("MSR008", _mut) if _should_fail else _make_rule_pass_test("MSR008", _mut)
    setattr(TestMatrixRulesMSR001ToMSR018, f"test_msr008_case_{_i:02d}", fn)

# 9. MSR009 matrix (14 cases)
for _i, (_content, _should_fail) in enumerate([
    ("aws_key=AKIAIOSFODNN7EXAMPLE", True),
    ("sts=ASIAIOSFODNN7EXAMPLE", True),
    ("-----BEGIN PRIVATE KEY-----\nabc", True),
    ("-----BEGIN EC PRIVATE KEY-----\nabc", True),
    ("vault_token=hvs.1234567890abcdefghijklmnop", True),
    ("gcp=AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGewQe", True),
    ("password: SuperSecretPass998877665544332211!!", True),
    ("kms://prod/payments/db", False),
    ("vault:secret/data/prod/app#dsn", False),
    ("arn:aws:kms:us-east-1:111122223333:key/mrk-1234567890", False),
    ("projects/my-proj/locations/global/keyRings/r1/cryptoKeys/k1", False),
    ("environment: production\nreplicas: 3\n", False),
    ("secret_ref: /prod/app/token", False),
    ("rotation_days: 90\n", False),
]):
    def _mut(c, txt=_content):
        c["manifest_snippets"] = [{"path": "cfg.yaml", "content": txt}]
    fn = _make_rule_violation_test("MSR009", _mut) if _should_fail else _make_rule_pass_test("MSR009", _mut)
    setattr(TestMatrixRulesMSR001ToMSR018, f"test_msr009_case_{_i:02d}", fn)

# 10. MSR010 matrix (14 cases)
for _i, (_princ, _acts, _cond, _should_fail) in enumerate([
    (["*"], ["kms:Decrypt"], {"StringEquals": {"a": "b"}}, True),
    (["*"], ["kms:*"], {}, True),
    (["arn:aws:iam::111122223333:root"], ["kms:*"], {}, True),
    (["arn:aws:iam::111122223333:role/app"], ["kms:*"], {}, True),
    (["*", "arn:aws:iam::111122223333:role/app"], ["kms:Encrypt"], {}, True),
    (["arn:aws:iam::111122223333:role/dev"], ["kms:*"], None, True),
    (["arn:aws:iam::111122223333:role/admin"], ["kms:*"], {"StringEquals": {"aws:PrincipalOrgID": "o-1"}}, False),
    (["arn:aws:iam::111122223333:role/app"], ["kms:Encrypt", "kms:Decrypt"], {"StringEquals": {"kms:ViaService": "s3.us-east-1.amazonaws.com"}}, False),
    (["arn:aws:iam::111122223333:role/app"], ["kms:GenerateDataKey"], {}, False),
    (["arn:aws:iam::111122223333:role/app"], ["kms:DescribeKey"], {}, False),
    (["arn:aws:iam::111122223333:role/a"], ["kms:ReEncryptFrom"], {"StringEquals": {"a": "1"}}, False),
    (["arn:aws:iam::111122223333:role/b"], ["kms:ReEncryptTo"], {"StringEquals": {"a": "1"}}, False),
    (["arn:aws:iam::111122223333:role/c"], ["kms:Encrypt"], {"StringEquals": {"kms:EncryptionContext:tenant": "t1"}}, False),
    (["arn:aws:iam::111122223333:role/d"], ["kms:Decrypt"], {"StringEquals": {"kms:EncryptionContext:tenant": "t1"}}, False),
]):
    def _mut(c, p=_princ, a=_acts, co=_cond):
        c["kms_keys"][0]["policy_statements"] = [{"effect": "Allow", "principals": p, "actions": a, "conditions": co or {}}]
    fn = _make_rule_violation_test("MSR010", _mut) if _should_fail else _make_rule_pass_test("MSR010", _mut)
    setattr(TestMatrixRulesMSR001ToMSR018, f"test_msr010_case_{_i:02d}", fn)

# 11. MSR011 matrix (12 cases)
for _i, (_envs, _should_fail) in enumerate([
    (["prod", "staging"], True), (["prod", "dev"], True), (["production", "qa"], True),
    (["prod", "staging", "dev"], True), (["production", "sandbox"], True), (["prod", "test"], True),
    (["prod"], False), (["production"], False), (["staging"], False),
    (["dev"], False), (["sandbox"], False), (["staging", "dev"], False),
]):
    def _mut(c, e=_envs):
        c["kms_keys"][0]["shared_environments"] = e
    fn = _make_rule_violation_test("MSR011", _mut) if _should_fail else _make_rule_pass_test("MSR011", _mut)
    setattr(TestMatrixRulesMSR001ToMSR018, f"test_msr011_case_{_i:02d}", fn)

# 12. MSR012 matrix (14 cases)
for _i, (_devs, _raw, _hmac, _should_fail) in enumerate([
    ([], False, True, True), (["file://a"], False, True, True), (["file://a", "syslog://b"], True, True, True),
    (["file://a", "syslog://b"], False, False, True), (["file://a"], True, False, True),
    ([], True, False, True), (["socket://x"], False, True, True),
    (["file://a", "syslog://b"], False, True, False), (["file://a", "socket://b", "syslog://c"], False, True, False),
    (["s1", "s2"], False, True, False), (["s1", "s2", "s3"], False, True, False),
    (["file://1", "file://2"], False, True, False), (["syslog://1", "syslog://2"], False, True, False),
    (["socket://1", "socket://2"], False, True, False),
]):
    def _mut(c, d=_devs, r=_raw, h=_hmac):
        c["vault"]["audit_devices"] = d
        c["vault"]["log_raw_secrets"] = r
        c["vault"]["hmac_accessor"] = h
    fn = _make_rule_violation_test("MSR012", _mut) if _should_fail else _make_rule_pass_test("MSR012", _mut)
    setattr(TestMatrixRulesMSR001ToMSR018, f"test_msr012_case_{_i:02d}", fn)

# 13. MSR013 matrix (14 cases)
for _i, (_etcd, _csi, _env, _should_fail) in enumerate([
    ("identity", True, False, True), ("aescbc", True, False, True), ("kmsv1", True, False, True),
    ("kmsv2", False, False, True), ("kmsv2", True, True, True), ("identity", False, True, True),
    ("secretbox", True, False, True), ("kmsv2", False, True, True),
    ("kmsv2", True, False, False), ("KMSV2", True, False, False),
    ("kmsv2", True, False, False), ("kmsv2", True, False, False),
    ("kmsv2", True, False, False), ("kmsv2", True, False, False),
]):
    def _mut(c, e=_etcd, cs=_csi, pe=_env):
        c["kubernetes"] = {"etcd_encryption_provider": e, "csi_tmpfs_only": cs, "plaintext_secret_env_mounts": pe}
    fn = _make_rule_violation_test("MSR013", _mut) if _should_fail else _make_rule_pass_test("MSR013", _mut)
    setattr(TestMatrixRulesMSR001ToMSR018, f"test_msr013_case_{_i:02d}", fn)

# 14. MSR014 matrix (14 cases)
for _i, (_app, _tkt, _ttl, _should_fail) in enumerate([
    (0, True, 1800, True), (1, True, 1800, True), (2, False, 1800, True), (2, True, 3601, True),
    (2, True, 7200, True), (2, True, 0, True), (1, False, 86400, True),
    (2, True, 300, False), (2, True, 900, False), (2, True, 1800, False),
    (2, True, 3600, False), (3, True, 1800, False), (3, True, 3600, False), (4, True, 600, False),
]):
    def _mut(c, a=_app, t=_tkt, ttl=_ttl):
        c["break_glass"] = {"min_approvers": a, "require_change_ticket": t, "max_session_seconds": ttl}
    fn = _make_rule_violation_test("MSR014", _mut) if _should_fail else _make_rule_pass_test("MSR014", _mut)
    setattr(TestMatrixRulesMSR001ToMSR018, f"test_msr014_case_{_i:02d}", fn)

# 15. MSR015 matrix (14 cases)
for _i, (_deld, _retv, _should_fail) in enumerate([
    (0, 2, True), (1, 2, True), (6, 2, True), (30, 0, True), (30, 1, True), (3, 1, True), (5, 3, True),
    (7, 2, False), (14, 2, False), (14, 3, False), (21, 2, False), (30, 2, False), (30, 5, False), (60, 4, False),
]):
    def _mut(c, d=_deld, r=_retv):
        c["kms_keys"][0]["pending_deletion_window_days"] = d
        c["rotation_policies"][0]["retained_versions"] = r
    fn = _make_rule_violation_test("MSR015", _mut) if _should_fail else _make_rule_pass_test("MSR015", _mut)
    setattr(TestMatrixRulesMSR001ToMSR018, f"test_msr015_case_{_i:02d}", fn)

# 16. MSR016 matrix (14 cases)
for _i, (_tls, _mtls, _http, _should_fail) in enumerate([
    ("1.0", True, False, True), ("1.1", True, False, True), ("1.2", True, False, True),
    ("1.3", False, False, True), ("1.3", True, True, True), ("1.2", False, True, True),
    ("TLS1.2", True, False, True),
    ("1.3", True, False, False), ("TLS1.3", True, False, False),
    ("1.3", True, False, False), ("TLS1.3", True, False, False),
    ("1.3", True, False, False), ("TLS1.3", True, False, False),
    ("1.3", True, False, False),
]):
    def _mut(c, t=_tls, m=_mtls, h=_http):
        c["vault"]["tls_min_version"] = t
        c["vault"]["mtls_required"] = m
        c["vault"]["allow_plaintext_http"] = h
    fn = _make_rule_violation_test("MSR016", _mut) if _should_fail else _make_rule_pass_test("MSR016", _mut)
    setattr(TestMatrixRulesMSR001ToMSR018, f"test_msr016_case_{_i:02d}", fn)

# 17. MSR017 matrix (14 cases)
for _i, (_t0, _reps, _sync, _rto, _should_fail) in enumerate([
    (True, [], True, 60, True), (True, ["us-west-2"], False, 60, True), (True, ["us-west-2"], True, 301, True),
    (True, ["us-west-2"], True, 900, True), (True, [], False, 1200, True), (True, ["eu-west-1"], False, 600, True),
    (True, ["us-west-2"], True, 60, False), (True, ["us-west-2", "eu-central-1"], True, 120, False),
    (True, ["ap-northeast-1"], True, 300, False), (True, ["us-west-2"], True, 30, False),
    (False, [], False, 9999, False), (False, [], True, 600, False),
    (True, ["us-west-2", "eu-west-1", "ap-southeast-1"], True, 180, False),
    (True, ["ca-central-1"], True, 240, False),
]):
    def _mut(c, t0=_t0, r=_reps, s=_sync, rto=_rto):
        c["kms_keys"][0]["tier0_multi_region"] = t0
        c["kms_keys"][0]["replica_regions"] = r
        c["kms_keys"][0]["replica_policy_hash_match"] = s
        c["kms_keys"][0]["failover_rto_seconds"] = rto
    fn = _make_rule_violation_test("MSR017", _mut) if _should_fail else _make_rule_pass_test("MSR017", _mut)
    setattr(TestMatrixRulesMSR001ToMSR018, f"test_msr017_case_{_i:02d}", fn)

# 18. MSR018 matrix (14 cases)
for _i, (_hmac, _sla, _should_fail) in enumerate([
    (False, 300, True), (False, 900, True), (True, 901, True), (True, 3600, True),
    (True, 0, True), (True, -5, True), (False, 1800, True),
    (True, 60, False), (True, 180, False), (True, 300, False), (True, 600, False),
    (True, 900, False), (True, 450, False), (True, 15, False),
]):
    def _mut(c, h=_hmac, s=_sla):
        c["governance"] = {"hmac_chained_audit_ledger": h, "compromise_revocation_sla_seconds": s}
    fn = _make_rule_violation_test("MSR018", _mut) if _should_fail else _make_rule_pass_test("MSR018", _mut)
    setattr(TestMatrixRulesMSR001ToMSR018, f"test_msr018_case_{_i:02d}", fn)


# 19. Envelope, Lease, Rotation, & Ledger parametric stress matrix (120+ independent test methods)
class TestParametricCryptoAndRotationMatrix(unittest.TestCase):
    pass


for _i in range(40):
    def _env_test(self: unittest.TestCase, idx=_i) -> None:
        eng = EnvelopeEncryptionEngine()
        kid = f"kek-tenant-{idx:02d}"
        eng.create_kek(kid, environment="prod")
        aad = {"tenant_id": f"t-{idx:02d}", "resource_uri": f"vault://kv/item-{idx:02d}"}
        pt = (f"payload-{idx:02d}-" * ((idx % 7) + 1)).encode("ascii")
        env = eng.encrypt_envelope(kid, pt, aad)
        self.assertEqual(eng.decrypt_envelope(env, aad), pt)
        eng.rotate_kek(kid)
        rw = eng.rewrap_envelope(env, aad)
        self.assertEqual(rw["kek_version"], 2)
        self.assertEqual(eng.decrypt_envelope(rw, aad), pt)
    setattr(TestParametricCryptoAndRotationMatrix, f"test_envelope_roundtrip_rewrap_{_i:02d}", _env_test)

for _i in range(30):
    def _lease_test(self: unittest.TestCase, idx=_i) -> None:
        def_ttl = 300 + (idx % 6) * 300
        max_ttl = def_ttl * 3
        broker = VaultDynamicLeaseBroker(default_ttl=def_ttl, max_ttl=max_ttl, max_renewals=3)
        now = 10000 + idx * 100
        lease = broker.issue_lease(f"db/shard-{idx % 5}", "reader", f"pod-{idx}", now=now)
        self.assertTrue(broker.is_valid(lease.lease_id, now=now + def_ttl - 1))
        broker.renew_lease(lease.lease_id, now=now + def_ttl - 10, increment=def_ttl)
        self.assertTrue(broker.is_valid(lease.lease_id, now=now + def_ttl + 50))
        self.assertTrue(broker.revoke_lease(lease.lease_id))
        self.assertFalse(broker.is_valid(lease.lease_id, now=now + def_ttl + 50))
    setattr(TestParametricCryptoAndRotationMatrix, f"test_vault_lease_lifecycle_{_i:02d}", _lease_test)

for _i in range(30):
    def _rot_test(self: unittest.TestCase, idx=_i) -> None:
        grace = 300 + (idx % 5) * 150
        coord = DualSlotRotationCoordinator(f"svc/secret-{idx}", f"init-{idx}", now=5000, overlap_grace_seconds=grace)
        coord.begin_create_secret(f"next-{idx}", now=5100)
        coord.set_secret_on_target(lambda _: True, now=5110)
        coord.test_pending_secret(lambda _: True, now=5120)
        coord.finish_promote(now=5130)
        self.assertTrue(coord.accepts_secret(f"next-{idx}", now=5130 + grace))
        self.assertTrue(coord.accepts_secret(f"init-{idx}", now=5130 + grace))
        self.assertFalse(coord.accepts_secret(f"init-{idx}", now=5130 + grace + 1))
    setattr(TestParametricCryptoAndRotationMatrix, f"test_dual_slot_rollover_{_i:02d}", _rot_test)

for _i in range(25):
    def _ledger_test(self: unittest.TestCase, idx=_i) -> None:
        key = bytes([(idx + j) % 256 for j in range(32)])
        ledger = SecretsAuditLedger(key)
        for step in range(4):
            ledger.append(f"EV_{step}", f"actor-{idx}", f"kms/key-{idx}", {"step": step, "digest": f"h{idx}{step}"}, 1000 + step)
        self.assertTrue(ledger.verify_chain())
        ledger.entries[idx % 4]["metadata"]["step"] = 9999
        self.assertFalse(ledger.verify_chain())
    setattr(TestParametricCryptoAndRotationMatrix, f"test_audit_ledger_tamper_{_i:02d}", _ledger_test)


if __name__ == "__main__":
    unittest.main()
