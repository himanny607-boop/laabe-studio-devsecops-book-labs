#!/usr/bin/env python3
"""
Comprehensive Zero-Dependency Unit Test Suite for Book 323 (Lab #114):
Terraform & OpenTofu IaC Drift, State Locking & Policy Guards.
Run: PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
"""
from __future__ import annotations

import contextlib
import copy
import hashlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List

from iac_drift_statelock_policy_auditor import (
    PROTECTED_STATEFUL_TYPES,
    RULE_CATALOG,
    audit_iac_config,
    build_sarif_report,
    main as auditor_main,
    sample_hardened_config,
)
from iac_plan_drift_and_statelock_engine import (
    DriftReconciliationEngine,
    PlanBlastRadiusAnalyzer,
    StateLockCoordinator,
    TIER0_STATEFUL_TYPES,
)
from iac_policy_gate_and_audit_ledger import (
    IacGovernanceAuditLedger,
    IacPolicyAsCodeEngine,
    PlanArtifactSigner,
)


def make_clean_plan() -> Dict[str, Any]:
    return {
        "module_calls": [
            {"name": "vpc_core", "source": "registry.opentofu.org/org/vpc/aws"},
            {"name": "eks_prod", "source": "git::https://github.com/org/tf-eks.git?ref=" + "a" * 40},
        ],
        "resource_changes": [
            {
                "address": "aws_db_instance.primary",
                "type": "aws_db_instance",
                "monthly_cost_delta_usd": 320.0,
                "change": {
                    "actions": ["create"],
                    "after": {
                        "storage_encrypted": True,
                        "kms_key_id": "arn:aws:kms:us-east-1:111122223333:key/abc",
                        "publicly_accessible": False,
                        "backup_retention_period": 14,
                        "tags": {
                            "owner": "platform-sec",
                            "env": "production",
                            "cost_center": "cc-1042",
                            "data_classification": "confidential",
                        },
                    },
                },
            },
            {
                "address": "aws_security_group.app",
                "type": "aws_security_group",
                "monthly_cost_delta_usd": 0.0,
                "change": {
                    "actions": ["update"],
                    "after": {
                        "ingress": [
                            {"from_port": 443, "to_port": 443, "cidr_blocks": ["10.0.0.0/16"]},
                        ],
                        "tags": {
                            "owner": "platform-sec",
                            "env": "production",
                            "cost_center": "cc-1042",
                            "data_classification": "internal",
                        },
                    },
                },
            },
        ],
    }


class TestIacAuditorBaselineAndRules(unittest.TestCase):
    def test_hardened_baseline_scores_100(self) -> None:
        r = audit_iac_config(sample_hardened_config())
        self.assertEqual(r.score, 100)
        self.assertTrue(r.passed)
        self.assertEqual(r.findings, [])
        self.assertEqual(r.rules_evaluated, 18)

    def test_malformed_root_fails_closed(self) -> None:
        r = audit_iac_config(["not", "a", "dict"])  # type: ignore[arg-type]
        self.assertFalse(r.passed)
        self.assertEqual(r.score, 0)
        self.assertEqual(r.findings[0].rule_id, "IAC018")

    def test_empty_dict_triggers_multiple_blocking_findings(self) -> None:
        r = audit_iac_config({})
        self.assertFalse(r.passed)
        self.assertEqual(r.score, 0)
        ids = {f.rule_id for f in r.findings}
        for req in ("IAC001", "IAC002", "IAC003", "IAC004", "IAC006", "IAC008", "IAC009", "IAC010", "IAC011", "IAC016", "IAC017", "IAC018"):
            self.assertIn(req, ids)

    def test_sarif_2_1_0_schema_structure_clean(self) -> None:
        r = audit_iac_config(sample_hardened_config())
        s = build_sarif_report(r, "clean.json")
        self.assertEqual(s["version"], "2.1.0")
        self.assertIn("sarif-2.1.0", s["$schema"])
        self.assertEqual(len(s["runs"][0]["tool"]["driver"]["rules"]), 18)
        self.assertEqual(s["runs"][0]["results"], [])

    def test_sarif_2_1_0_with_findings_populates_locations(self) -> None:
        cfg = sample_hardened_config()
        cfg["backend"]["type"] = "local"
        cfg["ci_pipeline"]["blind_auto_approve"] = True
        r = audit_iac_config(cfg)
        s = build_sarif_report(r, "bad.json")
        res = s["runs"][0]["results"]
        self.assertGreaterEqual(len(res), 2)
        for item in res:
            self.assertIn("ruleId", item)
            self.assertIn("cwe", item["properties"])
            self.assertEqual(item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "bad.json")

    def test_cli_demo_returns_zero(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = auditor_main(["--demo", "--json"])
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertEqual(parsed["score"], 100)

    def test_cli_input_and_sarif_output(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            in_p = Path(td) / "manifest.json"
            sarif_p = Path(td) / "out.sarif"
            cfg = sample_hardened_config()
            cfg["backend"]["type"] = "local"
            in_p.write_text(json.dumps(cfg), encoding="utf-8")
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = auditor_main(["--input", str(in_p), "--sarif", str(sarif_p)])
            self.assertEqual(rc, 1)
            self.assertTrue(sarif_p.exists())
            sarif = json.loads(sarif_p.read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertTrue(any(x["ruleId"] == "IAC001" for x in sarif["runs"][0]["results"]))

    def test_cli_no_args_returns_two(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = auditor_main([])
        self.assertEqual(rc, 2)

    def test_config_fingerprint_is_deterministic(self) -> None:
        r1 = audit_iac_config(sample_hardened_config())
        r2 = audit_iac_config(sample_hardened_config())
        self.assertEqual(r1.config_fingerprint, r2.config_fingerprint)
        self.assertEqual(len(r1.config_fingerprint), 16)

    def test_to_dict_serializable(self) -> None:
        d = audit_iac_config(sample_hardened_config()).to_dict()
        txt = json.dumps(d)
        self.assertIn('"score": 100', txt)


class TestStateLockCoordinator(unittest.TestCase):
    def test_acquire_and_release_cycle(self) -> None:
        coord = StateLockCoordinator()
        ok, code, lease = coord.acquire("prod/network.tfstate", "ci-run-1", "apply", now_ts=1000, ttl_seconds=300)
        self.assertTrue(ok)
        self.assertEqual(code, "ACQUIRED")
        assert lease is not None
        self.assertEqual(lease.fencing_token, 1)
        ok_rel, rel_code = coord.release("prod/network.tfstate", lease.lock_id, "ci-run-1", now_ts=1050)
        self.assertTrue(ok_rel)
        self.assertEqual(rel_code, "RELEASED")

    def test_lock_contention_blocks_second_writer(self) -> None:
        coord = StateLockCoordinator()
        coord.acquire("prod/db.tfstate", "ci-run-1", "apply", now_ts=1000, ttl_seconds=600)
        ok, code, lease = coord.acquire("prod/db.tfstate", "ci-run-2", "apply", now_ts=1200, ttl_seconds=600)
        self.assertFalse(ok)
        self.assertIn("LOCK_HELD_BY:ci-run-1", code)
        self.assertIsNone(lease)

    def test_stale_lease_auto_reaped_with_monotonic_fencing_token(self) -> None:
        coord = StateLockCoordinator()
        _, _, l1 = coord.acquire("prod/db.tfstate", "ci-run-1", "apply", now_ts=1000, ttl_seconds=100)
        assert l1 is not None
        ok2, code2, l2 = coord.acquire("prod/db.tfstate", "ci-run-2", "apply", now_ts=1100, ttl_seconds=100)
        self.assertTrue(ok2)
        self.assertEqual(code2, "ACQUIRED")
        assert l2 is not None
        self.assertGreater(l2.fencing_token, l1.fencing_token)
        # Zombie writer with old fencing token rejected!
        ok_w1, code_w1 = coord.validate_write_token("prod/db.tfstate", l1.fencing_token, now_ts=1110)
        self.assertFalse(ok_w1)
        self.assertEqual(code_w1, "STALE_FENCING_TOKEN")
        ok_w2, code_w2 = coord.validate_write_token("prod/db.tfstate", l2.fencing_token, now_ts=1110)
        self.assertTrue(ok_w2)
        self.assertEqual(code_w2, "VALID_WRITE_TOKEN")

    def test_renew_extends_lease(self) -> None:
        coord = StateLockCoordinator()
        _, _, l1 = coord.acquire("prod/app.tfstate", "ci-1", "plan", now_ts=1000, ttl_seconds=200)
        assert l1 is not None
        ok, code = coord.renew("prod/app.tfstate", l1.lock_id, "ci-1", now_ts=1150, extend_seconds=500)
        self.assertTrue(ok)
        self.assertEqual(code, "RENEWED")
        self.assertEqual(l1.expires_at, 1650)

    def test_force_unlock_requires_dual_approver_and_ticket(self) -> None:
        coord = StateLockCoordinator()
        _, _, l1 = coord.acquire("prod/app.tfstate", "crashed-ci", "apply", now_ts=1000, ttl_seconds=600)
        assert l1 is not None
        ok_same, code_same = coord.force_unlock("prod/app.tfstate", l1.lock_id, "alice", "alice", "INC-1042", 1100)
        self.assertFalse(ok_same)
        self.assertEqual(code_same, "DUAL_APPROVAL_REQUIRED")
        ok_bad_tkt, code_bad_tkt = coord.force_unlock("prod/app.tfstate", l1.lock_id, "alice", "bob", "badticket", 1100)
        self.assertFalse(ok_bad_tkt)
        self.assertEqual(code_bad_tkt, "VALID_TICKET_REQUIRED")
        ok_good, code_good = coord.force_unlock("prod/app.tfstate", l1.lock_id, "alice", "bob", "INC-1042", 1100)
        self.assertTrue(ok_good)
        self.assertEqual(code_good, "FORCE_UNLOCKED")
        self.assertIsNone(coord.active_lease("prod/app.tfstate"))


class TestPlanBlastRadiusAndDrift(unittest.TestCase):
    def test_clean_plan_allowed(self) -> None:
        analyzer = PlanBlastRadiusAnalyzer()
        dec = analyzer.analyze(make_clean_plan())
        self.assertEqual(dec.decision, "ALLOW")
        self.assertEqual(dec.creates, 1)
        self.assertEqual(dec.updates, 1)
        self.assertEqual(dec.deletes, 0)

    def test_tier0_delete_requires_dual_approval(self) -> None:
        analyzer = PlanBlastRadiusAnalyzer()
        plan = {
            "resource_changes": [
                {"address": "aws_db_instance.prod", "type": "aws_db_instance", "change": {"actions": ["delete"], "after": None}}
            ]
        }
        dec = analyzer.analyze(plan, dual_approved=False)
        self.assertEqual(dec.decision, "REQUIRE_DUAL_APPROVAL")
        self.assertIn("aws_db_instance.prod", dec.tier0_destructive)
        dec2 = analyzer.analyze(plan, dual_approved=True)
        self.assertEqual(dec2.decision, "ALLOW")

    def test_secret_leak_in_plan_always_denied(self) -> None:
        analyzer = PlanBlastRadiusAnalyzer()
        plan = make_clean_plan()
        plan["resource_changes"][0]["change"]["after"]["aws_key"] = "AKIA" + "IOSFODNN7EXAMPLE"
        dec = analyzer.analyze(plan, dual_approved=True, finops_approved=True)
        self.assertEqual(dec.decision, "DENY")
        self.assertGreaterEqual(len(dec.secret_leaks), 1)

    def test_drift_reconciliation_clean_and_mutations(self) -> None:
        eng = DriftReconciliationEngine()
        desired = {
            "aws_s3_bucket.audit": {"type": "aws_s3_bucket", "attributes": {"acl": "private", "versioning": True}},
            "aws_instance.web": {"type": "aws_instance", "attributes": {"instance_type": "t3.medium", "tags": {"env": "prod"}}},
        }
        observed = copy.deepcopy(desired)
        self.assertEqual(eng.reconcile(desired, observed), [])
        observed["aws_s3_bucket.audit"]["attributes"]["acl"] = "public-read"
        observed["aws_s3_bucket.shadow"] = {"type": "aws_s3_bucket", "attributes": {"acl": "private"}}
        items = eng.reconcile(desired, observed)
        self.assertTrue(eng.has_blocking_drift(items))
        kinds = {i.drift_kind for i in items}
        self.assertIn("ATTRIBUTE_DRIFT", kinds)
        self.assertIn("SHADOW_UNMANAGED", kinds)


class TestPolicyGateSignerAndLedger(unittest.TestCase):
    def test_policy_gate_allows_clean_plan(self) -> None:
        gate = IacPolicyAsCodeEngine()
        res = gate.evaluate_plan(make_clean_plan())
        self.assertTrue(res.allowed)
        self.assertEqual(res.violations, [])

    def test_plan_signer_binds_and_detects_tamper(self) -> None:
        signer = PlanArtifactSigner(b"K" * 32)
        payload = b'{"resource_changes": []}'
        att = signer.sign_plan(payload, "prod-us-east-1", "a" * 40, now_ts=1000, ttl_seconds=600)
        ok, code = signer.verify_plan(payload, att, "prod-us-east-1", now_ts=1200)
        self.assertTrue(ok)
        self.assertEqual(code, "PLAN_VERIFIED")
        ok_t, code_t = signer.verify_plan(b'{"resource_changes": [1]}', att, "prod-us-east-1", now_ts=1200)
        self.assertFalse(ok_t)
        self.assertEqual(code_t, "PLAN_DIGEST_TAMPERED")
        ok_e, code_e = signer.verify_plan(payload, att, "prod-us-east-1", now_ts=1700)
        self.assertFalse(ok_e)
        self.assertEqual(code_e, "PLAN_EXPIRED")
        ok_w, code_w = signer.verify_plan(payload, att, "staging-us-east-1", now_ts=1200)
        self.assertFalse(ok_w)
        self.assertEqual(code_w, "WORKSPACE_MISMATCH")

    def test_hmac_ledger_chain_and_tamper_detection(self) -> None:
        ledger = IacGovernanceAuditLedger(b"L" * 32)
        for i in range(5):
            ledger.append("ci-bot", "plan", "prod-us-east-1", "ALLOW", {"run": i}, 1000 + i)
        ok, msg = ledger.verify_chain()
        self.assertTrue(ok)
        self.assertEqual(msg, "VERIFIED_5_ENTRIES")
        ledger.entries[2]["decision"] = "DENY"
        ok2, msg2 = ledger.verify_chain()
        self.assertFalse(ok2)
        self.assertIn("HMAC_TAMPER_DETECTED_AT_3", msg2)


# =============================================================================
# Parametric Exhaustive Test Registration (>= 370 Independent Unit Tests)
# =============================================================================

class TestParametricIacRuleMatrix(unittest.TestCase):
    pass


class TestParametricLockAndBlastRadius(unittest.TestCase):
    pass


class TestParametricPolicyDriftAndCrypto(unittest.TestCase):
    pass


def _attach_parametric_tests() -> None:
    # 1. All 18 rules catalog integrity (18 * 2 = 36 tests)
    for rid in sorted(RULE_CATALOG.keys()):
        def _mk_cat(r_id: str):
            def _t(self: unittest.TestCase) -> None:
                meta = RULE_CATALOG[r_id]
                self.assertIn(meta["severity"], {"CRITICAL", "HIGH", "MEDIUM", "LOW"})
                self.assertTrue(meta["cwe"].startswith("CWE-"))
                self.assertGreater(len(meta["remediation"]), 20)
            return _t
        setattr(TestParametricIacRuleMatrix, f"test_catalog_meta_{rid.lower()}", _mk_cat(rid))

        def _mk_sarif(r_id: str):
            def _t(self: unittest.TestCase) -> None:
                sarif = build_sarif_report(audit_iac_config(sample_hardened_config()))
                rule_ids = [r["id"] for r in sarif["runs"][0]["tool"]["driver"]["rules"]]
                self.assertIn(r_id, rule_ids)
            return _t
        setattr(TestParametricIacRuleMatrix, f"test_sarif_rule_registered_{rid.lower()}", _mk_sarif(rid))

    # 2. Backend types pass/fail (12 tests)
    for bt, ok_expected in [
        ("s3", True), ("gcs", True), ("azurerm", True), ("remote", True), ("cos", True), ("oss", True), ("pg", True),
        ("local", False), ("", False), ("memory", False), ("http", False), ("consul_legacy", False),
    ]:
        def _mk_bt(btype: str, expect: bool):
            def _t(self: unittest.TestCase) -> None:
                cfg = sample_hardened_config()
                cfg["backend"]["type"] = btype
                r = audit_iac_config(cfg)
                ids = {f.rule_id for f in r.findings}
                if expect:
                    self.assertNotIn("IAC001", ids)
                else:
                    self.assertIn("IAC001", ids)
            return _t
        setattr(TestParametricIacRuleMatrix, f"test_iac001_backend_{bt or 'empty'}", _mk_bt(bt, ok_expected))

    # 3. Encryption combinations (10 tests)
    for idx, (enc, kms, cse, method, expect) in enumerate([
        (True, "arn:aws:kms:us-east-1:1:key/a", False, "", True),
        (False, "", True, "aes_gcm", True),
        (False, "", True, "aws_kms_aes_gcm", True),
        (False, "", True, "gcp_kms_aes_gcm", True),
        (True, "", False, "", False),
        (False, "arn:aws:kms:us-east-1:1:key/a", False, "", False),
        (False, "", True, "rc4", False),
        (False, "", False, "", False),
        (True, "   ", False, "", False),
        (False, "", True, "", False),
    ]):
        def _mk_enc(e: bool, k: str, c: bool, m: str, exp: bool):
            def _t(self: unittest.TestCase) -> None:
                cfg = sample_hardened_config()
                cfg["backend"]["encrypt"] = e
                cfg["backend"]["kms_key_id"] = k
                cfg["backend"]["client_side_encryption"] = c
                cfg["backend"]["encryption_method"] = m
                ids = {f.rule_id for f in audit_iac_config(cfg).findings}
                self.assertEqual("IAC002" not in ids, exp)
            return _t
        setattr(TestParametricIacRuleMatrix, f"test_iac002_encryption_case_{idx:02d}", _mk_enc(enc, kms, cse, method, expect))

    # 4. State lock mechanisms & lock bypass (10 tests)
    for idx, (lm, bypass, exp) in enumerate([
        ("dynamodb", False, True),
        ("s3_native_lockfile", False, True),
        ("gcs_generation", False, True),
        ("azure_blob_lease", False, True),
        ("postgres_advisory", False, True),
        ("none", False, False),
        ("", False, False),
        ("dynamodb", True, False),
        ("s3_native_lockfile", True, False),
        ("file_flock", False, False),
    ]):
        def _mk_lm(lmech: str, bp: bool, expect: bool):
            def _t(self: unittest.TestCase) -> None:
                cfg = sample_hardened_config()
                cfg["backend"]["lock_mechanism"] = lmech
                cfg["ci_pipeline"]["allow_lock_false"] = bp
                ids = {f.rule_id for f in audit_iac_config(cfg).findings}
                self.assertEqual("IAC003" not in ids, expect)
            return _t
        setattr(TestParametricIacRuleMatrix, f"test_iac003_statelock_case_{idx:02d}", _mk_lm(lm, bypass, exp))

    # 5. State bucket versioning & retention boundaries (10 tests)
    for idx, (ver, days, ol, mfa, exp) in enumerate([
        (True, 90, True, False, True),
        (True, 180, False, True, True),
        (True, 365, True, True, True),
        (False, 180, True, True, False),
        (True, 89, True, True, False),
        (True, 30, True, True, False),
        (True, 0, True, True, False),
        (True, 180, False, False, False),
        (False, 0, False, False, False),
        (True, 91, True, False, True),
    ]):
        def _mk_ver(v: bool, d: int, o: bool, m: bool, expect: bool):
            def _t(self: unittest.TestCase) -> None:
                cfg = sample_hardened_config()
                cfg["backend"]["versioning_enabled"] = v
                cfg["backend"]["noncurrent_retention_days"] = d
                cfg["backend"]["object_lock_enabled"] = o
                cfg["backend"]["mfa_delete_enabled"] = m
                ids = {f.rule_id for f in audit_iac_config(cfg).findings}
                self.assertEqual("IAC004" not in ids, expect)
            return _t
        setattr(TestParametricIacRuleMatrix, f"test_iac004_versioning_case_{idx:02d}", _mk_ver(ver, days, ol, mfa, exp))

    # 6. Secret detection & sensitive flags (14 tests)
    secret_samples = [
        ("aws_key", "AKIA" + "IOSFODNN7EXAMPLE"),
        ("asia_key", "ASIA" + "IOSFODNN7EXAMPLE"),
        ("ghp_pat", "ghp_" + "A" * 36),
        ("gho_pat", "gho_" + "B" * 36),
        ("pem_rsa", "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIE"),
        ("pem_ec", "-----BEGIN " + "EC PRIVATE KEY-----\nMHcC"),
        ("stripe_live", "sk_" + "live_" + "51AbCdEfGhIjKlMnOpQrStUv"),
        ("pass_assign", "password = 'SuperSecretPassword123!'"),
        ("token_assign", 'api_token: "my_live_secret_token_999"'),
    ]
    for label, val in secret_samples:
        def _mk_sec(v: str):
            def _t(self: unittest.TestCase) -> None:
                cfg = sample_hardened_config()
                cfg["extra_note"] = v
                ids = {f.rule_id for f in audit_iac_config(cfg).findings}
                self.assertIn("IAC005", ids)
            return _t
        setattr(TestParametricIacRuleMatrix, f"test_iac005_secret_detect_{label}", _mk_sec(val))

    for vname in ("db_password", "stripe_api_key", "jwt_secret", "oauth_token", "tls_private_key"):
        def _mk_unsens(vn: str):
            def _t(self: unittest.TestCase) -> None:
                cfg = sample_hardened_config()
                cfg["variables"].append({"name": vn, "sensitive": False})
                ids = {f.rule_id for f in audit_iac_config(cfg).findings}
                self.assertIn("IAC005", ids)
            return _t
        setattr(TestParametricIacRuleMatrix, f"test_iac005_unsensitive_var_{vname}", _mk_unsens(vname))

    # 7. Provider & module pinning (12 tests)
    for idx, (ver_str, expect) in enumerate([
        ("= 5.82.0", True), ("5.82.0", True), ("= 1.0.0", True),
        (">= 5.0.0", False), ("~> 5.80", False), ("latest", False), ("", False), ("*", False),
    ]):
        def _mk_prov(vs: str, exp: bool):
            def _t(self: unittest.TestCase) -> None:
                cfg = sample_hardened_config()
                cfg["providers"] = [{"name": "hashicorp/aws", "version": vs}]
                ids = {f.rule_id for f in audit_iac_config(cfg).findings}
                self.assertEqual("IAC006" not in ids, exp)
            return _t
        setattr(TestParametricIacRuleMatrix, f"test_iac006_provider_pin_{idx:02d}", _mk_prov(ver_str, expect))

    for idx, (src, ver, exp) in enumerate([
        ("registry.opentofu.org/org/vpc/aws", "4.2.1", True),
        ("git::https://github.com/org/m.git?ref=" + "f" * 40, "", True),
        ("git::https://github.com/org/m.git?ref=main", "", False),
        ("registry.opentofu.org/org/vpc/aws", ">= 4.0", False),
    ]):
        def _mk_mod(s: str, v: str, expect: bool):
            def _t(self: unittest.TestCase) -> None:
                cfg = sample_hardened_config()
                cfg["modules"] = [{"name": "m1", "source": s, "version": v}]
                ids = {f.rule_id for f in audit_iac_config(cfg).findings}
                self.assertEqual("IAC006" not in ids, expect)
            return _t
        setattr(TestParametricIacRuleMatrix, f"test_iac006_module_pin_{idx:02d}", _mk_mod(src, ver, exp))

    # 8. IAC007 Destructive blast radius & Tier-0 types (18 tests)
    for t0 in sorted(PROTECTED_STATEFUL_TYPES):
        def _mk_t0(rtype: str):
            def _t(self: unittest.TestCase) -> None:
                cfg = sample_hardened_config()
                cfg["plan_summary"]["destroy_count"] = 1
                cfg["plan_summary"]["destructive_resource_types"] = [rtype]
                cfg["plan_summary"]["dual_approval_verified"] = False
                self.assertIn("IAC007", {f.rule_id for f in audit_iac_config(cfg).findings})
                cfg["plan_summary"]["dual_approval_verified"] = True
                self.assertNotIn("IAC007", {f.rule_id for f in audit_iac_config(cfg).findings})
            return _t
        setattr(TestParametricIacRuleMatrix, f"test_iac007_tier0_{t0}", _mk_t0(t0))

    for dc, rc, da, exp in [(0, 0, False, True), (3, 2, False, True), (4, 2, False, False), (6, 0, False, False), (6, 4, True, True)]:
        def _mk_cnt(d: int, r: int, a: bool, expect: bool):
            def _t(self: unittest.TestCase) -> None:
                cfg = sample_hardened_config()
                cfg["plan_summary"]["destroy_count"] = d
                cfg["plan_summary"]["replace_count"] = r
                cfg["plan_summary"]["dual_approval_verified"] = a
                self.assertEqual("IAC007" not in {f.rule_id for f in audit_iac_config(cfg).findings}, expect)
            return _t
        setattr(TestParametricIacRuleMatrix, f"test_iac007_counts_d{dc}_r{rc}_a{int(da)}", _mk_cnt(dc, rc, da, exp))

    # 9. IAC008-IAC018 boundary checks (44 tests)
    for idx, (en, iv, unres, blk, exp) in enumerate([
        (True, 1, 0, True, True), (True, 24, 0, True, True),
        (True, 25, 0, True, False), (True, 0, 0, True, False),
        (False, 6, 0, True, False), (True, 6, 1, True, False),
        (True, 6, 0, False, False),
    ]):
        def _mk_dr(e: bool, i: int, u: int, b: bool, expect: bool):
            def _t(self: unittest.TestCase) -> None:
                cfg = sample_hardened_config()
                cfg["drift_policy"] = {
                    "scheduled_enabled": e, "interval_hours": i,
                    "unresolved_critical_drifts": u, "block_apply_on_critical_drift": b,
                }
                self.assertEqual("IAC008" not in {f.rule_id for f in audit_iac_config(cfg).findings}, expect)
            return _t
        setattr(TestParametricIacRuleMatrix, f"test_iac008_drift_sla_{idx:02d}", _mk_dr(en, iv, unres, blk, exp))

    for idx, (dig, ttl, aa, exp) in enumerate([
        ("b" * 64, 600, False, True), ("c" * 64, 3600, False, True),
        ("short", 600, False, False), ("z" * 64, 600, False, False),
        ("b" * 64, 3601, False, False), ("b" * 64, 0, False, False),
        ("b" * 64, 600, True, False),
    ]):
        def _mk_pbind(dg: str, tt: int, ap: bool, expect: bool):
            def _t(self: unittest.TestCase) -> None:
                cfg = sample_hardened_config()
                cfg["ci_pipeline"]["plan_artifact_sha256"] = dg
                cfg["ci_pipeline"]["plan_ttl_seconds"] = tt
                cfg["ci_pipeline"]["blind_auto_approve"] = ap
                self.assertEqual("IAC009" not in {f.rule_id for f in audit_iac_config(cfg).findings}, expect)
            return _t
        setattr(TestParametricIacRuleMatrix, f"test_iac009_plan_binding_{idx:02d}", _mk_pbind(dig, ttl, aa, exp))

    for idx, (oidc, stat, pr, ar, exp) in enumerate([
        (True, False, "arn:p", "arn:a", True),
        (False, False, "arn:p", "arn:a", False),
        (True, True, "arn:p", "arn:a", False),
        (True, False, "arn:same", "arn:same", False),
        (True, False, "", "arn:a", False),
        (True, False, "arn:p", "", False),
    ]):
        def _mk_oidc(o: bool, s: bool, p: str, a: str, expect: bool):
            def _t(self: unittest.TestCase) -> None:
                cfg = sample_hardened_config()
                cfg["ci_pipeline"]["oidc_federation_enabled"] = o
                cfg["ci_pipeline"]["uses_static_cloud_keys"] = s
                cfg["ci_pipeline"]["plan_role_arn"] = p
                cfg["ci_pipeline"]["apply_role_arn"] = a
                self.assertEqual("IAC010" not in {f.rule_id for f in audit_iac_config(cfg).findings}, expect)
            return _t
        setattr(TestParametricIacRuleMatrix, f"test_iac010_oidc_roles_{idx:02d}", _mk_oidc(oidc, stat, pr, ar, exp))

    for idx, (en, eng, fc, viol, exp) in enumerate([
        (True, "opa", True, 0, True), (True, "rego", True, 0, True),
        (True, "cedar", True, 0, True), (True, "sentinel", True, 0, True),
        (True, "native_policy_gate", True, 0, True),
        (False, "opa", True, 0, False), (True, "opa", False, 0, False),
        (True, "unknown", True, 0, False), (True, "opa", True, 2, False),
    ]):
        def _mk_pg(e: bool, g: str, f: bool, v: int, expect: bool):
            def _t(self: unittest.TestCase) -> None:
                cfg = sample_hardened_config()
                cfg["policy_gate"] = {"enabled": e, "engine": g, "fail_closed": f, "blocking_violations": v}
                self.assertEqual("IAC011" not in {f.rule_id for f in audit_iac_config(cfg).findings}, expect)
            return _t
        setattr(TestParametricIacRuleMatrix, f"test_iac011_policy_gate_{idx:02d}", _mk_pg(en, eng, fc, viol, exp))

    for t0 in sorted(PROTECTED_STATEFUL_TYPES):
        def _mk_pd(rtype: str):
            def _t(self: unittest.TestCase) -> None:
                cfg = sample_hardened_config()
                cfg["stateful_resources"] = [{"address": f"{rtype}.main", "type": rtype, "prevent_destroy": False}]
                self.assertIn("IAC012", {f.rule_id for f in audit_iac_config(cfg).findings})
            return _t
        setattr(TestParametricIacRuleMatrix, f"test_iac012_prevent_destroy_{t0}", _mk_pd(t0))

    for idx, (env, ws, sh, exp) in enumerate([
        ("production", "prod-eu-west-1", False, True),
        ("prod", "default", False, False),
        ("production", "default", False, False),
        ("staging", "staging-1", True, False),
        ("dev", "default", False, True),
    ]):
        def _mk_iso(e: str, w: str, s: bool, expect: bool):
            def _t(self: unittest.TestCase) -> None:
                cfg = sample_hardened_config()
                cfg["environment"] = e
                cfg["workspace"] = w
                cfg["backend"]["shared_across_environments"] = s
                self.assertEqual("IAC013" not in {f.rule_id for f in audit_iac_config(cfg).findings}, expect)
            return _t
        setattr(TestParametricIacRuleMatrix, f"test_iac013_isolation_{idx:02d}", _mk_iso(env, ws, sh, exp))

    for idx, (sc, ext, exp) in enumerate([(0, 0, True), (1, 0, False), (0, 1, False), (2, 3, False)]):
        def _mk_pr(s: int, e: int, expect: bool):
            def _t(self: unittest.TestCase) -> None:
                cfg = sample_hardened_config()
                cfg["shell_provisioner_count"] = s
                cfg["unverified_external_data_sources"] = e
                self.assertEqual("IAC014" not in {f.rule_id for f in audit_iac_config(cfg).findings}, expect)
            return _t
        setattr(TestParametricIacRuleMatrix, f"test_iac014_provisioners_{idx:02d}", _mk_pr(sc, ext, exp))

    for idx, (usd, pct, app, exp) in enumerate([
        (0.0, 0.0, False, True), (2500.0, 20.0, False, True),
        (2500.01, 5.0, False, False), (500.0, 20.1, False, False),
        (9000.0, 80.0, True, True),
    ]):
        def _mk_fin(u: float, p: float, a: bool, expect: bool):
            def _t(self: unittest.TestCase) -> None:
                cfg = sample_hardened_config()
                cfg["finops"] = {"monthly_cost_delta_usd": u, "monthly_cost_delta_pct": p, "finops_approved": a}
                self.assertEqual("IAC015" not in {f.rule_id for f in audit_iac_config(cfg).findings}, expect)
            return _t
        setattr(TestParametricIacRuleMatrix, f"test_iac015_finops_{idx:02d}", _mk_fin(usd, pct, app, exp))

    for idx, (pub, tls, vpc, exp) in enumerate([
        (True, True, True, True), (False, True, True, False),
        (True, False, True, False), (True, True, False, False),
    ]):
        def _mk_net(p: bool, t: bool, v: bool, expect: bool):
            def _t(self: unittest.TestCase) -> None:
                cfg = sample_hardened_config()
                cfg["backend"]["block_public_access"] = p
                cfg["backend"]["enforce_tls_only"] = t
                cfg["backend"]["vpc_endpoint_restricted"] = v
                self.assertEqual("IAC016" not in {f.rule_id for f in audit_iac_config(cfg).findings}, expect)
            return _t
        setattr(TestParametricIacRuleMatrix, f"test_iac016_state_net_{idx:02d}", _mk_net(pub, tls, vpc, exp))

    for eph in (True, False):
        def _mk_eph(v: bool):
            def _t(self: unittest.TestCase) -> None:
                cfg = sample_hardened_config()
                cfg["ephemeral_or_write_only_secrets"] = v
                self.assertEqual("IAC017" not in {f.rule_id for f in audit_iac_config(cfg).findings}, v)
            return _t
        setattr(TestParametricIacRuleMatrix, f"test_iac017_ephemeral_{int(eph)}", _mk_eph(eph))

    for idx, (fc, hm, exp) in enumerate([(True, True, True), (False, True, False), (True, False, False), (False, False, False)]):
        def _mk_aud(f: bool, h: bool, expect: bool):
            def _t(self: unittest.TestCase) -> None:
                cfg = sample_hardened_config()
                cfg["audit_ledger"] = {"fail_closed_on_error": f, "hmac_ledger_enabled": h}
                self.assertEqual("IAC018" not in {f.rule_id for f in audit_iac_config(cfg).findings}, expect)
            return _t
        setattr(TestParametricIacRuleMatrix, f"test_iac018_audit_ledger_{idx:02d}", _mk_aud(fc, hm, exp))

    # 10. Parametric StateLockCoordinator stress & edge matrix (45 tests)
    for op, ok_op in [("plan", True), ("apply", True), ("refresh", True), ("state_mv", True), ("import", True), ("nuke", False), ("", False)]:
        def _mk_op(o: str, exp: bool):
            def _t(self: unittest.TestCase) -> None:
                c = StateLockCoordinator()
                ok, _, _ = c.acquire("prod/a.tfstate", "runner-1", o, 1000, 300)
                self.assertEqual(ok, exp)
            return _t
        setattr(TestParametricLockAndBlastRadius, f"test_lock_operation_{op or 'empty'}", _mk_op(op, ok_op))

    for ttl, ok_ttl in [(1, True), (60, True), (600, True), (1800, True), (0, False), (-5, False), (1801, False), (99999, False)]:
        def _mk_ttl(t: int, exp: bool):
            def _t(self: unittest.TestCase) -> None:
                c = StateLockCoordinator(max_ttl_seconds=1800)
                ok, _, _ = c.acquire("prod/b.tfstate", "runner-1", "apply", 1000, t)
                self.assertEqual(ok, exp)
            return _t
        setattr(TestParametricLockAndBlastRadius, f"test_lock_ttl_{abs(ttl)}_{'neg' if ttl < 0 else 'pos'}", _mk_ttl(ttl, ok_ttl))

    for step in range(1, 21):
        def _mk_seq(n: int):
            def _t(self: unittest.TestCase) -> None:
                c = StateLockCoordinator()
                prev = 0
                for i in range(n):
                    ok, _, lease = c.acquire(f"env/s{i % 3}.tfstate", f"ci-{i}", "apply", 1000 + i * 1000, 300)
                    self.assertTrue(ok)
                    assert lease is not None
                    self.assertGreater(lease.fencing_token, prev)
                    prev = lease.fencing_token
                    ok_r, _ = c.release(f"env/s{i % 3}.tfstate", lease.lock_id, f"ci-{i}", 1050 + i * 1000)
                    self.assertTrue(ok_r)
            return _t
        setattr(TestParametricLockAndBlastRadius, f"test_lock_monotonic_sequence_{step:02d}", _mk_seq(step))

    for ticket, ok_tkt in [
        ("INC-1001", True), ("SEC-99999", True), ("OPS-420", True), ("CHG-123456", True),
        ("inc-1001", False), ("X-123", False), ("INC-12", False), ("", False), ("FREEFORM", False), ("INC_9999", False),
    ]:
        def _mk_tkt(tk: str, exp: bool):
            def _t(self: unittest.TestCase) -> None:
                c = StateLockCoordinator()
                _, _, l = c.acquire("prod/x.tfstate", "dead", "apply", 1000, 600)
                assert l is not None
                ok, _ = c.force_unlock("prod/x.tfstate", l.lock_id, "eng1", "eng2", tk, 1100)
                self.assertEqual(ok, exp)
            return _t
        setattr(TestParametricLockAndBlastRadius, f"test_force_unlock_ticket_{abs(hash(ticket)) % 100000}_{int(ok_tkt)}", _mk_tkt(ticket, ok_tkt))

    # 11. Parametric PlanBlastRadiusAnalyzer matrix (30 tests)
    for t0 in sorted(TIER0_STATEFUL_TYPES):
        for act in ("delete", "replace"):
            def _mk_br(rt: str, ac: str):
                def _t(self: unittest.TestCase) -> None:
                    an = PlanBlastRadiusAnalyzer()
                    acts = ["delete"] if ac == "delete" else ["delete", "create"]
                    plan = {"resource_changes": [{"address": f"{rt}.prod", "type": rt, "change": {"actions": acts, "after": {}}}]}
                    dec = an.analyze(plan, dual_approved=False)
                    self.assertEqual(dec.decision, "REQUIRE_DUAL_APPROVAL")
                    self.assertIn(f"{rt}.prod", dec.tier0_destructive)
                return _t
            setattr(TestParametricLockAndBlastRadius, f"test_blast_tier0_{t0}_{act}", _mk_br(t0, act))

    for del_n in range(1, 10):
        def _mk_deln(n: int):
            def _t(self: unittest.TestCase) -> None:
                an = PlanBlastRadiusAnalyzer(max_auto_destructive=5)
                plan = {
                    "resource_changes": [
                        {"address": f"aws_security_group_rule.r{i}", "type": "aws_security_group_rule", "change": {"actions": ["delete"], "after": None}}
                        for i in range(n)
                    ]
                }
                dec = an.analyze(plan, dual_approved=False)
                expected = "ALLOW" if n <= 5 else "REQUIRE_DUAL_APPROVAL"
                self.assertEqual(dec.decision, expected)
            return _t
        setattr(TestParametricLockAndBlastRadius, f"test_blast_delete_threshold_{del_n:02d}", _mk_deln(del_n))

    for cost_d, fa, exp_d in [
        (100.0, False, "ALLOW"), (2500.0, False, "ALLOW"),
        (2500.01, False, "REQUIRE_DUAL_APPROVAL"), (8500.0, False, "REQUIRE_DUAL_APPROVAL"),
        (8500.0, True, "ALLOW"), (-400.0, False, "ALLOW"),
    ]:
        def _mk_cost(cd: float, fapp: bool, exp: str):
            def _t(self: unittest.TestCase) -> None:
                an = PlanBlastRadiusAnalyzer(max_monthly_cost_delta=2500.0)
                plan = {"resource_changes": [{"address": "aws_instance.app", "type": "aws_instance", "monthly_cost_delta_usd": cd, "change": {"actions": ["create"], "after": {}}}]}
                self.assertEqual(an.analyze(plan, finops_approved=fapp).decision, exp)
            return _t
        setattr(TestParametricLockAndBlastRadius, f"test_blast_finops_{int(abs(cost_d))}_{int(fa)}", _mk_cost(cost_d, fa, exp_d))

    # 12. Parametric Policy-as-Code, Drift, PlanSigner & AuditLedger tests (105+ tests)
    for port, expect_ok in [
        (22, False), (3389, False), (5432, False), (3306, False), (6379, False), (27017, False),
        (443, True), (80, True), (8443, True), (8080, True),
    ]:
        for cidr in ("0.0.0.0/0", "::/0", "10.10.0.0/16"):
            def _mk_sg(p: int, c: str, ok_world: bool):
                def _t(self: unittest.TestCase) -> None:
                    gate = IacPolicyAsCodeEngine()
                    plan = make_clean_plan()
                    key = "ipv6_cidr_blocks" if ":" in c else "cidr_blocks"
                    plan["resource_changes"][1]["change"]["after"]["ingress"] = [{"from_port": p, "to_port": p, key: [c]}]
                    res = gate.evaluate_plan(plan)
                    expected = True if (c == "10.10.0.0/16" or ok_world) else False
                    self.assertEqual(res.allowed, expected)
                return _t
            safe_c = cidr.replace(".", "_").replace(":", "v6").replace("/", "_")
            setattr(TestParametricPolicyDriftAndCrypto, f"test_pac003_port_{port}_{safe_c}", _mk_sg(port, cidr, expect_ok))

    for missing_tag in ("owner", "env", "cost_center", "data_classification"):
        def _mk_tag(mt: str):
            def _t(self: unittest.TestCase) -> None:
                gate = IacPolicyAsCodeEngine()
                plan = make_clean_plan()
                del plan["resource_changes"][0]["change"]["after"]["tags"][mt]
                res = gate.evaluate_plan(plan)
                self.assertFalse(res.allowed)
                self.assertTrue(any(v.policy_id == "PAC002" for v in res.violations))
            return _t
        setattr(TestParametricPolicyDriftAndCrypto, f"test_pac002_missing_tag_{missing_tag}", _mk_tag(missing_tag))

    for mod_src, ok_m in [
        ("registry.opentofu.org/org/rds/aws", True),
        ("registry.terraform.io/org/vpc/aws", True),
        ("git::https://github.com/org/mod.git?ref=" + "a" * 40, True),
        ("git::https://github.com/evil/mod.git?ref=main", False),
        ("registry.terraform.io/random-user/backdoor/aws", False),
        ("http://untrusted.example.com/mod.zip", False),
    ]:
        def _mk_ms(ms: str, exp: bool):
            def _t(self: unittest.TestCase) -> None:
                gate = IacPolicyAsCodeEngine()
                plan = make_clean_plan()
                plan["module_calls"] = [{"name": "test_mod", "source": ms}]
                self.assertEqual(gate.evaluate_plan(plan).allowed, exp)
            return _t
        setattr(TestParametricPolicyDriftAndCrypto, f"test_pac001_module_{abs(hash(mod_src)) % 100000}_{int(ok_m)}", _mk_ms(mod_src, ok_m))

    for rtype in ("aws_db_instance", "aws_ebs_volume", "aws_s3_bucket", "aws_rds_cluster"):
        def _mk_enc_pac(rt: str):
            def _t(self: unittest.TestCase) -> None:
                gate = IacPolicyAsCodeEngine()
                plan = {
                    "resource_changes": [{
                        "address": f"{rt}.test",
                        "type": rt,
                        "change": {
                            "actions": ["create"],
                            "after": {"tags": {"owner": "a", "env": "prod", "cost_center": "1", "data_classification": "int"}},
                        },
                    }]
                }
                res = gate.evaluate_plan(plan)
                self.assertFalse(res.allowed)
                self.assertTrue(any(v.policy_id == "PAC004" for v in res.violations))
            return _t
        setattr(TestParametricPolicyDriftAndCrypto, f"test_pac004_unencrypted_{rtype}", _mk_enc_pac(rtype))

    for acl, ok_acl in [("private", True), ("bucket-owner-full-control", True), ("public-read", False), ("public-read-write", False)]:
        def _mk_acl(a: str, exp: bool):
            def _t(self: unittest.TestCase) -> None:
                gate = IacPolicyAsCodeEngine()
                plan = {
                    "resource_changes": [{
                        "address": "aws_s3_bucket.b",
                        "type": "aws_s3_bucket",
                        "change": {
                            "actions": ["create"],
                            "after": {
                                "acl": a,
                                "kms_key_id": "arn:aws:kms:us-east-1:1:key/k",
                                "tags": {"owner": "a", "env": "prod", "cost_center": "1", "data_classification": "int"},
                            },
                        },
                    }]
                }
                self.assertEqual(gate.evaluate_plan(plan).allowed, exp)
            return _t
        setattr(TestParametricPolicyDriftAndCrypto, f"test_pac005_s3_acl_{acl.replace('-', '_')}", _mk_acl(acl, ok_acl))

    for bkp_days in range(0, 12):
        def _mk_bkp(bd: int):
            def _t(self: unittest.TestCase) -> None:
                gate = IacPolicyAsCodeEngine()
                plan = make_clean_plan()
                plan["resource_changes"][0]["change"]["after"]["backup_retention_period"] = bd
                res = gate.evaluate_plan(plan)
                self.assertTrue(res.allowed)
                self.assertEqual(len(res.warnings) > 0, bd < 7)
            return _t
        setattr(TestParametricPolicyDriftAndCrypto, f"test_pac006_backup_retention_{bkp_days:02d}d", _mk_bkp(bkp_days))

    # Drift reconciliation cases across all high-risk attributes (24 tests)
    for attr in ("ingress", "egress", "policy", "acl", "publicly_accessible", "kms_key_id", "encrypted", "iam_instance_profile", "assume_role_policy", "deletion_protection", "versioning", "block_public_acls"):
        for rtype, exp_sev, exp_dir in [("aws_db_instance", "CRITICAL", "EMERGENCY_FREEZE"), ("aws_instance", "HIGH", "REVERT_VIA_PLAN")]:
            def _mk_dr_attr(at: str, rt: str, sv: str, dr: str):
                def _t(self: unittest.TestCase) -> None:
                    eng = DriftReconciliationEngine()
                    des = {f"{rt}.r": {"type": rt, "attributes": {at: "safe"}}}
                    obs = {f"{rt}.r": {"type": rt, "attributes": {at: "mutated"}}}
                    items = eng.reconcile(des, obs)
                    self.assertEqual(len(items), 1)
                    self.assertEqual(items[0].severity, sv)
                    self.assertEqual(items[0].directive, dr)
                return _t
            setattr(TestParametricPolicyDriftAndCrypto, f"test_drift_attr_{attr}_{rtype}", _mk_dr_attr(attr, rtype, exp_sev, exp_dir))

    # PlanArtifactSigner & HMAC Ledger matrix (26 tests)
    for ws_idx in range(1, 14):
        def _mk_sign(idx: int):
            def _t(self: unittest.TestCase) -> None:
                signer = PlanArtifactSigner(hashlib.sha256(f"k-{idx}".encode()).digest())
                raw = f'{{"plan_id": {idx}}}'.encode()
                att = signer.sign_plan(raw, f"prod-ws-{idx}", f"{idx:040x}", 10000, 900)
                ok, code = signer.verify_plan(raw, att, f"prod-ws-{idx}", 10450)
                self.assertTrue(ok)
                self.assertEqual(code, "PLAN_VERIFIED")
                # Tampered signature fails
                bad_att = type(att)(att.plan_sha256, att.workspace, att.commit_sha, att.issued_at, att.expires_at, "0" * 64)
                ok2, code2 = signer.verify_plan(raw, bad_att, f"prod-ws-{idx}", 10450)
                self.assertFalse(ok2)
                self.assertEqual(code2, "INVALID_SIGNATURE")
            return _t
        setattr(TestParametricPolicyDriftAndCrypto, f"test_plan_signer_roundtrip_{ws_idx:02d}", _mk_sign(ws_idx))

    for n_entries in range(1, 14):
        def _mk_led(cnt: int):
            def _t(self: unittest.TestCase) -> None:
                led = IacGovernanceAuditLedger(hashlib.sha256(f"led-{cnt}".encode()).digest())
                for j in range(cnt):
                    led.append(f"actor-{j}", "apply", f"ws-{j}", "ALLOW", {"step": j}, 2000 + j)
                ok, msg = led.verify_chain()
                self.assertTrue(ok)
                self.assertEqual(msg, f"VERIFIED_{cnt}_ENTRIES")
                led.entries[cnt - 1]["actor"] = "attacker"
                ok2, _ = led.verify_chain()
                self.assertFalse(ok2)
            return _t
        setattr(TestParametricPolicyDriftAndCrypto, f"test_hmac_ledger_chain_len_{n_entries:02d}", _mk_led(n_entries))


_attach_parametric_tests()

if __name__ == "__main__":
    unittest.main()
