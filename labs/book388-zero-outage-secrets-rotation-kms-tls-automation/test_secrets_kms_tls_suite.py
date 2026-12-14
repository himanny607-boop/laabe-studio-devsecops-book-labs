#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 388 Companion Lab (Lab #147) — 630 Offline Unit Test Suite
Zero third-party dependencies (Python 3.11+ unittest stdlib only). MIT License.
"""
from __future__ import annotations

import itertools
import unittest
from copy import deepcopy
from typing import Any, Callable, Dict

from secrets_kms_tls_policy_auditor import (
    RULE_CATALOG,
    audit_secrets_kms_tls_policy,
    build_hardened_secrets_kms_tls_policy,
)
from secrets_rotation_kms_tls_engine import (
    DualActiveRotationPlanner,
    KmsEnvelopeCryptoSimulator,
    SecretVersionSlot,
    TlsRenewalHealthEvaluator,
    UnsafeSecretsRotationError,
)
from secrets_tls_attestation_ledger_and_gate import (
    SecretsKmsTlsDriftMonitor,
    SecretsKmsTlsReleaseGate,
    SecretsRotationSecurityError,
    SecretsTlsAttestationLedger,
    contains_sensitive_crypto_material,
)

RULE_MUTATIONS: Dict[str, Callable[[Dict[str, Any]], None]] = {
    "SECKMS001": lambda p: p["secrets_rotation"].__setitem__("dual_active_overlap_hours", 2),
    "SECKMS002": lambda p: p["secrets_rotation"].__setitem__("db_dynamic_credential_ttl_hours", 720),
    "SECKMS003": lambda p: p["secrets_rotation"].__setitem__("api_key_rotation_interval_days", 365),
    "SECKMS004": lambda p: p["secrets_rotation"].__setitem__("static_secrets_in_git_blocked", False),
    "SECKMS005": lambda p: p["secrets_rotation"].__setitem__("graceful_pool_reload_enabled", False),
    "SECKMS006": lambda p: p["secrets_rotation"].__setitem__("revocation_slo_minutes", 120),
    "SECKMS007": lambda p: p["kms_lifecycle"].__setitem__("envelope_encryption_required", False),
    "SECKMS008": lambda p: p["kms_lifecycle"].__setitem__("cmk_annual_rotation_enabled", False),
    "SECKMS009": lambda p: p["kms_lifecycle"].__setitem__("kms_key_deletion_window_days", 3),
    "SECKMS010": lambda p: p["kms_lifecycle"].__setitem__("hardware_hsm_backed", False),
    "SECKMS011": lambda p: p["kms_lifecycle"].__setitem__("cross_account_kms_least_privilege", False),
    "SECKMS012": lambda p: p["kms_lifecycle"].__setitem__("dek_cache_ttl_seconds", 7200),
    "SECKMS013": lambda p: p["tls_automation"].__setitem__("acme_auto_renewal_days_before_expiry", 3),
    "SECKMS014": lambda p: p["tls_automation"].__setitem__("max_leaf_cert_lifetime_days", 398),
    "SECKMS015": lambda p: p["tls_automation"].__setitem__("min_tls_version", "1.2"),
    "SECKMS016": lambda p: p["tls_automation"].__setitem__("mtls_workload_spiffe_enabled", False),
    "SECKMS017": lambda p: p["tls_automation"].__setitem__("ocsp_stapling_enabled", False),
    "SECKMS018": lambda p: p["tls_automation"].__setitem__("cert_expiry_alert_days", 2),
}

DRIFT_MUTATIONS: Dict[str, Callable[[Dict[str, Any]], None]] = {
    "min_cert_days_remaining": lambda t: t.__setitem__("min_cert_days_remaining", 4),
    "rotation_auth_401_spike_pct": lambda t: t.__setitem__("rotation_auth_401_spike_pct", 6.2),
    "kms_throttle_error_pct": lambda t: t.__setitem__("kms_throttle_error_pct", 4.5),
    "stale_secret_age_days": lambda t: t.__setitem__("stale_secret_age_days", 240),
    "tls_handshake_failure_pct": lambda t: t.__setitem__("tls_handshake_failure_pct", 3.8),
    "unencrypted_secret_findings": lambda t: t.__setitem__("unencrypted_secret_findings", 2),
    "pending_kms_key_deletions": lambda t: t.__setitem__("pending_kms_key_deletions", 1),
}


class TestSecretsKmsTlsPolicyAuditor(unittest.TestCase):
    def test_hardened_policy_passes_100_and_sarif_valid(self) -> None:
        res = audit_secrets_kms_tls_policy(build_hardened_secrets_kms_tls_policy())
        self.assertTrue(res["passed"])
        self.assertFalse(res["blocking_failed"])
        self.assertEqual(res["score"], 100)
        self.assertEqual(res["total_rules"], 18)
        self.assertEqual(res["sarif"]["version"], "2.1.0")
        self.assertEqual(res["sarif"]["runs"][0]["results"], [])

    def test_empty_policy_fails_all_18_rules(self) -> None:
        res = audit_secrets_kms_tls_policy({})
        self.assertFalse(res["passed"])
        self.assertTrue(res["blocking_failed"])
        self.assertEqual(res["failed_rules"], 18)


for _rid, _lvl, _, _, _ in RULE_CATALOG:
    def _mk_single(rid: str = _rid, lvl: str = _lvl):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_secrets_kms_tls_policy()
            RULE_MUTATIONS[rid](p)
            res = audit_secrets_kms_tls_policy(p)
            self.assertFalse(res["passed"])
            self.assertEqual(res["blocking_failed"], lvl == "error")
            self.assertEqual([f["rule_id"] for f in res["findings"]], [rid])
        return _t
    setattr(TestSecretsKmsTlsPolicyAuditor, f"test_single_rule_failure_{_rid}", _mk_single())

for _a, _b in itertools.combinations([r[0] for r in RULE_CATALOG], 2):
    def _mk_pair(a: str = _a, b: str = _b):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_secrets_kms_tls_policy()
            RULE_MUTATIONS[a](p)
            RULE_MUTATIONS[b](p)
            res = audit_secrets_kms_tls_policy(p)
            self.assertEqual(res["failed_rules"], 2)
            self.assertEqual({f["rule_id"] for f in res["findings"]}, {a, b})
        return _t
    setattr(TestSecretsKmsTlsPolicyAuditor, f"test_pair_rule_failure_{_a}_{_b}", _mk_pair())


class TestRotationKmsAndTlsEngine(unittest.TestCase):
    def test_dual_active_rotation_safe_and_premature_revoke_blocked(self) -> None:
        slots = [
            SecretVersionSlot("v3", "ACTIVE", 4, 12),
            SecretVersionSlot("v2", "GRACE", 52, 0),
        ]
        rep = DualActiveRotationPlanner().evaluate_cutover(slots, overlap_window_hours=48, strict=True)
        self.assertTrue(rep["zero_outage_safe"])
        self.assertEqual(rep["ready_to_revoke"], ["v2"])
        bad_slots = [
            SecretVersionSlot("v3", "ACTIVE", 1, 5),
            SecretVersionSlot("v2", "REVOKED", 2, 7),
        ]
        with self.assertRaises(UnsafeSecretsRotationError):
            DualActiveRotationPlanner().evaluate_cutover(bad_slots, overlap_window_hours=48, strict=True)

    def test_kms_envelope_wrapping_and_historical_decrypt(self) -> None:
        kms = KmsEnvelopeCryptoSimulator({"kek-2026": "alpha-key-mat", "kek-2027": "beta-key-mat"})
        wrapped = kms.wrap_and_verify_dek("kek-2027", b"ephemeral-32b-dek-material", "tenant=prod-eu")
        self.assertTrue(wrapped["envelope_verified"])
        self.assertTrue(kms.can_decrypt_historical("kek-2026", pending_deletion=False))
        self.assertFalse(kms.can_decrypt_historical("kek-2026", pending_deletion=True))

    def test_tls_fleet_health_evaluator(self) -> None:
        healthy_certs = [
            {"domain": "api.laabe.dev", "days_remaining": 45, "lifetime_days": 90, "acme_auto_renew": True, "min_tls_version": "1.3"},
            {"domain": "auth.laabe.dev", "days_remaining": 38, "lifetime_days": 47, "acme_auto_renew": True, "min_tls_version": "1.3"},
        ]
        ok = TlsRenewalHealthEvaluator().evaluate_fleet(healthy_certs)
        self.assertTrue(ok["fleet_healthy"])
        self.assertEqual(ok["rotation_readiness_score_pct"], 100.0)
        bad = TlsRenewalHealthEvaluator().evaluate_fleet(healthy_certs + [
            {"domain": "legacy.laabe.dev", "days_remaining": 4, "lifetime_days": 365, "acme_auto_renew": False, "min_tls_version": "1.2"}
        ])
        self.assertFalse(bad["fleet_healthy"])
        self.assertEqual(bad["at_risk_domains"], ["legacy.laabe.dev"])


for _days in (25, 45, 65):
    for _life in (47, 60, 90):
        def _mk_tls(d: int = _days, l: int = _life):
            def _t(self: unittest.TestCase) -> None:
                rep = TlsRenewalHealthEvaluator().evaluate_fleet([
                    {"domain": "edge.laabe.dev", "days_remaining": d, "lifetime_days": l, "acme_auto_renew": True, "min_tls_version": "1.3"}
                ])
                self.assertTrue(rep["fleet_healthy"])
            return _t
        setattr(TestRotationKmsAndTlsEngine, f"test_tls_grid_d{_days}_l{_life}", _mk_tls())


class TestSecretsTlsAttestationDriftAndGate(unittest.TestCase):
    def setUp(self) -> None:
        self.healthy_tel = {
            "min_cert_days_remaining": 34,
            "rotation_auth_401_spike_pct": 0.02,
            "kms_throttle_error_pct": 0.01,
            "stale_secret_age_days": 22,
            "tls_handshake_failure_pct": 0.01,
            "unencrypted_secret_findings": 0,
            "pending_kms_key_deletions": 0,
        }

    def test_ledger_chain_verifies_and_detects_tamper(self) -> None:
        ledger = SecretsTlsAttestationLedger("super-secret-kms-tls-hmac-2027")
        ledger.append("vault-agent", "rotate_rds_lease", {"db": "orders-prod", "new_version": "v48"})
        ledger.append("cert-manager", "renew_acme_tls", {"domain": "api.laabe.dev", "days_valid": 47})
        self.assertTrue(ledger.verify_chain())
        ledger._entries[0]["details"]["new_version"] = "v99"
        self.assertFalse(ledger.verify_chain())

    def test_ledger_blocks_raw_private_keys_and_root_tokens(self) -> None:
        ledger = SecretsTlsAttestationLedger("super-secret-kms-tls-hmac-2027")
        with self.assertRaises(SecretsRotationSecurityError):
            ledger.append("ops", "bad_commit", {"key": "vault_root_tok_secret9988776655"})
        self.assertTrue(contains_sensitive_crypto_material("-----BEGIN RSA PRIVATE KEY-----"))

    def test_healthy_gate_approves(self) -> None:
        res = SecretsKmsTlsReleaseGate().evaluate(build_hardened_secrets_kms_tls_policy(), self.healthy_tel, 100.0)
        self.assertTrue(res["approved"])
        self.assertEqual(res["blocking_reasons"], [])


for _s in DRIFT_MUTATIONS:
    def _mk_drift(sig: str = _s):
        def _t(self: unittest.TestCase) -> None:
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sig](tel)
            rep = SecretsKmsTlsDriftMonitor().evaluate(tel)
            self.assertFalse(rep["healthy"])
            self.assertIn(sig, rep["breached_signals"])
        return _t
    setattr(TestSecretsTlsAttestationDriftAndGate, f"test_single_drift_{_s}", _mk_drift())

ERROR_RULES = [r[0] for r in RULE_CATALOG if r[1] == "error"]
DRIFT_PAIRS = list(itertools.combinations(sorted(DRIFT_MUTATIONS.keys()), 2))
STRESS_COMBOS = list(itertools.islice(itertools.product(ERROR_RULES, [30, 45], DRIFT_PAIRS), 425))
# 2 + 18 + 153 + 3 + 9 + 3 + 7 + 425 + 10 = 630 tests
for _idx, (_rid, _days, (_sa, _sb)) in enumerate(STRESS_COMBOS, start=1):
    def _mk_stress(rid: str = _rid, days: int = _days, sa: str = _sa, sb: str = _sb):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_secrets_kms_tls_policy()
            RULE_MUTATIONS[rid](p)
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sa](tel)
            DRIFT_MUTATIONS[sb](tel)
            tls = TlsRenewalHealthEvaluator().evaluate_fleet([
                {"domain": "api.laabe.dev", "days_remaining": days, "lifetime_days": 90, "acme_auto_renew": True, "min_tls_version": "1.3"}
            ])
            gate = SecretsKmsTlsReleaseGate().evaluate(p, tel, tls["rotation_readiness_score_pct"])
            self.assertFalse(gate["approved"])
            self.assertIn(rid, gate["blocking_reasons"])
            self.assertIn(sa, gate["blocking_reasons"])
            self.assertIn(sb, gate["blocking_reasons"])
        return _t
    setattr(TestSecretsTlsAttestationDriftAndGate, f"test_integrated_seckms_gate_stress_{_idx:03d}", _mk_stress())

for _idx, _rid in enumerate(ERROR_RULES[:10], start=1):
    def _mk_low_ready(rid: str = _rid):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_secrets_kms_tls_policy()
            RULE_MUTATIONS[rid](p)
            gate = SecretsKmsTlsReleaseGate().evaluate(p, self.healthy_tel, 66.7)
            self.assertFalse(gate["approved"])
            self.assertIn("rotation_readiness_below_95", gate["blocking_reasons"])
            self.assertIn(rid, gate["blocking_reasons"])
        return _t
    setattr(TestSecretsTlsAttestationDriftAndGate, f"test_low_rotation_readiness_blocks_{_idx:02d}", _mk_low_ready())


if __name__ == "__main__":
    unittest.main()
