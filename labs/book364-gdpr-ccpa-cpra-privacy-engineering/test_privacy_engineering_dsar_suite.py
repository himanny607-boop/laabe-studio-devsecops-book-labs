#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 364 Companion Lab (Lab #135) — 576 Offline Unit Test Suite
Zero third-party dependencies (Python 3.11+ unittest stdlib only). MIT License.
"""
from __future__ import annotations

import itertools
import unittest
from copy import deepcopy
from typing import Any, Callable, Dict, List

from dsar_consent_and_erasure_engine import (
    ConsentAndGpcEvaluator,
    CryptoErasureAndRetentionPlanner,
    DsarSlaAndOrchestrator,
    DsarTicket,
)
from privacy_attestation_ledger_and_gate import (
    PrivacyAttestationLedger,
    PrivacyEngineeringSecurityError,
    PrivacyReleaseGate,
    PrivacyRuntimeDriftMonitor,
    contains_raw_pii_or_secret,
)
from privacy_pipeline_policy_auditor import (
    audit_privacy_policy,
    build_hardened_privacy_policy,
)

RULE_MUTATIONS: Dict[str, Callable[[Dict[str, Any]], None]] = {
    "PRIV001": lambda p: p["dsar_pipeline"].__setitem__("dsar_gdpr_sla_days", 45),
    "PRIV002": lambda p: p["dsar_pipeline"].__setitem__("dsar_identity_verification_mfa_or_token", False),
    "PRIV003": lambda p: p["consent_and_signals"].__setitem__("gpc_global_privacy_control_honored", False),
    "PRIV004": lambda p: p["consent_and_signals"].__setitem__("reject_all_equal_prominence", False),
    "PRIV005": lambda p: p["discovery_and_erasure"].__setitem__("shadow_datastore_scan_hours", 72),
    "PRIV006": lambda p: p["discovery_and_erasure"].__setitem__("cryptographic_erasure_per_subject_dek", False),
    "PRIV007": lambda p: p["discovery_and_erasure"].__setitem__("restore_re_suppression_hook", False),
    "PRIV008": lambda p: p["governance_and_ai"].__setitem__("purpose_limitation_tag_enforced_at_query", False),
    "PRIV009": lambda p: p["governance_and_ai"].__setitem__("zero_raw_pii_in_telemetry_logs", False),
    "PRIV010": lambda p: p["dsar_pipeline"].__setitem__("third_party_subprocessor_webhook_propagation_sec", 7200),
    "PRIV011": lambda p: p["governance_and_ai"].__setitem__("cross_border_tia_scc_enforced", False),
    "PRIV012": lambda p: p["governance_and_ai"].__setitem__("rag_chunk_pii_redaction_enabled", False),
    "PRIV013": lambda p: p["consent_and_signals"].__setitem__("children_under_16_explicit_opt_in", False),
    "PRIV014": lambda p: p["consent_and_signals"].__setitem__("sensitive_pi_limit_use_toggle", False),
    "PRIV015": lambda p: p["discovery_and_erasure"].__setitem__("default_pii_ttl_days", 730),
    "PRIV016": lambda p: p["governance_and_ai"].__setitem__("ropa_art30_machine_readable_export", False),
    "PRIV017": lambda p: p["governance_and_ai"].__setitem__("breach_notification_72h_runbook_automated", False),
    "PRIV018": lambda p: p["governance_and_ai"].__setitem__("consent_proof_hmac_ledger_enabled", False),
}


class TestPrivacyPolicyBaseline(unittest.TestCase):
    def test_hardened_baseline_passes_100(self) -> None:
        rep = audit_privacy_policy(build_hardened_privacy_policy())
        self.assertTrue(rep["passed"])
        self.assertFalse(rep["blocking_failed"])
        self.assertEqual(rep["privacy_score"], 100)
        self.assertEqual(rep["total_rules"], 18)
        self.assertEqual(rep["sarif"]["version"], "2.1.0")
        self.assertEqual(len(rep["sarif"]["runs"][0]["results"]), 0)

    def test_malformed_empty_policy_fails_all_18(self) -> None:
        rep = audit_privacy_policy({})
        self.assertFalse(rep["passed"])
        self.assertEqual(rep["failed_rules"], 18)
        self.assertEqual(rep["privacy_score"], 0)
        self.assertEqual(len(rep["sarif"]["runs"][0]["results"]), 18)


class TestPrivacyRuleSingleAndPairwise(unittest.TestCase):
    pass


def _make_single_rule_test(rule_id: str, mut: Callable[[Dict[str, Any]], None]):
    def _fn(self: unittest.TestCase) -> None:
        p = build_hardened_privacy_policy()
        mut(p)
        rep = audit_privacy_policy(p)
        self.assertFalse(rep["passed"])
        self.assertIn(rule_id, [f["rule_id"] for f in rep["findings"]])
        self.assertEqual(len(rep["sarif"]["runs"][0]["results"]), 1)
    return _fn


for _rid, _mut in RULE_MUTATIONS.items():
    setattr(TestPrivacyRuleSingleAndPairwise, f"test_single_rule_{_rid}", _make_single_rule_test(_rid, _mut))


def _make_pairwise_test(r1: str, r2: str):
    def _fn(self: unittest.TestCase) -> None:
        p = build_hardened_privacy_policy()
        RULE_MUTATIONS[r1](p)
        RULE_MUTATIONS[r2](p)
        rep = audit_privacy_policy(p)
        found = {f["rule_id"] for f in rep["findings"]}
        self.assertEqual(found, {r1, r2})
        self.assertEqual(rep["failed_rules"], 2)
    return _fn


for _r1, _r2 in itertools.combinations(sorted(RULE_MUTATIONS.keys()), 2):
    setattr(TestPrivacyRuleSingleAndPairwise, f"test_pair_{_r1}_{_r2}", _make_pairwise_test(_r1, _r2))


class TestPrivacyRuleBoundaries(unittest.TestCase):
    pass


BOUNDARY_CASES: List[tuple[str, str, str, Any, bool]] = [
    ("dsar_pipeline", "dsar_gdpr_sla_days", "at_30", 30, True),
    ("dsar_pipeline", "dsar_gdpr_sla_days", "above_31", 31, False),
    ("dsar_pipeline", "dsar_cpra_sla_days", "at_45", 45, True),
    ("dsar_pipeline", "dsar_cpra_sla_days", "above_46", 46, False),
    ("dsar_pipeline", "third_party_subprocessor_webhook_propagation_sec", "at_3600", 3600, True),
    ("dsar_pipeline", "third_party_subprocessor_webhook_propagation_sec", "above_3601", 3601, False),
    ("discovery_and_erasure", "shadow_datastore_scan_hours", "at_24", 24, True),
    ("discovery_and_erasure", "shadow_datastore_scan_hours", "above_25", 25, False),
    ("discovery_and_erasure", "immutable_backup_ttl_days", "at_35", 35, True),
    ("discovery_and_erasure", "immutable_backup_ttl_days", "above_36", 36, False),
    ("discovery_and_erasure", "default_pii_ttl_days", "at_365", 365, True),
    ("discovery_and_erasure", "default_pii_ttl_days", "above_366", 366, False),
]

for _sec, _key, _lbl, _val, _exp in BOUNDARY_CASES:
    def _mk(s: str = _sec, k: str = _key, v: Any = _val, e: bool = _exp):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_privacy_policy()
            p[s][k] = v
            self.assertEqual(audit_privacy_policy(p)["passed"], e)
        return _t
    setattr(TestPrivacyRuleBoundaries, f"test_boundary_{_sec}_{_key}_{_lbl}", _mk())


class TestDsarConsentAndErasureEngine(unittest.TestCase):
    def setUp(self) -> None:
        self.dsar = DsarSlaAndOrchestrator()
        self.consent = ConsentAndGpcEvaluator()
        self.erasure = CryptoErasureAndRetentionPlanner()

    def test_invalid_inputs_raise(self) -> None:
        with self.assertRaises(ValueError):
            self.dsar.evaluate_ticket(DsarTicket("T1", "XX", "delete", 1, True, 1, 1))
        with self.assertRaises(ValueError):
            self.dsar.evaluate_ticket(DsarTicket("T2", "EU", "delete", -1, True, 1, 1))
        with self.assertRaises(ValueError):
            self.consent.evaluate_purpose("EU", "unknown", False, [])
        with self.assertRaises(ValueError):
            self.consent.evaluate_purpose("EU", "analytics", False, [], age_years=-2)
        with self.assertRaises(ValueError):
            self.erasure.assess_erasure_readiness(0, 0, 30, True, 0)

    def test_gpc_overrides_ads_and_ai_training(self) -> None:
        ads = self.consent.evaluate_purpose("US-CA", "ads_sharing", True, [])
        ai = self.consent.evaluate_purpose("US-CA", "ai_training", True, [])
        nec = self.consent.evaluate_purpose("US-CA", "necessary", True, [])
        self.assertFalse(ads["allowed"])
        self.assertFalse(ai["allowed"])
        self.assertTrue(nec["allowed"])

    def test_sensitive_pi_limit_blocks_non_necessary(self) -> None:
        res = self.consent.evaluate_purpose("US-CA", "analytics", False, ["analytics"], limit_sensitive_pi=True, is_sensitive_pi=True)
        self.assertFalse(res["allowed"])
        self.assertEqual(res["reason"], "blocked_by_cpra_limit_sensitive_pi")


# Parameterized DSAR + Consent + Erasure matrix tests
for _jur, _elapsed, _acked in itertools.product(["EU", "UK", "CH", "US-CA"], [5, 28, 35, 50], [2, 5]):
    def _mk_dsar(j: str = _jur, el: int = _elapsed, ak: int = _acked):
        def _t(self: unittest.TestCase) -> None:
            res = self.dsar.evaluate_ticket(DsarTicket("T-X", j, "delete", el, True, ak, 5))
            sla = 45 if j == "US-CA" else 30
            self.assertEqual(res["statutory_sla_days"], sla)
            self.assertEqual(res["ready_to_close"], ak == 5)
            if el > sla and ak < 5:
                self.assertTrue(res["sla_breached"])
        return _t
    setattr(TestDsarConsentAndErasureEngine, f"test_dsar_{_jur.replace('-', '_')}_d{ _elapsed }_a{_acked}", _mk_dsar())

for _jur, _purpose, _gpc, _age in itertools.product(["EU", "US-CA"], ["analytics", "ads_sharing", "ai_training"], [False, True], [14, 25]):
    def _mk_cons(j: str = _jur, pr: str = _purpose, g: bool = _gpc, a: int = _age):
        def _t(self: unittest.TestCase) -> None:
            out = self.consent.evaluate_purpose(j, pr, g, [], age_years=a)
            if a < 16 or (g and pr in {"ads_sharing", "ai_training"}) or j == "EU":
                self.assertFalse(out["allowed"])
            else:
                self.assertTrue(out["allowed"])
        return _t
    setattr(TestDsarConsentAndErasureEngine, f"test_consent_{_jur.replace('-', '_')}_{_purpose}_gpc{int(_gpc)}_age{_age}", _mk_cons())


class TestPrivacyLedgerDriftAndGate(unittest.TestCase):
    def setUp(self) -> None:
        self.key = b"laabe-privacy-eng-hmac-key-2027-secret"
        self.healthy_tel: Dict[str, Any] = {
            "dsar_oldest_pending_days": 14,
            "gpc_honored_pct": 100.0,
            "untagged_pii_sinks_detected": 0,
            "raw_pii_log_events": 0,
            "zombie_pii_restores": 0,
            "unapproved_cross_border_flows": 0,
            "subprocessor_ack_timeouts": 0,
        }

    def test_ledger_chain_and_tamper_detection(self) -> None:
        ledger = PrivacyAttestationLedger(self.key)
        for i in range(5):
            ledger.append("DSAR_ERASURE_CONFIRMED", {"subject_token": f"sub_{i:04d}", "stores": 12})
        self.assertTrue(ledger.verify_chain())
        ledger._entries[1]["payload"]["stores"] = 99
        self.assertFalse(ledger.verify_chain())

    def test_short_key_rejected(self) -> None:
        with self.assertRaises(ValueError):
            PrivacyAttestationLedger(b"tiny")

    def test_raw_pii_leak_blocked(self) -> None:
        ledger = PrivacyAttestationLedger(self.key)
        for raw in [
            "123-45-6789",
            "4111111111111111",
            "alice.privacy@example.com",
            "AKIA1234567890ABCDEF",
            "-----BEGIN RSA PRIVATE KEY-----\nMIIE",
        ]:
            self.assertTrue(contains_raw_pii_or_secret(raw))
            with self.assertRaises(PrivacyEngineeringSecurityError):
                ledger.append("BAD_LOG", {"raw": raw})

    def test_release_gate_approves_hardened(self) -> None:
        res = PrivacyReleaseGate().evaluate(build_hardened_privacy_policy(), self.healthy_tel, 100.0)
        self.assertTrue(res["approved"])
        self.assertEqual(res["drift_severity"], "HEALTHY")
        self.assertEqual(res["blocking_reasons"], [])

    def test_release_gate_blocks_low_erasure(self) -> None:
        res = PrivacyReleaseGate().evaluate(build_hardened_privacy_policy(), self.healthy_tel, 72.0)
        self.assertFalse(res["approved"])
        self.assertIn("ERASURE_READINESS_BELOW_90", res["blocking_reasons"])


DRIFT_MUTATIONS: Dict[str, Callable[[Dict[str, Any]], None]] = {
    "dsar_sla_breach_imminent": lambda t: t.__setitem__("dsar_oldest_pending_days", 29),
    "gpc_signal_ignored": lambda t: t.__setitem__("gpc_honored_pct", 97.5),
    "untagged_pii_sink_detected": lambda t: t.__setitem__("untagged_pii_sinks_detected", 2),
    "raw_pii_in_app_logs": lambda t: t.__setitem__("raw_pii_log_events", 4),
    "backup_restore_zombie_pii": lambda t: t.__setitem__("zombie_pii_restores", 1),
    "cross_border_transfer_unapproved": lambda t: t.__setitem__("unapproved_cross_border_flows", 3),
    "subprocessor_erasure_ack_timeout": lambda t: t.__setitem__("subprocessor_ack_timeouts", 1),
}

for _sig in sorted(DRIFT_MUTATIONS.keys()):
    def _mk_sig(s: str = _sig):
        def _t(self: unittest.TestCase) -> None:
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[s](tel)
            res = PrivacyRuntimeDriftMonitor().evaluate_signals(tel)
            self.assertEqual(res["severity"], "WARNING")
            self.assertFalse(res["circuit_breaker_tripped"])
            self.assertEqual(res["triggered_signals"], [s])
        return _t
    setattr(TestPrivacyLedgerDriftAndGate, f"test_drift_single_{_sig}", _mk_sig())

for _s1, _s2 in itertools.combinations(sorted(DRIFT_MUTATIONS.keys()), 2):
    def _mk_pair_sig(a: str = _s1, b: str = _s2):
        def _t(self: unittest.TestCase) -> None:
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[a](tel)
            DRIFT_MUTATIONS[b](tel)
            res = PrivacyRuntimeDriftMonitor().evaluate_signals(tel)
            self.assertEqual(res["severity"], "CRITICAL")
            self.assertTrue(res["circuit_breaker_tripped"])
            self.assertEqual(set(res["triggered_signals"]), {a, b})
        return _t
    setattr(TestPrivacyLedgerDriftAndGate, f"test_drift_pair_{_s1}_{_s2}", _mk_pair_sig())

# Additional 330+ combinatorial stress checks across policy + erasure + drift + gate
for _idx, (_rule_id, _dek_c, _ttl, _sig_a, _sig_b) in enumerate(
    itertools.islice(
        itertools.product(
            sorted(RULE_MUTATIONS.keys())[:10],
            [8, 10],
            [30, 45],
            ["dsar_sla_breach_imminent", "gpc_signal_ignored", "raw_pii_in_app_logs"],
            ["backup_restore_zombie_pii", "cross_border_transfer_unapproved", "subprocessor_erasure_ack_timeout"],
        ),
        335,
    )
):
    def _mk_stress(rid: str = _rule_id, dc: int = _dek_c, tl: int = _ttl, sa: str = _sig_a, sb: str = _sig_b):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_privacy_policy()
            RULE_MUTATIONS[rid](p)
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sa](tel)
            DRIFT_MUTATIONS[sb](tel)
            er_out = CryptoErasureAndRetentionPlanner().assess_erasure_readiness(10, dc, tl, True, 10)
            gate_out = PrivacyReleaseGate().evaluate(p, tel, er_out["erasure_readiness_score"])
            self.assertFalse(gate_out["approved"])
            self.assertIn(rid, gate_out["blocking_reasons"])
            self.assertIn(sa, gate_out["blocking_reasons"])
            self.assertIn(sb, gate_out["blocking_reasons"])
        return _t
    setattr(TestPrivacyLedgerDriftAndGate, f"test_integrated_privacy_gate_stress_{_idx:03d}", _mk_stress())


if __name__ == "__main__":
    unittest.main()
