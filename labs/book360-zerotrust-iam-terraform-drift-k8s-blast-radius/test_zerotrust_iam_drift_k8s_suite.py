#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 360 Companion Lab (Lab #133) — 565+ Offline Unit Test Suite
Zero third-party dependencies (Python 3.11+ unittest stdlib only). MIT License.
"""
from __future__ import annotations

import itertools
import unittest
from typing import Any, Callable, Dict, List

from blast_radius_and_drift_simulator import BlastProfile, BlastRadiusScorer, KubernetesPodContainmentEvaluator, TerraformDriftClassifier
from zt_blast_ledger_and_gate import ZeroTrustAuditLedger, ZeroTrustCredentialLeakError, ZeroTrustDriftMonitor, ZeroTrustReleaseGate, contains_raw_credential
from zt_iam_drift_policy_auditor import RULE_CATALOG, audit_zt_policy, build_hardened_zt_policy

RULE_MUTATIONS: Dict[str, Callable[[Dict[str, Any]], None]] = {
    "ZTIB001": lambda p: p["iam"].__setitem__("static_access_keys_count", 2),
    "ZTIB002": lambda p: p["iam"].__setitem__("permission_boundary_coverage_pct", 80.0),
    "ZTIB003": lambda p: p["iam"].__setitem__("cross_account_external_id_enforced", False),
    "ZTIB004": lambda p: p["iam"].__setitem__("wildcard_sensitive_actions_count", 1),
    "ZTIB005": lambda p: p["iam"].__setitem__("org_scp_guardrails_enabled", False),
    "ZTIB006": lambda p: p["iam"].__setitem__("jit_max_hours", 12),
    "ZTIB007": lambda p: p["terraform"].__setitem__("remote_state_kms_encrypted", False),
    "ZTIB008": lambda p: p["terraform"].__setitem__("drift_poll_interval_minutes", 45),
    "ZTIB009": lambda p: p["terraform"].__setitem__("max_plan_destroys_per_pr", 60),
    "ZTIB010": lambda p: p["terraform"].__setitem__("provider_digests_pinned", False),
    "ZTIB011": lambda p: p["terraform"].__setitem__("clickops_quarantine_enabled", False),
    "ZTIB012": lambda p: p["terraform"].__setitem__("oidc_subject_claim_strict", False),
    "ZTIB013": lambda p: p["kubernetes"].__setitem__("pss_restricted_enforced", False),
    "ZTIB014": lambda p: p["kubernetes"].__setitem__("default_deny_netpol_enforced", False),
    "ZTIB015": lambda p: p["kubernetes"].__setitem__("rbac_wildcard_or_cluster_admin_count", 3),
    "ZTIB016": lambda p: p["kubernetes"].__setitem__("automount_sa_token_disabled_default", False),
    "ZTIB017": lambda p: p["kubernetes"].__setitem__("irsa_namespace_sa_scoped", False),
    "ZTIB018": lambda p: p["governance"].__setitem__("opa_ci_admission_gate_enabled", False),
}

ALT_MUTATIONS: List[tuple[str, str, Callable[[Dict[str, Any]], None]]] = [
    ("ZTIB001", "sts_ttl_too_long", lambda p: p["iam"].__setitem__("sts_max_session_minutes", 480)),
    ("ZTIB003", "missing_org_id_cond", lambda p: p["iam"].__setitem__("cross_account_org_id_condition", False)),
    ("ZTIB006", "jit_no_mfa_ticket", lambda p: p["iam"].__setitem__("jit_mfa_and_ticket_required", False)),
    ("ZTIB007", "state_lock_disabled", lambda p: p["terraform"].__setitem__("state_locking_enabled", False)),
    ("ZTIB013", "readonly_rootfs_off", lambda p: p["kubernetes"].__setitem__("read_only_root_fs_enforced", False)),
    ("ZTIB018", "sarif_disabled", lambda p: p["governance"].__setitem__("sarif_export_enabled", False)),
]


class TestZeroTrustBaselineAndSarif(unittest.TestCase):
    def test_hardened_baseline_passes_score_100(self) -> None:
        rep = audit_zt_policy(build_hardened_zt_policy())
        self.assertTrue(rep["passed"])
        self.assertEqual(rep["zt_score"], 100)
        self.assertEqual(rep["total_rules"], 18)
        self.assertEqual(rep["sarif"]["version"], "2.1.0")
        self.assertEqual(len(rep["sarif"]["runs"][0]["results"]), 0)

    def test_all_18_mutations_combined_triggers_all_rules(self) -> None:
        pol = build_hardened_zt_policy()
        for mut in RULE_MUTATIONS.values():
            mut(pol)
        rep = audit_zt_policy(pol)
        self.assertFalse(rep["passed"])
        self.assertEqual(rep["finding_count"], 18)
        self.assertEqual(rep["zt_score"], 0)
        self.assertEqual(len(rep["sarif"]["runs"][0]["results"]), 18)

    def test_exact_boundary_thresholds_pass(self) -> None:
        pol = build_hardened_zt_policy()
        pol["iam"].update({"sts_max_session_minutes": 60, "permission_boundary_coverage_pct": 100.0, "jit_max_hours": 4})
        pol["terraform"].update({"drift_poll_interval_minutes": 15, "max_plan_destroys_per_pr": 25})
        self.assertTrue(audit_zt_policy(pol)["passed"])


class TestSingleRuleIsolation(unittest.TestCase):
    pass


def _attach_single_rule_tests() -> None:
    for rid, mut in RULE_MUTATIONS.items():
        def make_fn(rule_id: str, mutator: Callable[[Dict[str, Any]], None]) -> Callable[[unittest.TestCase], None]:
            def test_fn(self: unittest.TestCase) -> None:
                pol = build_hardened_zt_policy()
                mutator(pol)
                rep = audit_zt_policy(pol)
                self.assertEqual([f["rule_id"] for f in rep["findings"]], [rule_id])
                self.assertEqual(rep["findings"][0]["severity"], RULE_CATALOG[rule_id]["severity"])
            return test_fn
        setattr(TestSingleRuleIsolation, f"test_isolated_{rid}", make_fn(rid, mut))
    for rid, label, mut in ALT_MUTATIONS:
        def make_alt(rule_id: str, mutator: Callable[[Dict[str, Any]], None]) -> Callable[[unittest.TestCase], None]:
            def test_fn(self: unittest.TestCase) -> None:
                pol = build_hardened_zt_policy()
                mutator(pol)
                self.assertEqual([f["rule_id"] for f in audit_zt_policy(pol)["findings"]], [rule_id])
            return test_fn
        setattr(TestSingleRuleIsolation, f"test_alt_{rid}_{label}", make_alt(rid, mut))


_attach_single_rule_tests()


class TestPairwiseRuleCombinations(unittest.TestCase):
    pass


def _attach_pairwise_tests() -> None:
    for idx, (r1, r2) in enumerate(itertools.combinations(sorted(RULE_MUTATIONS.keys()), 2)):
        def make_pair(a: str, b: str) -> Callable[[unittest.TestCase], None]:
            def test_fn(self: unittest.TestCase) -> None:
                pol = build_hardened_zt_policy()
                RULE_MUTATIONS[a](pol)
                RULE_MUTATIONS[b](pol)
                rep = audit_zt_policy(pol)
                self.assertEqual(sorted(f["rule_id"] for f in rep["findings"]), [a, b])
                self.assertEqual(len(rep["sarif"]["runs"][0]["results"]), 2)
            return test_fn
        setattr(TestPairwiseRuleCombinations, f"test_pair_{idx:03d}_{r1}_{r2}", make_pair(r1, r2))


_attach_pairwise_tests()


class TestBlastRadiusMatrix(unittest.TestCase):
    pass


def _attach_blast_matrix_tests() -> None:
    scorer = BlastRadiusScorer()
    for accts in (1, 3, 6):
        for roles in (0, 2, 5):
            for ns in (1, 4):
                for pb in (True, False):
                    for npol in (True, False):
                        for wrbac in (False, True):
                            def make_fn(a: int, r: int, n: int, b: bool, np: bool, w: bool) -> Callable[[unittest.TestCase], None]:
                                def test_fn(self: unittest.TestCase) -> None:
                                    res = scorer.score_profile(BlastProfile(a, r, n, b, np, w))
                                    self.assertGreaterEqual(res["blast_score"], 0)
                                    self.assertLessEqual(res["blast_score"], 100)
                                    self.assertIn(res["risk_tier"], {"CONTAINED", "MODERATE", "HIGH", "CRITICAL"})
                                return test_fn
                            setattr(TestBlastRadiusMatrix, f"test_blast_a{accts}_r{roles}_n{ns}_pb{int(pb)}_np{int(npol)}_w{int(wrbac)}", make_fn(accts, roles, ns, pb, npol, wrbac))


_attach_blast_matrix_tests()


class TestDriftAndPodContainment(unittest.TestCase):
    def test_clickops_critical_drift_quarantines(self) -> None:
        clf = TerraformDriftClassifier()
        res = clf.classify_drift("aws_iam_role_policy", 0, True, True)
        self.assertEqual(res["severity"], "CRITICAL")
        self.assertEqual(res["action"], "QUARANTINE_AND_LOCK_DEPLOY")

    def test_pod_containment_pss_and_hostnetwork(self) -> None:
        ev = KubernetesPodContainmentEvaluator()
        self.assertTrue(ev.evaluate_pod(run_as_non_root=True, read_only_root_fs=True, drop_all_caps=True, automount_sa_token=False, host_network=False, netpol_egress_restricted=True)["pss_compliant"])
        self.assertEqual(ev.evaluate_pod(run_as_non_root=True, read_only_root_fs=True, drop_all_caps=True, automount_sa_token=False, host_network=True, netpol_egress_restricted=True)["escape_risk"], "CRITICAL")


class TestPodHardeningSweep(unittest.TestCase):
    pass


def _attach_pod_sweep() -> None:
    ev = KubernetesPodContainmentEvaluator()
    for mask in range(64):
        def make_fn(m: int) -> Callable[[unittest.TestCase], None]:
            def test_fn(self: unittest.TestCase) -> None:
                res = ev.evaluate_pod(
                    run_as_non_root=bool(m & 1),
                    read_only_root_fs=bool(m & 2),
                    drop_all_caps=bool(m & 4),
                    automount_sa_token=not bool(m & 8),
                    host_network=not bool(m & 16),
                    netpol_egress_restricted=bool(m & 32),
                )
                self.assertEqual(res["pss_compliant"], m == 63)
            return test_fn
        setattr(TestPodHardeningSweep, f"test_pod_mask_{mask:02d}", make_fn(mask))


_attach_pod_sweep()


class TestTerraformDriftSweep(unittest.TestCase):
    pass


def _attach_tf_drift_sweep() -> None:
    clf = TerraformDriftClassifier()
    rtypes = ("aws_iam_role_policy", "aws_security_group_rule", "aws_kms_key_policy", "aws_s3_bucket_tagging", "aws_cloudwatch_log_group", "kubernetes_cluster_role_binding")
    for r_idx, rt in enumerate(rtypes):
        for dc in (0, 1, 5, 15):
            for sens in (False, True):
                for co in (False, True):
                    def make_fn(t: str, d: int, s: bool, c: bool) -> Callable[[unittest.TestCase], None]:
                        def test_fn(self: unittest.TestCase) -> None:
                            res = clf.classify_drift(t, d, s, c)
                            if t in clf.CRITICAL_TYPES or s or d > 10:
                                self.assertEqual(res["severity"], "CRITICAL")
                            elif d > 0:
                                self.assertEqual(res["severity"], "HIGH")
                            else:
                                self.assertEqual(res["severity"], "LOW")
                        return test_fn
                    setattr(TestTerraformDriftSweep, f"test_tf_r{r_idx}_d{dc}_s{int(sens)}_c{int(co)}", make_fn(rt, dc, sens, co))


_attach_tf_drift_sweep()


class TestLedgerSecurityAndReleaseGate(unittest.TestCase):
    def test_ledger_chain_and_tamper_detection(self) -> None:
        ledger = ZeroTrustAuditLedger(b"0123456789abcdef0123456789abcdef")
        for i in range(1, 6):
            ledger.append_event("TF_DRIFT_CHECK", f"role-{i}", {"drifted": 0, "blast_score": 12 + i}, 1797200000 + i)
        self.assertTrue(ledger.verify_chain())
        ledger._entries[2]["metadata"]["drifted"] = 99
        self.assertFalse(ledger.verify_chain())

    def test_non_monotonic_timestamp_and_short_key_rejected(self) -> None:
        with self.assertRaises(ValueError):
            ZeroTrustAuditLedger(b"short")
        ledger = ZeroTrustAuditLedger(b"0123456789abcdef0123456789abcdef")
        ledger.append_event("IAM_CHECK", "ci", {"ok": True}, 1797200100)
        with self.assertRaises(ValueError):
            ledger.append_event("IAM_CHECK", "ci", {"ok": True}, 1797200050)

    def test_release_gate_allows_and_blocks(self) -> None:
        rep_ok = audit_zt_policy(build_hardened_zt_policy())
        ledger = ZeroTrustAuditLedger(b"0123456789abcdef0123456789abcdef")
        ledger.append_event("GATE_INIT", "prod", {"status": "clean"}, 1797200000)
        self.assertEqual(ZeroTrustReleaseGate().evaluate_release(audit_report=rep_ok, ledger=ledger, runtime_signals={})["decision"], "ALLOW")

        pol_bad = build_hardened_zt_policy()
        pol_bad["iam"]["static_access_keys_count"] = 1
        rep_bad = audit_zt_policy(pol_bad)
        self.assertEqual(ZeroTrustReleaseGate().evaluate_release(audit_report=rep_bad, ledger=ledger, runtime_signals={})["decision"], "BLOCK")


class TestCredentialRejectionSweep(unittest.TestCase):
    pass


def _attach_credential_tests() -> None:
    samples = [
        ("aws_akia", "AKIAIOSFODNN7EXAMPLE"),
        ("aws_asia", "ASIAIOSFODNN7EXAMPLE"),
        ("jwt", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"),
        ("pem", "-----BEGIN EC PRIVATE KEY-----"),
        ("ghp", "ghp_AbCdEfGhIjKlMnOpQrStUvWxYz123456"),
    ]
    for idx, (lbl, tok) in enumerate(samples):
        def make_fn(val: str) -> Callable[[unittest.TestCase], None]:
            def test_fn(self: unittest.TestCase) -> None:
                self.assertTrue(contains_raw_credential({"payload": val}))
                ledger = ZeroTrustAuditLedger(b"0123456789abcdef0123456789abcdef")
                with self.assertRaises(ZeroTrustCredentialLeakError):
                    ledger.append_event("AUDIT", "ci", {"payload": val}, 1797200000)
            return test_fn
        setattr(TestCredentialRejectionSweep, f"test_reject_cred_{idx}_{lbl}", make_fn(tok))


_attach_credential_tests()


class TestDriftSignalBitmaskMatrix(unittest.TestCase):
    pass


def _attach_drift_matrix_tests() -> None:
    mon = ZeroTrustDriftMonitor()
    signal_cases = [
        ("static_iam_keys_detected", 1.0, "STATIC_IAM_KEY_CREATED"),
        ("clickops_iam_drift_count", 2.0, "CLICKOPS_IAM_DRIFT"),
        ("tf_drift_poll_age_minutes", 30.0, "TERRAFORM_DRIFT_POLL_STALE"),
        ("k8s_privileged_pod_count", 1.0, "PRIVILEGED_POD_ESCAPE_RISK"),
        ("wildcard_rbac_binding_count", 1.0, "WILDCARD_RBAC_ESCALATION"),
        ("uncontained_netpol_namespaces", 2.0, "MISSING_DEFAULT_DENY_NETPOL"),
        ("cross_account_unverified_assumes", 1.0, "CONFUSED_DEPUTY_ASSUME_ROLE"),
    ]
    for mask in range(128):
        def make_fn(m: int) -> Callable[[unittest.TestCase], None]:
            def test_fn(self: unittest.TestCase) -> None:
                sigs: Dict[str, float] = {k: 0.0 for k, _, _ in signal_cases}
                expected: List[str] = []
                for bit, (k, bad, name) in enumerate(signal_cases):
                    if m & (1 << bit):
                        sigs[k] = bad
                        expected.append(name)
                res = mon.evaluate(sigs)
                self.assertEqual(res["triggered_signals"], expected)
                if "STATIC_IAM_KEY_CREATED" in expected or "PRIVILEGED_POD_ESCAPE_RISK" in expected or len(expected) >= 3:
                    self.assertEqual(res["action"], "REVOKE_AND_QUARANTINE")
                elif "CLICKOPS_IAM_DRIFT" in expected or len(expected) == 2:
                    self.assertEqual(res["action"], "LOCK_TERRAFORM_APPLY")
                elif len(expected) == 1:
                    self.assertEqual(res["action"], "ALERT_PLATFORM_ONCALL")
                else:
                    self.assertEqual(res["action"], "NOMINAL")
            return test_fn
        setattr(TestDriftSignalBitmaskMatrix, f"test_drift_mask_{mask:03d}", make_fn(mask))


_attach_drift_matrix_tests()


if __name__ == "__main__":
    unittest.main()
