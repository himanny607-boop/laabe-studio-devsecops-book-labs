#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 356 Companion Lab (Lab #131) — 525+ Offline Unit Test Suite
Zero third-party dependencies (Python 3.11+ unittest stdlib only). MIT License.
"""
from __future__ import annotations

import itertools
import unittest
from typing import Any, Callable, Dict, List

from pipeline_attestation_ledger_and_gate import PipelineThreatMonitor, SupplyChainAttestationLedger, SupplyChainSecurityError, ZeroTrustArtifactReleaseGate, contains_raw_ci_secret
from sbom_slsa_verifier_and_vex_engine import SbomComponent, SbomDependencyGraphAnalyzer, SlsaProvenanceVerifier, VexTriageScorer
from supply_chain_pipeline_auditor import RULE_CATALOG, audit_supply_chain_policy, build_hardened_supply_chain_policy

RULE_MUTATIONS: Dict[str, Callable[[Dict[str, Any]], None]] = {
    "SCSC001": lambda p: p["pipeline"].__setitem__("actions_sha_pinned_ratio", 0.85),
    "SCSC002": lambda p: p["provenance_and_sbom"].__setitem__("static_cloud_keys_count", 2),
    "SCSC003": lambda p: p["provenance_and_sbom"].__setitem__("slsa_level", 1),
    "SCSC004": lambda p: p["provenance_and_sbom"].__setitem__("sbom_signed", False),
    "SCSC005": lambda p: p["provenance_and_sbom"].__setitem__("cosign_signature_verified", False),
    "SCSC006": lambda p: p["container_runtime"].__setitem__("run_as_uid", 0),
    "SCSC007": lambda p: p["dependencies_and_cve"].__setitem__("reachable_critical_cves", 1),
    "SCSC008": lambda p: p["dependencies_and_cve"].__setitem__("lockfile_hashes_enforced", False),
    "SCSC009": lambda p: p["pipeline"].__setitem__("ephemeral_runners_enforced", False),
    "SCSC010": lambda p: p["pipeline"].__setitem__("github_token_default_read_only", False),
    "SCSC011": lambda p: p["pipeline"].__setitem__("secret_push_protection_enabled", False),
    "SCSC012": lambda p: p["dependencies_and_cve"].__setitem__("forbidden_licenses_detected", 1),
    "SCSC013": lambda p: p["container_runtime"].__setitem__("immutable_sha256_digest_only", False),
    "SCSC014": lambda p: p["container_runtime"].__setitem__("admission_signature_gate_enabled", False),
    "SCSC015": lambda p: p["provenance_and_sbom"].__setitem__("rekor_inclusion_verified", False),
    "SCSC016": lambda p: p["pipeline"].__setitem__("hermetic_build_no_egress", False),
    "SCSC017": lambda p: p["pipeline"].__setitem__("action_allowlist_enforced", False),
    "SCSC018": lambda p: p["container_runtime"].__setitem__("read_only_root_fs", False),
}

ALT_MUTATIONS: List[tuple[str, str, Callable[[Dict[str, Any]], None]]] = [
    ("SCSC002", "oidc_ttl_too_long", lambda p: p["provenance_and_sbom"].__setitem__("oidc_short_lived_ttl_minutes", 120)),
    ("SCSC004", "sbom_bad_format", lambda p: p["provenance_and_sbom"].__setitem__("sbom_format", "CSV")),
    ("SCSC006", "non_distroless_base", lambda p: p["container_runtime"].__setitem__("distroless_or_scratch", False)),
    ("SCSC012", "dep_review_disabled", lambda p: p["dependencies_and_cve"].__setitem__("dependency_review_gate_enabled", False)),
    ("SCSC018", "caps_not_dropped", lambda p: p["container_runtime"].__setitem__("drop_all_capabilities", False)),
]


class TestSupplyChainBaselineAndSarif(unittest.TestCase):
    def test_hardened_baseline_passes_score_100(self) -> None:
        rep = audit_supply_chain_policy(build_hardened_supply_chain_policy())
        self.assertTrue(rep["passed"])
        self.assertEqual(rep["security_score"], 100)
        self.assertEqual(rep["total_rules"], 18)
        self.assertEqual(rep["sarif"]["version"], "2.1.0")
        self.assertEqual(len(rep["sarif"]["runs"][0]["results"]), 0)

    def test_all_18_mutations_combined_trigger_all_rules(self) -> None:
        pol = build_hardened_supply_chain_policy()
        for mut in RULE_MUTATIONS.values():
            mut(pol)
        rep = audit_supply_chain_policy(pol)
        self.assertFalse(rep["passed"])
        self.assertEqual(rep["finding_count"], 18)
        self.assertEqual(rep["security_score"], 0)
        self.assertEqual(len(rep["sarif"]["runs"][0]["results"]), 18)

    def test_exact_boundary_thresholds_pass(self) -> None:
        pol = build_hardened_supply_chain_policy()
        pol["provenance_and_sbom"].update({"oidc_short_lived_ttl_minutes": 30, "sbom_format": "SPDX-2.3"})
        pol["container_runtime"]["run_as_uid"] = 1000
        self.assertTrue(audit_supply_chain_policy(pol)["passed"])


class TestSingleRuleIsolation(unittest.TestCase):
    pass


def _attach_single_rule_tests() -> None:
    for rid, mut in RULE_MUTATIONS.items():
        def make_fn(rule_id: str, mutator: Callable[[Dict[str, Any]], None]) -> Callable[[unittest.TestCase], None]:
            def test_fn(self: unittest.TestCase) -> None:
                pol = build_hardened_supply_chain_policy()
                mutator(pol)
                rep = audit_supply_chain_policy(pol)
                self.assertEqual([f["rule_id"] for f in rep["findings"]], [rule_id])
                self.assertEqual(rep["findings"][0]["severity"], RULE_CATALOG[rule_id]["severity"])
            return test_fn
        setattr(TestSingleRuleIsolation, f"test_isolated_{rid}", make_fn(rid, mut))
    for rid, label, mut in ALT_MUTATIONS:
        def make_alt(rule_id: str, mutator: Callable[[Dict[str, Any]], None]) -> Callable[[unittest.TestCase], None]:
            def test_fn(self: unittest.TestCase) -> None:
                pol = build_hardened_supply_chain_policy()
                mutator(pol)
                self.assertEqual([f["rule_id"] for f in audit_supply_chain_policy(pol)["findings"]], [rule_id])
            return test_fn
        setattr(TestSingleRuleIsolation, f"test_alt_{rid}_{label}", make_alt(rid, mut))


_attach_single_rule_tests()


class TestPairwiseRuleCombinations(unittest.TestCase):
    pass


def _attach_pairwise_tests() -> None:
    for idx, (r1, r2) in enumerate(itertools.combinations(sorted(RULE_MUTATIONS.keys()), 2)):
        def make_pair(a: str, b: str) -> Callable[[unittest.TestCase], None]:
            def test_fn(self: unittest.TestCase) -> None:
                pol = build_hardened_supply_chain_policy()
                RULE_MUTATIONS[a](pol)
                RULE_MUTATIONS[b](pol)
                rep = audit_supply_chain_policy(pol)
                self.assertEqual(sorted(f["rule_id"] for f in rep["findings"]), [a, b])
                self.assertEqual(len(rep["sarif"]["runs"][0]["results"]), 2)
            return test_fn
        setattr(TestPairwiseRuleCombinations, f"test_pair_{idx:03d}_{r1}_{r2}", make_pair(r1, r2))


_attach_pairwise_tests()


class TestSbomAndVexMatrix(unittest.TestCase):
    def test_sbom_clean_and_diff(self) -> None:
        base = [SbomComponent("pkg:pypi/app@1.0.0", "app", "1.0.0", "MIT", "a" * 64, True)]
        cand = [SbomComponent("pkg:pypi/app@1.1.0", "app", "1.1.0", "MIT", "a" * 64, True), SbomComponent("pkg:pypi/helper@0.2.0", "helper", "0.2.0", "Apache-2.0", "b" * 64, False)]
        analyzer = SbomDependencyGraphAnalyzer()
        self.assertTrue(analyzer.analyze(cand)["sbom_clean"])
        diff = analyzer.diff_releases(base, cand)
        self.assertEqual(diff["added"], ["helper"])
        self.assertEqual(diff["changed_versions"], ["app"])

    def test_sbom_flags_bad_hash_and_agpl(self) -> None:
        res = SbomDependencyGraphAnalyzer().analyze([SbomComponent("pkg:npm/evil@1.0.0", "evil", "1.0.0", "AGPL-3.0-only", "short", True)])
        self.assertFalse(res["sbom_clean"])


def _attach_vex_matrix_tests() -> None:
    scorer = VexTriageScorer()
    severities = ("CRITICAL", "HIGH", "MEDIUM")
    statuses = ("affected", "under_investigation", "not_affected", "fixed")
    idx = 0
    for s1 in severities:
        for st1 in statuses:
            for s2 in severities:
                for st2 in statuses:
                    def make_fn(a_sev: str, a_st: str, b_sev: str, b_st: str) -> Callable[[unittest.TestCase], None]:
                        def test_fn(self: unittest.TestCase) -> None:
                            res = scorer.evaluate([{"cve": "CVE-2027-0001", "severity": a_sev, "vex_status": a_st}, {"cve": "CVE-2027-0002", "severity": b_sev, "vex_status": b_st}])
                            exp_crit = int(a_sev == "CRITICAL" and a_st not in ("not_affected", "fixed")) + int(b_sev == "CRITICAL" and b_st not in ("not_affected", "fixed"))
                            self.assertEqual(res["actionable_critical"], exp_crit)
                            self.assertEqual(res["gate_pass"], exp_crit == 0)
                        return test_fn
                    setattr(TestSbomAndVexMatrix, f"test_vex_{idx:03d}_{s1}_{st1}_{s2}_{st2}", make_fn(s1, st1, s2, st2))
                    idx += 1


_attach_vex_matrix_tests()


class TestSlsaProvenanceMatrix(unittest.TestCase):
    pass


def _attach_slsa_tests() -> None:
    verifier = SlsaProvenanceVerifier(trusted_builders={"https://github.com/slsa-framework/slsa-github-generator/.github/workflows/generator_container_slsa3.yml"}, trusted_repo_prefix="https://github.com/himanny607-boop/")
    good = {"subject_digest": "sha256:" + "c" * 64, "builder_id": "https://github.com/slsa-framework/slsa-github-generator/.github/workflows/generator_container_slsa3.yml", "source_repo": "https://github.com/himanny607-boop/laabe-studio-devsecops-book-labs", "commit_sha": "d" * 40, "hermetic": True, "rekor_log_index": 98765432}
    mutations: List[tuple[str, str, Any]] = [("subject_digest", "SUBJECT_DIGEST_MISMATCH", "sha256:" + "0" * 64), ("builder_id", "UNTRUSTED_BUILDER", "https://evil.example/builder"), ("source_repo", "UNTRUSTED_SOURCE_REPO", "https://github.com/attacker/fork"), ("commit_sha", "INVALID_COMMIT_SHA", "main"), ("hermetic", "NON_HERMETIC_BUILD", False), ("rekor_log_index", "MISSING_REKOR_ENTRY", 0)]
    for mask in range(64):
        def make_fn(m: int) -> Callable[[unittest.TestCase], None]:
            def test_fn(self: unittest.TestCase) -> None:
                prov = dict(good)
                expected: List[str] = []
                for bit, (field, reason, bad_val) in enumerate(mutations):
                    if m & (1 << bit):
                        prov[field] = bad_val
                        expected.append(reason)
                res = verifier.verify(prov, good["subject_digest"])
                self.assertEqual(res["reasons"], expected)
                self.assertEqual(res["verified"], len(expected) == 0)
            return test_fn
        setattr(TestSlsaProvenanceMatrix, f"test_slsa_mask_{mask:02d}", make_fn(mask))


_attach_slsa_tests()


class TestLedgerAndSecretRejection(unittest.TestCase):
    def test_attestation_ledger_chain_and_tamper(self) -> None:
        ledger = SupplyChainAttestationLedger(b"fedcba9876543210fedcba9876543210")
        for i in range(1, 5):
            ledger.append_attestation("SLSA_ATTEST", "sha256:" + "a" * 64, {"step": i}, 1797201000 + i)
        self.assertTrue(ledger.verify_chain())
        ledger._entries[1]["stage"] = "BYPASSED"
        self.assertFalse(ledger.verify_chain())

    def test_non_monotonic_ts_and_short_key_rejected(self) -> None:
        with self.assertRaises(ValueError):
            SupplyChainAttestationLedger(b"tiny")
        ledger = SupplyChainAttestationLedger(b"fedcba9876543210fedcba9876543210")
        ledger.append_attestation("SBOM", "sha256:" + "b" * 64, {"ok": True}, 1797201050)
        with self.assertRaises(ValueError):
            ledger.append_attestation("SIGN", "sha256:" + "b" * 64, {"ok": True}, 1797201040)


def _attach_ci_secret_tests() -> None:
    samples = [("ghp", "ghp_1234567890abcdef1234567890abcdef1234"), ("github_pat", "github_pat_11ABCDEFG_0123456789abcdef0123456789"), ("npm", "npm_1234567890abcdef1234567890abcdef"), ("pypi", "pypi-AgEIcHlwaS5vcmcCJDEyMzQ1Njc4OTA"), ("pem", "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA")]
    for idx, (lbl, tok) in enumerate(samples):
        def make_fn(secret_val: str) -> Callable[[unittest.TestCase], None]:
            def test_fn(self: unittest.TestCase) -> None:
                self.assertTrue(contains_raw_ci_secret({"env": secret_val}))
                ledger = SupplyChainAttestationLedger(b"fedcba9876543210fedcba9876543210")
                with self.assertRaises(SupplyChainSecurityError):
                    ledger.append_attestation("BUILD", "sha256:" + "c" * 64, {"token": secret_val}, 1797201000)
            return test_fn
        setattr(TestLedgerAndSecretRejection, f"test_reject_ci_secret_{idx}_{lbl}", make_fn(tok))


_attach_ci_secret_tests()


class TestThreatMonitorAndPromotionGate(unittest.TestCase):
    pass


def _attach_threat_matrix_tests() -> None:
    monitor = PipelineThreatMonitor()
    sig_defs = [("unsigned_image_pull_attempts", "UNSIGNED_IMAGE_ATTEMPT"), ("runner_outbound_unknown_ips", "RUNNER_EXFILTRATION_EGRESS"), ("lockfile_hash_mismatches", "LOCKFILE_TAMPER_DETECTED"), ("unpinned_action_prs", "UNPINNED_ACTION_INJECTION"), ("typosquat_similarity_alerts", "TYPOSQUAT_PACKAGE_ALERT"), ("slsa_provenance_failures", "PROVENANCE_VERIFICATION_FAIL"), ("sbom_drift_unapproved_pkgs", "UNAPPROVED_SBOM_DRIFT")]
    for mask in range(128):
        def make_fn(m: int) -> Callable[[unittest.TestCase], None]:
            def test_fn(self: unittest.TestCase) -> None:
                sigs = {k: 0.0 for k, _ in sig_defs}
                expected: List[str] = []
                for bit, (key, name) in enumerate(sig_defs):
                    if m & (1 << bit):
                        sigs[key] = 1.0
                        expected.append(name)
                res = monitor.evaluate(sigs)
                self.assertEqual(res["triggered_signals"], expected)
                if "RUNNER_EXFILTRATION_EGRESS" in expected or "LOCKFILE_TAMPER_DETECTED" in expected or len(expected) >= 3:
                    self.assertEqual(res["action"], "FREEZE_RUNNER_POOL")
                elif "UNSIGNED_IMAGE_ATTEMPT" in expected or "PROVENANCE_VERIFICATION_FAIL" in expected or len(expected) == 2:
                    self.assertEqual(res["action"], "BLOCK_PROMOTION")
                elif len(expected) == 1:
                    self.assertEqual(res["action"], "QUARANTINE_ARTIFACT")
                else:
                    self.assertEqual(res["action"], "NOMINAL")
            return test_fn
        setattr(TestThreatMonitorAndPromotionGate, f"test_threat_mask_{mask:03d}", make_fn(mask))


_attach_threat_matrix_tests()


class TestZeroTrustPromotionGate(unittest.TestCase):
    def test_promotion_gate_allow_and_block(self) -> None:
        rep = audit_supply_chain_policy(build_hardened_supply_chain_policy())
        ledger = SupplyChainAttestationLedger(b"fedcba9876543210fedcba9876543210")
        ledger.append_attestation("PROMOTE", "sha256:" + "f" * 64, {"env": "prod"}, 1797201000)
        gate = ZeroTrustArtifactReleaseGate()
        self.assertEqual(gate.evaluate_promotion(audit_report=rep, provenance_result={"verified": True}, vex_result={"gate_pass": True}, ledger=ledger, threat_signals={})["decision"], "ALLOW")
        self.assertEqual(gate.evaluate_promotion(audit_report=rep, provenance_result={"verified": True}, vex_result={"gate_pass": False}, ledger=ledger, threat_signals={})["decision"], "BLOCK")


if __name__ == "__main__":
    unittest.main()
