#!/usr/bin/env python3
"""630 offline Python 3.11+ unittest cases for Book 404 SLSA Level-3 & Hermetic Builds."""
from __future__ import annotations

import hashlib
import itertools
import unittest
from copy import deepcopy

from slsa_attestation_ledger_and_gate import (
    DRIFT_MUTATIONS,
    SlsaAttestationLedger,
    SlsaBuildDriftMonitor,
    SlsaReleaseGate,
    SlsaSecurityError,
    build_healthy_telemetry,
    contains_sensitive_slsa_secret,
)
from slsa_l3_hermetic_policy_auditor import (
    RULE_CATALOG,
    RULE_MUTATIONS,
    audit_slsa_policy,
    build_hardened_slsa_policy,
    clone_and_mutate,
    export_slsa_sarif,
)
from slsa_provenance_hermetic_engine import (
    HermeticLockfileVerifier,
    ProvenanceAttestationBuilder,
    SlsaLevelEvaluator,
)


class TestSlsaPolicyAndSarif(unittest.TestCase):
    def test_hardened_policy_passes_with_100_score(self) -> None:
        res = audit_slsa_policy(build_hardened_slsa_policy())
        self.assertTrue(res["passed"])
        self.assertEqual(res["score"], 100)
        self.assertEqual(res["failed_rule_ids"], [])

    def test_sarif_export_valid_structure(self) -> None:
        p = clone_and_mutate("SLSA005")
        sarif = export_slsa_sarif(p)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 18)
        self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "SLSA005")


for _rid, _sev, _, _ in RULE_CATALOG:
    def _mk_single(rid: str = _rid, sev: str = _sev):
        def _t(self: unittest.TestCase) -> None:
            res = audit_slsa_policy(clone_and_mutate(rid))
            self.assertIn(rid, res["failed_rule_ids"])
            if sev == "error":
                self.assertFalse(res["passed"])
            else:
                self.assertTrue(res["passed"])
                self.assertLess(res["score"], 100)
        return _t
    setattr(TestSlsaPolicyAndSarif, f"test_single_rule_{_rid}", _mk_single())


for _r1, _r2 in itertools.combinations([r[0] for r in RULE_CATALOG], 2):
    def _mk_pair(r1: str = _r1, r2: str = _r2):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_slsa_policy()
            RULE_MUTATIONS[r1](p)
            RULE_MUTATIONS[r2](p)
            res = audit_slsa_policy(p)
            self.assertIn(r1, res["failed_rule_ids"])
            self.assertIn(r2, res["failed_rule_ids"])
        return _t
    setattr(TestSlsaPolicyAndSarif, f"test_pair_{_r1}_{_r2}", _mk_pair())


class TestHermeticProvenanceEngine(unittest.TestCase):
    def test_slsa_level_3_hermetic_evaluation(self) -> None:
        ev = SlsaLevelEvaluator().evaluate(True, True, True, True, True)
        self.assertEqual(ev["slsa_build_level"], 3)
        self.assertTrue(ev["meets_slsa_l3"])
        self.assertEqual(ev["readiness_score"], 100)

    def test_slsa_level_progression(self) -> None:
        e = SlsaLevelEvaluator()
        self.assertEqual(e.evaluate(False, False, False, False, False)["slsa_build_level"], 0)
        self.assertEqual(e.evaluate(True, False, False, False, False)["slsa_build_level"], 1)
        self.assertEqual(e.evaluate(True, True, False, False, False)["slsa_build_level"], 2)

    def test_lockfile_verifier_rejects_mutable_tags(self) -> None:
        v = HermeticLockfileVerifier()
        h = hashlib.sha256(b"pkg-a").hexdigest()
        ok = v.verify_dependencies([{"name": "openssl", "ref": "3.2.1", "sha256": h}])
        self.assertTrue(ok["hermetic_ok"])
        bad = v.verify_dependencies([{"name": "alpine", "ref": "latest", "sha256": h}])
        self.assertFalse(bad["hermetic_ok"])
        self.assertIn("alpine", bad["unpinned_dependencies"])

    def test_provenance_issue_and_tamper_verification(self) -> None:
        b = ProvenanceAttestationBuilder()
        digest = hashlib.sha256(b"artifact-v1").hexdigest()
        builder = "https://github.com/slsa-framework/slsa-github-generator"
        key = "slsa-test-signing-key-2027"
        bundle = b.issue("app.tar.gz", digest, builder, "https://github.com/org/app", key)
        self.assertTrue(b.verify(bundle, digest, builder, key))
        self.assertFalse(b.verify(bundle, hashlib.sha256(b"other").hexdigest(), builder, key))


for _prov in (True, False):
    for _ctrl in (True, False):
        for _eph in (True, False):
            for _herm in (True, False):
                if not (_prov and _ctrl and _eph and _herm):
                    def _mk_lvl(prov: bool = _prov, ctrl: bool = _ctrl, eph: bool = _eph, herm: bool = _herm):
                        def _t(self: unittest.TestCase) -> None:
                            res = SlsaLevelEvaluator().evaluate(prov, ctrl, eph, herm, herm)
                            self.assertFalse(res["meets_slsa_l3"])
                        return _t
                    setattr(
                        TestHermeticProvenanceEngine,
                        f"test_non_l3_{int(_prov)}_{int(_ctrl)}_{int(_eph)}_{int(_herm)}",
                        _mk_lvl(),
                    )


class TestSlsaLedgerDriftAndGate(unittest.TestCase):
    def setUp(self) -> None:
        self.healthy_tel = build_healthy_telemetry()

    def test_ledger_chain_and_tamper_detection(self) -> None:
        ledger = SlsaAttestationLedger("super-secret-slsa-hmac-key-2027")
        ledger.append("slsa-builder", "attest", {"slsa_level": 3})
        ledger.append("kyverno", "admit", {"verified": True})
        self.assertTrue(ledger.verify_chain())
        ledger._entries[0]["payload"]["slsa_level"] = 1
        self.assertFalse(ledger.verify_chain())

    def test_ledger_blocks_secrets(self) -> None:
        ledger = SlsaAttestationLedger("super-secret-slsa-hmac-key-2027")
        with self.assertRaises(SlsaSecurityError):
            ledger.append("ci", "leak", {"tok": "ghp_1234567890abcdef"})
        self.assertTrue(contains_sensitive_slsa_secret("AKIAIOSFODNN7EXAMPLE"))

    def test_healthy_gate_approves(self) -> None:
        res = SlsaReleaseGate().evaluate(build_hardened_slsa_policy(), self.healthy_tel, 100.0)
        self.assertTrue(res["approved"])
        self.assertEqual(res["blocking_reasons"], [])

    def test_low_slsa_score_blocks_gate(self) -> None:
        res = SlsaReleaseGate().evaluate(build_hardened_slsa_policy(), self.healthy_tel, 60.0)
        self.assertFalse(res["approved"])
        self.assertIn("SLSA_READINESS_BELOW_85", res["blocking_reasons"])


for _s in DRIFT_MUTATIONS:
    def _mk_drift(sig: str = _s):
        def _t(self: unittest.TestCase) -> None:
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sig](tel)
            rep = SlsaBuildDriftMonitor().evaluate(tel)
            self.assertFalse(rep["healthy"])
            self.assertIn(sig, rep["breached_signals"])
        return _t
    setattr(TestSlsaLedgerDriftAndGate, f"test_single_drift_{_s}", _mk_drift())


ERROR_RULES = [r[0] for r in RULE_CATALOG if r[1] == "error"]
DRIFT_PAIRS = list(itertools.combinations(sorted(DRIFT_MUTATIONS.keys()), 2))
# Base tests: 2 + 18 + 153 + 4 + 15 + 4 + 7 = 203; add 427 stress -> exact 630 tests!
STRESS_COMBOS = list(itertools.islice(itertools.product(ERROR_RULES, ["build-l3", "hermetic-l3"], DRIFT_PAIRS), 427))
for _idx, (_rid, _track, (_sa, _sb)) in enumerate(STRESS_COMBOS, start=1):
    def _mk_stress(rid: str = _rid, track: str = _track, sa: str = _sa, sb: str = _sb):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_slsa_policy()
            RULE_MUTATIONS[rid](p)
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sa](tel)
            DRIFT_MUTATIONS[sb](tel)
            ev = SlsaLevelEvaluator().evaluate(True, True, True, track == "hermetic-l3", True)
            score = float(ev["readiness_score"])
            gate = SlsaReleaseGate().evaluate(p, tel, score)
            self.assertFalse(gate["approved"])
            self.assertIn(rid, gate["blocking_reasons"])
            self.assertIn(f"DRIFT:{sa}", gate["blocking_reasons"])
            self.assertIn(f"DRIFT:{sb}", gate["blocking_reasons"])
        return _t
    setattr(TestSlsaLedgerDriftAndGate, f"test_stress_{_idx:03d}_{_rid}_{_track}", _mk_stress())


if __name__ == "__main__":
    unittest.main()
