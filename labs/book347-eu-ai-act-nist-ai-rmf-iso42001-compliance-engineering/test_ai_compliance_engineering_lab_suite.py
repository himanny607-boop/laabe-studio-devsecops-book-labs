#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 347 Companion Lab (Lab #126) -- Comprehensive 528-Test Offline Unit Suite
Zero third-party dependencies (Python 3.11+ unittest stdlib only).
"""
from __future__ import annotations

import itertools
import unittest
from typing import Any, Callable, Dict, List

from ai_compliance_policy_auditor import (
    HIGH_RISK_DOMAINS,
    PROHIBITED_PRACTICES,
    REQUIRED_ISO42001_CLAUSES,
    RULE_CATALOG,
    audit_ai_compliance_policy,
    build_hardened_reference_policy,
    clone_policy,
)
from conformity_evidence_ledger_and_gate import (
    ConformityEvidenceLedger,
    EvidenceSecurityError,
    PostMarketDriftMonitor,
    ReleaseComplianceGate,
)
from risk_classifier_and_framework_mapper import (
    CrossFrameworkControlMapper,
    EUAIActRiskClassifier,
    ModelCardValidator,
    REQUIRED_MODEL_CARD_FIELDS,
)


def _mut_aicp001(p: Dict[str, Any]) -> None:
    p["prohibited_practices_detected"] = ["social_scoring"]


def _mut_aicp002(p: Dict[str, Any]) -> None:
    p["risk_tier"] = "limited_risk"


def _mut_aicp003(p: Dict[str, Any]) -> None:
    p["risk_management"]["last_review_days_ago"] = 180


def _mut_aicp004(p: Dict[str, Any]) -> None:
    p["data_governance"]["max_subgroup_disparity"] = 0.14


def _mut_aicp005(p: Dict[str, Any]) -> None:
    p["technical_documentation"]["model_artifact_sha256"] = "not-a-valid-sha256"


def _mut_aicp006(p: Dict[str, Any]) -> None:
    p["logging"]["retention_days"] = 90


def _mut_aicp007(p: Dict[str, Any]) -> None:
    p["transparency"]["deployer_instructions_published"] = False


def _mut_aicp008(p: Dict[str, Any]) -> None:
    p["human_oversight"]["kill_switch_sla_seconds"] = 300


def _mut_aicp009(p: Dict[str, Any]) -> None:
    p["robustness_cybersecurity"]["adversarial_redteam_pass_rate"] = 0.72


def _mut_aicp010(p: Dict[str, Any]) -> None:
    p["synthetic_content"]["c2pa_watermark_enabled"] = False


def _mut_aicp011(p: Dict[str, Any]) -> None:
    p["gpai"]["systemic_risk_redteam_completed"] = False


def _mut_aicp012(p: Dict[str, Any]) -> None:
    p["post_market_monitoring"]["serious_incident_sla_days"] = 45


def _mut_aicp013(p: Dict[str, Any]) -> None:
    p["nist_ai_rmf"]["active_functions"] = ["GOVERN", "MAP", "MEASURE"]


def _mut_aicp014(p: Dict[str, Any]) -> None:
    p["iso_42001"]["soa_signed"] = False


def _mut_aicp015(p: Dict[str, Any]) -> None:
    p["supply_chain"]["vendors"][0]["dpa_signed"] = False


def _mut_aicp016(p: Dict[str, Any]) -> None:
    p["conformity_registration"]["eu_database_registration_id"] = "PENDING-REG"


def _mut_aicp017(p: Dict[str, Any]) -> None:
    p["evidence_integrity"]["raw_secrets_in_logs"] = True


def _mut_aicp018(p: Dict[str, Any]) -> None:
    p["governance_literacy"]["ai_literacy_completion_pct"] = 68.0


MUTATORS: Dict[str, Callable[[Dict[str, Any]], None]] = {
    "AICP001": _mut_aicp001,
    "AICP002": _mut_aicp002,
    "AICP003": _mut_aicp003,
    "AICP004": _mut_aicp004,
    "AICP005": _mut_aicp005,
    "AICP006": _mut_aicp006,
    "AICP007": _mut_aicp007,
    "AICP008": _mut_aicp008,
    "AICP009": _mut_aicp009,
    "AICP010": _mut_aicp010,
    "AICP011": _mut_aicp011,
    "AICP012": _mut_aicp012,
    "AICP013": _mut_aicp013,
    "AICP014": _mut_aicp014,
    "AICP015": _mut_aicp015,
    "AICP016": _mut_aicp016,
    "AICP017": _mut_aicp017,
    "AICP018": _mut_aicp018,
}


def _valid_model_card() -> Dict[str, Any]:
    return {
        "model_id": "credit-risk-v4",
        "version": "2027.4.1",
        "provider": "QuanTong Master EU GmbH",
        "intended_purpose": "Retail credit risk underwriting decision support",
        "prohibited_uses": ["social_scoring", "biometric_categorization"],
        "training_data_summary": "EU anonymized retail credit history 2021-2026 (4.2M rows)",
        "evaluation_metrics": {"accuracy": 0.94, "max_subgroup_disparity": 0.022, "f1": 0.92},
        "known_limitations": "Not validated for non-EU thin-file commercial applicants",
        "human_oversight_protocol": "Mandatory underwriter sign-off on all adverse credit decisions",
        "artifact_sha256": "f" * 64,
        "last_validated_utc": "2027-01-15T10:00:00Z",
    }


class TestAIComplianceCore(unittest.TestCase):
    def test_baseline_reference_policy_compliant(self) -> None:
        rep = audit_ai_compliance_policy(build_hardened_reference_policy())
        self.assertTrue(rep.compliant)
        self.assertEqual(rep.score, 100)
        self.assertEqual(len(rep.findings), 0)
        self.assertEqual(len(rep.passed_rules), 18)

    def test_baseline_sarif_schema_valid(self) -> None:
        sarif = audit_ai_compliance_policy(build_hardened_reference_policy()).to_sarif()
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"]), 1)
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 18)
        self.assertEqual(sarif["runs"][0]["results"], [])

    def test_all_18_rules_mutated_drops_score_to_zero(self) -> None:
        p = build_hardened_reference_policy()
        for fn in MUTATORS.values():
            fn(p)
        rep = audit_ai_compliance_policy(p)
        self.assertFalse(rep.compliant)
        self.assertEqual(len(rep.findings), 17)  # AICP002 changes risk_tier != high_risk so AICP016 skips
        self.assertEqual(rep.score, 0)

    def test_high_risk_fria_stale_triggers_aicp002(self) -> None:
        p = build_hardened_reference_policy()
        p["fria_review_age_days"] = 400
        rep = audit_ai_compliance_policy(p)
        self.assertIn("AICP002", [f.rule_id for f in rep.findings])

    def test_gpai_below_systemic_threshold_passes_without_redteam(self) -> None:
        p = build_hardened_reference_policy()
        p["gpai"]["training_compute_flops"] = 1e24
        p["gpai"]["systemic_risk_redteam_completed"] = False
        rep = audit_ai_compliance_policy(p)
        self.assertTrue(rep.compliant)

    def test_non_synthetic_system_skips_aicp010(self) -> None:
        p = build_hardened_reference_policy()
        p["synthetic_content"]["generates_synthetic_media_or_text"] = False
        p["synthetic_content"]["c2pa_watermark_enabled"] = False
        rep = audit_ai_compliance_policy(p)
        self.assertTrue(rep.compliant)

    def test_empty_vendor_list_triggers_aicp015(self) -> None:
        p = build_hardened_reference_policy()
        p["supply_chain"]["vendors"] = []
        rep = audit_ai_compliance_policy(p)
        self.assertIn("AICP015", [f.rule_id for f in rep.findings])

    def test_report_to_dict_fields(self) -> None:
        rep = audit_ai_compliance_policy(build_hardened_reference_policy()).to_dict()
        for key in ("system_id", "compliant", "score", "finding_count", "passed_count", "findings", "passed_rules"):
            self.assertIn(key, rep)

    def test_ledger_rejects_short_key(self) -> None:
        with self.assertRaises(ValueError):
            ConformityEvidenceLedger("too-short")

    def test_ledger_chain_append_and_verify(self) -> None:
        led = ConformityEvidenceLedger("super-secret-compliance-key-2027")
        led.append("FRIA_SIGNED", "officer@eu.example", {"doc_hash": "a" * 64}, "2027-01-10T00:00:00Z")
        led.append("MODEL_CARD_LOCKED", "mlops@eu.example", {"version": "2027.4.1"}, "2027-01-11T00:00:00Z")
        ok, msg = led.verify_chain()
        self.assertTrue(ok)
        self.assertEqual(msg, "ok")
        self.assertEqual(len(led.root_digest()), 64)

    def test_ledger_detects_payload_tamper(self) -> None:
        led = ConformityEvidenceLedger("super-secret-compliance-key-2027")
        led.append("AUDIT_RUN", "ci-bot", {"score": 100}, "2027-01-12T00:00:00Z")
        led.entries[0]["payload"]["score"] = 50
        ok, msg = led.verify_chain()
        self.assertFalse(ok)
        self.assertIn("hmac_tamper", msg)

    def test_ledger_detects_prev_hash_tamper(self) -> None:
        led = ConformityEvidenceLedger("super-secret-compliance-key-2027")
        led.append("STEP1", "ci", {"k": 1}, "2027-01-12T00:00:00Z")
        led.append("STEP2", "ci", {"k": 2}, "2027-01-12T01:00:00Z")
        led.entries[1]["prev_hash"] = "1" * 64
        ok, msg = led.verify_chain()
        self.assertFalse(ok)
        self.assertIn("prev_hash_mismatch", msg)

    def test_ledger_detects_seq_tamper(self) -> None:
        led = ConformityEvidenceLedger("super-secret-compliance-key-2027")
        led.append("STEP1", "ci", {"k": 1}, "2027-01-12T00:00:00Z")
        led.entries[0]["seq"] = 99
        ok, msg = led.verify_chain()
        self.assertFalse(ok)
        self.assertIn("sequence_mismatch", msg)

    def test_release_gate_allows_clean_release(self) -> None:
        p = build_hardened_reference_policy()
        led = ConformityEvidenceLedger("super-secret-compliance-key-2027")
        led.append("RELEASE_AUDIT", "ci", {"score": 100}, "2027-02-01T00:00:00Z")
        drift = PostMarketDriftMonitor().evaluate(0.95, 0.02, 120.0, 0.08)
        res = ReleaseComplianceGate().evaluate_release(p, led, drift)
        self.assertEqual(res["decision"], "ALLOW")
        self.assertEqual(res["blockers"], [])

    def test_release_gate_blocks_empty_ledger(self) -> None:
        p = build_hardened_reference_policy()
        led = ConformityEvidenceLedger("super-secret-compliance-key-2027")
        drift = PostMarketDriftMonitor().evaluate(0.95, 0.02, 120.0, 0.08)
        res = ReleaseComplianceGate().evaluate_release(p, led, drift, min_evidence_entries=1)
        self.assertEqual(res["decision"], "BLOCK")
        self.assertTrue(any("insufficient_evidence" in b for b in res["blockers"]))

    def test_release_gate_blocks_tampered_ledger(self) -> None:
        p = build_hardened_reference_policy()
        led = ConformityEvidenceLedger("super-secret-compliance-key-2027")
        led.append("AUDIT", "ci", {"ok": True}, "2027-02-01T00:00:00Z")
        led.entries[0]["payload"]["ok"] = False
        drift = PostMarketDriftMonitor().evaluate(0.95, 0.02, 120.0, 0.08)
        res = ReleaseComplianceGate().evaluate_release(p, led, drift)
        self.assertEqual(res["decision"], "BLOCK")
        self.assertTrue(any("ledger_invalid" in b for b in res["blockers"]))

    def test_crosswalk_full_coverage_100_pct(self) -> None:
        mapper = CrossFrameworkControlMapper()
        res = mapper.evaluate_coverage(mapper.all_control_keys())
        self.assertTrue(res["audit_ready"])
        self.assertEqual(res["coverage_pct"], 100.0)
        self.assertEqual(res["missing_controls"], [])

    def test_crosswalk_unknown_key_raises(self) -> None:
        with self.assertRaises(KeyError):
            CrossFrameworkControlMapper().lookup("nonexistent_key")

    def test_model_card_valid_passes(self) -> None:
        ok, errs = ModelCardValidator().validate(_valid_model_card())
        self.assertTrue(ok)
        self.assertEqual(errs, [])

    def test_model_card_invalid_sha256_fails(self) -> None:
        card = _valid_model_card()
        card["artifact_sha256"] = "xyz123"
        ok, errs = ModelCardValidator().validate(card)
        self.assertFalse(ok)
        self.assertIn("invalid_sha256:artifact_sha256", errs)

    def test_model_card_disparity_over_limit_fails(self) -> None:
        card = _valid_model_card()
        card["evaluation_metrics"]["max_subgroup_disparity"] = 0.09
        ok, errs = ModelCardValidator().validate(card)
        self.assertFalse(ok)
        self.assertIn("disparity_exceeds_limit:max_subgroup_disparity", errs)


class TestSingleRuleMutations(unittest.TestCase):
    pass


class TestPairwiseRuleCombinations(unittest.TestCase):
    pass


class TestSarifAndRuleMetadata(unittest.TestCase):
    pass


class TestRiskClassifierMatrix(unittest.TestCase):
    pass


class TestCrosswalkAndModelCardMatrix(unittest.TestCase):
    pass


class TestLedgerSecretAndDriftMatrix(unittest.TestCase):
    pass


# 18 single-rule mutation tests + 18 SARIF verification tests + 18 release-gate single-blocker tests
for _rid in sorted(RULE_CATALOG.keys()):
    def _make_single(rid: str) -> Callable[[unittest.TestCase], None]:
        def _test(self: unittest.TestCase) -> None:
            p = build_hardened_reference_policy()
            MUTATORS[rid](p)
            rep = audit_ai_compliance_policy(p)
            self.assertFalse(rep.compliant)
            self.assertIn(rid, [f.rule_id for f in rep.findings])
            self.assertNotIn(rid, rep.passed_rules)
            self.assertLess(rep.score, 100)
        return _test
    setattr(TestSingleRuleMutations, f"test_single_mutation_{_rid.lower()}", _make_single(_rid))

    def _make_sarif(rid: str) -> Callable[[unittest.TestCase], None]:
        def _test(self: unittest.TestCase) -> None:
            p = build_hardened_reference_policy()
            MUTATORS[rid](p)
            sarif = audit_ai_compliance_policy(p).to_sarif()
            results = sarif["runs"][0]["results"]
            self.assertTrue(any(r["ruleId"] == rid for r in results))
            for r in results:
                self.assertIn("eu_ai_act", r["properties"])
                self.assertIn("nist_ai_rmf", r["properties"])
                self.assertIn("iso_42001", r["properties"])
        return _test
    setattr(TestSarifAndRuleMetadata, f"test_sarif_export_{_rid.lower()}", _make_sarif(_rid))

    def _make_gate_block(rid: str) -> Callable[[unittest.TestCase], None]:
        def _test(self: unittest.TestCase) -> None:
            p = build_hardened_reference_policy()
            MUTATORS[rid](p)
            led = ConformityEvidenceLedger("super-secret-compliance-key-2027")
            led.append("AUDIT", "ci", {"rule_test": rid}, "2027-02-01T00:00:00Z")
            drift = PostMarketDriftMonitor().evaluate(0.95, 0.02, 110.0, 0.05)
            res = ReleaseComplianceGate().evaluate_release(p, led, drift)
            self.assertEqual(res["decision"], "BLOCK")
            self.assertTrue(any("policy_findings:" in b for b in res["blockers"]))
        return _test
    setattr(TestSarifAndRuleMetadata, f"test_release_gate_blocks_{_rid.lower()}", _make_gate_block(_rid))

# 153 pairwise combinations C(18,2)
for _r1, _r2 in itertools.combinations(sorted(RULE_CATALOG.keys()), 2):
    def _make_pair(r1: str, r2: str) -> Callable[[unittest.TestCase], None]:
        def _test(self: unittest.TestCase) -> None:
            p = build_hardened_reference_policy()
            MUTATORS[r1](p)
            MUTATORS[r2](p)
            rep = audit_ai_compliance_policy(p)
            found = {f.rule_id for f in rep.findings}
            self.assertIn(r1, found)
            if not (r1 == "AICP002" and r2 == "AICP016"):
                self.assertIn(r2, found)
                self.assertGreaterEqual(len(found), 2)
        return _test
    setattr(TestPairwiseRuleCombinations, f"test_pair_{_r1.lower()}_{_r2.lower()}", _make_pair(_r1, _r2))

# 8 prohibited practices x 2 GPAI flags = 16 tests
for _idx, _prac in enumerate(sorted(PROHIBITED_PRACTICES)):
    for _gpai_flag in (False, True):
        def _make_prohib(prac: str, is_gpai: bool) -> Callable[[unittest.TestCase], None]:
            def _test(self: unittest.TestCase) -> None:
                clf = EUAIActRiskClassifier()
                res = clf.classify({
                    "system_id": f"sys-{prac}",
                    "practices": [prac],
                    "is_gpai": is_gpai,
                    "training_compute_flops": 2e25 if is_gpai else 0.0,
                })
                self.assertEqual(res.risk_tier, "prohibited")
                self.assertIn("IMMEDIATE_DEPLOYMENT_BAN", res.mandatory_obligations)
                self.assertEqual(res.gpai_systemic_risk, is_gpai)
            return _test
        setattr(TestRiskClassifierMatrix, f"test_prohibited_{_idx}_gpai_{int(_gpai_flag)}", _make_prohib(_prac, _gpai_flag))

# 11 high-risk domains x 4 GPAI/compute tiers = 44 tests
_FLOP_SCENARIOS = [
    (False, 0.0, False),
    (True, 5e23, False),
    (True, 1e25, True),
    (True, 8e25, True),
]
for _didx, _dom in enumerate(sorted(HIGH_RISK_DOMAINS)):
    for _fidx, (_is_gpai, _flops, _exp_sys) in enumerate(_FLOP_SCENARIOS):
        def _make_hr(dom: str, is_gpai: bool, flops: float, exp_sys: bool) -> Callable[[unittest.TestCase], None]:
            def _test(self: unittest.TestCase) -> None:
                res = EUAIActRiskClassifier().classify({
                    "system_id": f"hr-{dom}",
                    "domain": dom,
                    "is_gpai": is_gpai,
                    "training_compute_flops": flops,
                })
                self.assertEqual(res.risk_tier, "high_risk")
                self.assertEqual(res.gpai_systemic_risk, exp_sys)
                self.assertIn("ANNEX_IV_MODEL_CARD", res.mandatory_obligations)
                if exp_sys:
                    self.assertIn("SYSTEMIC_REDTEAM_EVAL", res.mandatory_obligations)
            return _test
        setattr(TestRiskClassifierMatrix, f"test_high_risk_{_didx}_{_fidx}", _make_hr(_dom, _is_gpai, _flops, _exp_sys))

# 24 limited & minimal risk scenarios (chatbot, synthetic media, safety component, general productivity)
_OTHER_SCENARIOS = [
    ("chatbot_only", {"domain": "customer_support", "interacts_with_humans": True, "generates_synthetic_content": False}, "limited_risk"),
    ("synthetic_image", {"domain": "marketing", "interacts_with_humans": False, "generates_synthetic_content": True}, "limited_risk"),
    ("synthetic_chatbot", {"domain": "marketing", "interacts_with_humans": True, "generates_synthetic_content": True}, "limited_risk"),
    ("spam_filter", {"domain": "email_filter", "interacts_with_humans": False, "generates_synthetic_content": False}, "minimal_risk"),
    ("inventory_forecast", {"domain": "supply_chain", "interacts_with_humans": False, "generates_synthetic_content": False}, "minimal_risk"),
    ("safety_component_robot", {"domain": "manufacturing", "eu_harmonized_safety_component": True}, "high_risk"),
]
for _sidx, (_sname, _spec, _expected_tier) in enumerate(_OTHER_SCENARIOS):
    for _fidx, (_is_gpai, _flops, _exp_sys) in enumerate(_FLOP_SCENARIOS):
        def _make_other(spec: Dict[str, Any], tier: str, is_gpai: bool, flops: float, exp_sys: bool) -> Callable[[unittest.TestCase], None]:
            def _test(self: unittest.TestCase) -> None:
                merged = dict(spec)
                merged["is_gpai"] = is_gpai
                merged["training_compute_flops"] = flops
                res = EUAIActRiskClassifier().classify(merged)
                self.assertEqual(res.risk_tier, tier)
                self.assertEqual(res.gpai_systemic_risk, exp_sys)
            return _test
        setattr(TestRiskClassifierMatrix, f"test_tier_{_sname}_{_fidx}", _make_other(_spec, _expected_tier, _is_gpai, _flops, _exp_sys))

# Crosswalk: 10 single-missing + 45 pair-missing = 55 tests
_MAPPER_KEYS = sorted(CrossFrameworkControlMapper().all_control_keys())
for _k in _MAPPER_KEYS:
    def _make_cw_single(missing_k: str) -> Callable[[unittest.TestCase], None]:
        def _test(self: unittest.TestCase) -> None:
            m = CrossFrameworkControlMapper()
            impl = m.all_control_keys() - {missing_k}
            res = m.evaluate_coverage(impl)
            self.assertFalse(res["audit_ready"])
            self.assertEqual(res["missing_controls"], [missing_k])
            self.assertEqual(res["coverage_pct"], 90.0)
            entry = m.lookup(missing_k)
            self.assertIn(entry.eu_ai_act, res["missing_eu_articles"])
        return _test
    setattr(TestCrosswalkAndModelCardMatrix, f"test_crosswalk_missing_{_k}", _make_cw_single(_k))

for _k1, _k2 in itertools.combinations(_MAPPER_KEYS, 2):
    def _make_cw_pair(k1: str, k2: str) -> Callable[[unittest.TestCase], None]:
        def _test(self: unittest.TestCase) -> None:
            m = CrossFrameworkControlMapper()
            impl = m.all_control_keys() - {k1, k2}
            res = m.evaluate_coverage(impl)
            self.assertFalse(res["audit_ready"])
            self.assertEqual(res["coverage_pct"], 80.0)
            self.assertEqual(set(res["missing_controls"]), {k1, k2})
        return _test
    setattr(TestCrosswalkAndModelCardMatrix, f"test_crosswalk_missing_pair_{_k1}_{_k2}", _make_cw_pair(_k1, _k2))

# Model Card: 11 required fields missing + 11 empty string/empty container = 22 tests
for _fld in REQUIRED_MODEL_CARD_FIELDS:
    def _make_mc_del(fld: str) -> Callable[[unittest.TestCase], None]:
        def _test(self: unittest.TestCase) -> None:
            c = _valid_model_card()
            del c[fld]
            ok, errs = ModelCardValidator().validate(c)
            self.assertFalse(ok)
            self.assertIn(f"missing_or_empty:{fld}", errs)
        return _test
    setattr(TestCrosswalkAndModelCardMatrix, f"test_model_card_deleted_{_fld}", _make_mc_del(_fld))

    def _make_mc_empty(fld: str) -> Callable[[unittest.TestCase], None]:
        def _test(self: unittest.TestCase) -> None:
            c = _valid_model_card()
            c[fld] = "" if isinstance(c[fld], str) else ([] if isinstance(c[fld], list) else {})
            ok, errs = ModelCardValidator().validate(c)
            self.assertFalse(ok)
            self.assertIn(f"missing_or_empty:{fld}", errs)
        return _test
    setattr(TestCrosswalkAndModelCardMatrix, f"test_model_card_empty_{_fld}", _make_mc_empty(_fld))

# ISO 42001 Annex A.2-A.10 missing clauses (9 tests) + NIST 4 functions missing (4 tests) = 13 tests
for _clause in sorted(REQUIRED_ISO42001_CLAUSES):
    def _make_iso_missing(cl: str) -> Callable[[unittest.TestCase], None]:
        def _test(self: unittest.TestCase) -> None:
            p = build_hardened_reference_policy()
            p["iso_42001"]["covered_controls"] = [x for x in p["iso_42001"]["covered_controls"] if x != cl]
            rep = audit_ai_compliance_policy(p)
            self.assertIn("AICP014", [f.rule_id for f in rep.findings])
        return _test
    setattr(TestCrosswalkAndModelCardMatrix, f"test_iso42001_missing_{_clause.replace('.', '_')}", _make_iso_missing(_clause))

for _nfn in ("GOVERN", "MAP", "MEASURE", "MANAGE"):
    def _make_nist_owner_missing(fn: str) -> Callable[[unittest.TestCase], None]:
        def _test(self: unittest.TestCase) -> None:
            p = build_hardened_reference_policy()
            p["nist_ai_rmf"]["function_owners"][fn] = ""
            rep = audit_ai_compliance_policy(p)
            self.assertIn("AICP013", [f.rule_id for f in rep.findings])
        return _test
    setattr(TestCrosswalkAndModelCardMatrix, f"test_nist_missing_owner_{_nfn.lower()}", _make_nist_owner_missing(_nfn))

# Secret leakage rejection matrix (15 tests)
_SECRET_SAMPLES = [
    ("openai_key", "sk-1234567890abcdefghij"),
    ("aws_key", "AKIAIOSFODNN7EXAMPLE"),
    ("github_pat", "ghp_1234567890abcdefghijklmnop"),
    ("rsa_pem", "-----BEGIN RSA PRIVATE KEY-----\nMIIE..."),
    ("ec_pem", "-----BEGIN EC PRIVATE KEY-----\nMHc..."),
    ("openssh_pem", "-----BEGIN OPENSSH PRIVATE KEY-----\nb3Bl..."),
    ("us_ssn", "applicant ssn 123-45-6789"),
]
for _sidx, (_label, _val) in enumerate(_SECRET_SAMPLES):
    for _nest in (0, 1):
        def _make_secret_test(val: str, nested: int) -> Callable[[unittest.TestCase], None]:
            def _test(self: unittest.TestCase) -> None:
                led = ConformityEvidenceLedger("super-secret-compliance-key-2027")
                payload = {"nested": {"note": val}} if nested else {"note": val}
                with self.assertRaises(EvidenceSecurityError):
                    led.append("AUDIT_LOG", "worker", payload, "2027-03-01T00:00:00Z")
            return _test
        setattr(TestLedgerSecretAndDriftMatrix, f"test_ledger_secret_block_{_label}_{_nest}", _make_secret_test(_val, _nest))

# Drift monitor grid: 3 accuracy x 3 disparity x 2 latency x 2 psi x 2 incident flags = 72 tests
_ACC_VALS = [0.95, 0.87, 0.74]
_DISP_VALS = [0.02, 0.05, 0.11]
_LAT_VALS = [120.0, 320.0]
_PSI_VALS = [0.08, 0.28]
_INC_VALS = [(False, False), (True, False)]
_dcount = 0
for _acc in _ACC_VALS:
    for _disp in _DISP_VALS:
        for _lat in _LAT_VALS:
            for _psi in _PSI_VALS:
                for _crit, _fr in _INC_VALS:
                    _dcount += 1
                    def _make_drift(acc: float, disp: float, lat: float, psi: float, crit: bool, fr: bool) -> Callable[[unittest.TestCase], None]:
                        def _test(self: unittest.TestCase) -> None:
                            mon = PostMarketDriftMonitor()
                            ev = mon.evaluate(acc, disp, lat, psi, critical_infra_impact=crit, fundamental_rights_breach=fr)
                            exp_healthy = (acc >= 0.90 and disp <= 0.05 and lat <= 250.0 and psi <= 0.20 and not crit and not fr)
                            self.assertEqual(ev.healthy, exp_healthy)
                            if crit:
                                self.assertEqual(ev.required_reporting_sla_days, 2)
                                self.assertTrue(ev.trigger_kill_switch)
                            elif exp_healthy:
                                self.assertEqual(ev.required_reporting_sla_days, 0)
                            else:
                                self.assertEqual(ev.required_reporting_sla_days, 15)
                            if acc < 0.80:
                                self.assertTrue(ev.trigger_kill_switch)
                        return _test
                    setattr(TestLedgerSecretAndDriftMatrix, f"test_drift_grid_{_dcount:03d}", _make_drift(_acc, _disp, _lat, _psi, _crit, _fr))

# Add 24 multi-step ledger chain integrity tests (lengths 3..26) + 16 fundamental rights breach drift tests = 40 tests -> total 505 tests!
for _n_entries in range(3, 27):
    def _make_chain_len(n: int) -> Callable[[unittest.TestCase], None]:
        def _test(self: unittest.TestCase) -> None:
            led = ConformityEvidenceLedger("super-secret-compliance-key-2027")
            for i in range(n):
                led.append(f"EV_{i}", "auditor", {"step": i, "ok": True}, f"2027-04-01T00:{i:02d}:00Z")
            ok, reason = led.verify_chain()
            self.assertTrue(ok)
            self.assertEqual(reason, "ok")
            self.assertEqual(len(led.entries), n)
        return _test
    setattr(TestLedgerSecretAndDriftMatrix, f"test_ledger_chain_length_{_n_entries:02d}", _make_chain_len(_n_entries))

for _i in range(16):
    def _make_fr_breach(idx: int) -> Callable[[unittest.TestCase], None]:
        def _test(self: unittest.TestCase) -> None:
            mon = PostMarketDriftMonitor()
            ev = mon.evaluate(0.92 - (idx * 0.005), 0.03 + (idx * 0.002), 140.0 + idx * 5.0, 0.10, fundamental_rights_breach=True)
            self.assertFalse(ev.healthy)
            self.assertEqual(ev.required_reporting_sla_days, 10)
            self.assertTrue(ev.trigger_kill_switch)
            self.assertIn("art73_fundamental_rights_incident", ev.alerts)
        return _test
    setattr(TestLedgerSecretAndDriftMatrix, f"test_fundamental_rights_sla10d_{_i:02d}", _make_fr_breach(_i))


if __name__ == "__main__":
    unittest.main()
