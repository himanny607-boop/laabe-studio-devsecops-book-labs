#!/usr/bin/env python3
"""
Book 340 (340th Milestone) Companion Lab (Lab #123) -- 480-Test Offline Verification Suite
Zero third-party dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

import copy
import hashlib
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from compliance_as_code_auditor import (
    RULES_CATALOG,
    audit_compliance_bundle,
    export_sarif_210,
    hardened_compliance_bundle,
    main as auditor_main,
    vulnerable_compliance_bundle,
)
from control_mapping_and_dsar_engine import (
    BreachNotificationTimer,
    CrossFrameworkControlMapper,
    DsarErasureOrchestrator,
    UNIFIED_CONTROL_MATRIX,
)
from compliance_evidence_chain_ledger import ComplianceEvidenceLedger


class TestComplianceAsCodeAuditorCore(unittest.TestCase):
    def test_hardened_bundle_passes_zero_findings(self) -> None:
        self.assertEqual(audit_compliance_bundle(hardened_compliance_bundle()), [])

    def test_vulnerable_bundle_triggers_all_18_rules(self) -> None:
        findings = audit_compliance_bundle(vulnerable_compliance_bundle())
        self.assertEqual({f.rule_id for f in findings}, set(RULES_CATALOG.keys()))

    def test_non_dict_bundle_fails_closed(self) -> None:
        findings = audit_compliance_bundle("bad-input")  # type: ignore[arg-type]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "COMP001")

    def test_sarif_210_output_and_frameworks(self) -> None:
        findings = audit_compliance_bundle(vulnerable_compliance_bundle())
        sarif = export_sarif_210(findings, target_uri="vuln_comp.json")
        self.assertEqual(sarif["version"], "2.1.0")
        run = sarif["runs"][0]
        self.assertEqual(len(run["tool"]["driver"]["rules"]), 18)
        self.assertEqual(len(run["results"]), 18)
        for res in run["results"]:
            self.assertEqual(len(res["partialFingerprints"]["primaryLocationLineHash"]), 32)

    def test_cli_list_rules_and_audit(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = auditor_main(["--list-rules"])
        self.assertEqual(rc, 0)
        self.assertEqual(len(json.loads(buf.getvalue())), 18)

        with tempfile.TemporaryDirectory() as td:
            hp = Path(td) / "h.json"
            vp = Path(td) / "v.json"
            hp.write_text(json.dumps(hardened_compliance_bundle()), encoding="utf-8")
            vp.write_text(json.dumps(vulnerable_compliance_bundle()), encoding="utf-8")

            b1 = io.StringIO()
            with redirect_stdout(b1):
                rc1 = auditor_main(["--audit", str(hp), "--format", "json"])
            self.assertEqual(rc1, 0)
            self.assertEqual(json.loads(b1.getvalue())["finding_count"], 0)

            b2 = io.StringIO()
            with redirect_stdout(b2):
                rc2 = auditor_main(["--audit", str(vp), "--format", "sarif"])
            self.assertEqual(rc2, 1)
            self.assertEqual(json.loads(b2.getvalue())["version"], "2.1.0")


class TestControlMappingDsarAndBreachEngine(unittest.TestCase):
    def test_cross_framework_mapper_coverage_and_dedup(self) -> None:
        mapper = CrossFrameworkControlMapper()
        for fw in ("soc2", "gdpr", "hipaa", "iso27001"):
            ctrls = mapper.controls_for_framework(fw)
            self.assertEqual(len(ctrls), len(UNIFIED_CONTROL_MATRIX))
        self.assertGreater(mapper.deduplication_ratio(), 4.0)

    def test_dsar_cascade_erasure_on_time_and_late(self) -> None:
        orch = DsarErasureOrchestrator()
        sh = orch.hash_subject_id("user-42", "salt-2027")
        t0 = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
        orch.open_request("DSAR-001", sh, t0)
        for st in orch.required_stores:
            t = orch.record_store_erasure("DSAR-001", st, t0 + timedelta(days=5))
        self.assertEqual(t.status, "COMPLETED_ON_TIME")
        ok, _ = orch.evaluate_sla("DSAR-001", t0 + timedelta(days=40))
        self.assertTrue(ok)

        orch.open_request("DSAR-002", sh, t0)
        for st in orch.required_stores:
            t2 = orch.record_store_erasure("DSAR-002", st, t0 + timedelta(days=35))
        self.assertEqual(t2.status, "COMPLETED_LATE")
        ok2, _ = orch.evaluate_sla("DSAR-002", t0 + timedelta(days=36))
        self.assertFalse(ok2)

    def test_dsar_legal_hold_and_raw_pii_rejection(self) -> None:
        orch = DsarErasureOrchestrator()
        with self.assertRaises(ValueError):
            orch.open_request("DSAR-BAD", "alice@example.com", datetime(2026, 12, 1, tzinfo=timezone.utc))
        sh = orch.hash_subject_id("user-99", "salt-2027")
        t = orch.open_request("DSAR-LH", sh, datetime(2026, 12, 1, tzinfo=timezone.utc), legal_hold=True)
        self.assertEqual(t.status, "EXEMPT_LEGAL_HOLD")
        ok, _ = orch.evaluate_sla("DSAR-LH", datetime(2027, 2, 1, tzinfo=timezone.utc))
        self.assertTrue(ok)

    def test_breach_timer_72h_and_hipaa_500_threshold(self) -> None:
        d0 = datetime(2026, 12, 14, 0, 0, tzinfo=timezone.utc)
        p1 = BreachNotificationTimer.evaluate(d0, d0 + timedelta(hours=48), 250)
        self.assertTrue(p1.gdpr_within_72h)
        self.assertFalse(p1.hipaa_hhs_immediate_required)

        p2 = BreachNotificationTimer.evaluate(d0, d0 + timedelta(hours=73), 500)
        self.assertFalse(p2.gdpr_within_72h)
        self.assertTrue(p2.hipaa_hhs_immediate_required)


class TestComplianceEvidenceLedger(unittest.TestCase):
    def test_ledger_blocks_pii_ephi_fail_closed(self) -> None:
        led = ComplianceEvidenceLedger(b"laabe-compliance-hmac-key-2027!!")
        dig = hashlib.sha256(b"snapshot-ok").hexdigest()
        for bad in ("123-45-6789", "patient@clinic.org", "MRN-98765432", "4111-1111-1111-1111"):
            with self.assertRaises(ValueError):
                led.append_evidence("2026-12-14T16:00:00Z", "UC-IAM-01", "SOC2", bad, dig, "PASS", "ci-bot")

    def test_ledger_observation_window_coverage(self) -> None:
        led = ComplianceEvidenceLedger(b"laabe-compliance-hmac-key-2027!!")
        dig = hashlib.sha256(b"evidence").hexdigest()
        led.append_evidence("2026-12-14T16:00:00Z", "UC-IAM-01", "SOC2", "mfa_report.json", dig, "PASS", "ci-bot")
        led.append_evidence("2026-12-14T16:05:00Z", "UC-CHG-01", "SOC2", "pr_audit.json", dig, "FAIL", "ci-bot")
        cov = led.observation_window_coverage({"UC-IAM-01", "UC-CHG-01", "UC-VUL-01"})
        self.assertAlmostEqual(cov["coverage_pct"], 33.33, places=2)
        self.assertEqual(cov["passed"], ["UC-IAM-01"])
        self.assertEqual(cov["failed"], ["UC-CHG-01"])
        self.assertEqual(cov["missing"], ["UC-VUL-01"])


def _attach_matrix_tests() -> None:
    # 1. 72 Single-Rule Positive/Negative Mutations (4 variants x 18 rules)
    mutations = [
        ("COMP001", "mfa_99", lambda b: b["soc2_access"].__setitem__("mfa_coverage_pct", 99)),
        ("COMP001", "mfa_0", lambda b: b["soc2_access"].__setitem__("mfa_coverage_pct", 0)),
        ("COMP001", "no_sso", lambda b: b["soc2_access"].__setitem__("sso_enforced", False)),
        ("COMP001", "missing_sa", lambda b: b.__setitem__("soc2_access", {})),
        ("COMP002", "rev_91", lambda b: b["soc2_access"].__setitem__("access_review_days", 91)),
        ("COMP002", "rev_0", lambda b: b["soc2_access"].__setitem__("access_review_days", 0)),
        ("COMP002", "off_5h", lambda b: b["soc2_access"].__setitem__("offboarding_revoke_hours", 5)),
        ("COMP002", "off_0h", lambda b: b["soc2_access"].__setitem__("offboarding_revoke_hours", 0)),
        ("COMP003", "pr_0", lambda b: b["change_mgmt"].__setitem__("pr_approvals_min", 0)),
        ("COMP003", "direct_push", lambda b: b["change_mgmt"].__setitem__("direct_main_push_blocked", False)),
        ("COMP003", "no_ci", lambda b: b["change_mgmt"].__setitem__("ci_gate_required", False)),
        ("COMP003", "missing_cm", lambda b: b.__setitem__("change_mgmt", {})),
        ("COMP004", "scan_off", lambda b: b["vulnerability_mgmt"].__setitem__("scanner_enabled", False)),
        ("COMP004", "crit_8d", lambda b: b["vulnerability_mgmt"].__setitem__("critical_sla_days", 8)),
        ("COMP004", "high_31d", lambda b: b["vulnerability_mgmt"].__setitem__("high_sla_days", 31)),
        ("COMP004", "crit_0d", lambda b: b["vulnerability_mgmt"].__setitem__("critical_sla_days", 0)),
        ("COMP005", "siem_off", lambda b: b["incident_response"].__setitem__("siem_enabled", False)),
        ("COMP005", "drill_181d", lambda b: b["incident_response"].__setitem__("ir_drill_days_ago", 181)),
        ("COMP005", "drill_neg", lambda b: b["incident_response"].__setitem__("ir_drill_days_ago", -1)),
        ("COMP005", "missing_ir", lambda b: b.__setitem__("incident_response", {})),
        ("COMP006", "no_enc", lambda b: b["availability"].__setitem__("backup_encrypted", False)),
        ("COMP006", "rst_91d", lambda b: b["availability"].__setitem__("restore_drill_days_ago", 91)),
        ("COMP006", "rpo_25h", lambda b: b["availability"].__setitem__("rpo_hours", 25)),
        ("COMP006", "rpo_0h", lambda b: b["availability"].__setitem__("rpo_hours", 0)),
        ("COMP007", "ropa_181", lambda b: b["gdpr_governance"].__setitem__("ropa_updated_days_ago", 181)),
        ("COMP007", "ropa_neg", lambda b: b["gdpr_governance"].__setitem__("ropa_updated_days_ago", -5)),
        ("COMP007", "no_ret", lambda b: b["gdpr_governance"].__setitem__("retention_policy_enforced", False)),
        ("COMP007", "missing_gg", lambda b: b.__setitem__("gdpr_governance", {})),
        ("COMP008", "no_basis", lambda b: b["gdpr_consent"].__setitem__("lawful_basis_documented", False)),
        ("COMP008", "no_ledger", lambda b: b["gdpr_consent"].__setitem__("consent_ledger_enabled", False)),
        ("COMP008", "precheck", lambda b: b["gdpr_consent"].__setitem__("prechecked_boxes", True)),
        ("COMP008", "missing_gc", lambda b: b.__setitem__("gdpr_consent", {})),
        ("COMP009", "sla_31", lambda b: b["gdpr_dsar"].__setitem__("sla_days", 31)),
        ("COMP009", "sla_0", lambda b: b["gdpr_dsar"].__setitem__("sla_days", 0)),
        ("COMP009", "no_cascade", lambda b: b["gdpr_dsar"].__setitem__("cascade_delete_verified", False)),
        ("COMP009", "missing_gd", lambda b: b.__setitem__("gdpr_dsar", {})),
        ("COMP010", "no_dpa", lambda b: b["gdpr_vendors"].__setitem__("all_subprocessors_have_dpa", False)),
        ("COMP010", "notice_13", lambda b: b["gdpr_vendors"].__setitem__("subprocessor_notice_days", 13)),
        ("COMP010", "notice_0", lambda b: b["gdpr_vendors"].__setitem__("subprocessor_notice_days", 0)),
        ("COMP010", "missing_gv", lambda b: b.__setitem__("gdpr_vendors", {})),
        ("COMP011", "enc_aes128", lambda b: b["gdpr_security"].__setitem__("encryption_at_rest", "AES-128")),
        ("COMP011", "tls_12", lambda b: b["gdpr_security"].__setitem__("tls_min_version", "1.2")),
        ("COMP011", "no_pseudo", lambda b: b["gdpr_security"].__setitem__("pii_pseudonymized", False)),
        ("COMP011", "missing_gs", lambda b: b.__setitem__("gdpr_security", {})),
        ("COMP012", "breach_73h", lambda b: b["gdpr_breach"].__setitem__("notify_sla_hours", 73)),
        ("COMP012", "breach_0h", lambda b: b["gdpr_breach"].__setitem__("notify_sla_hours", 0)),
        ("COMP012", "no_dpo", lambda b: b["gdpr_breach"].__setitem__("dpo_contact_configured", False)),
        ("COMP012", "missing_gb", lambda b: b.__setitem__("gdpr_breach", {})),
        ("COMP013", "bad_mech", lambda b: b["gdpr_transfers"].__setitem__("transfer_mechanism", "AD_HOC")),
        ("COMP013", "empty_mech", lambda b: b["gdpr_transfers"].__setitem__("transfer_mechanism", "")),
        ("COMP013", "no_tia", lambda b: b["gdpr_transfers"].__setitem__("tia_completed", False)),
        ("COMP013", "missing_gt", lambda b: b.__setitem__("gdpr_transfers", {})),
        ("COMP014", "no_baa", lambda b: b["hipaa_baa"].__setitem__("all_ephi_vendors_have_baa", False)),
        ("COMP014", "no_reg", lambda b: b["hipaa_baa"].__setitem__("baa_registry_verified", False)),
        ("COMP014", "missing_hb", lambda b: b.__setitem__("hipaa_baa", {})),
        ("COMP014", "none_hb", lambda b: b.__setitem__("hipaa_baa", None)),
        ("COMP015", "no_kms", lambda b: b["hipaa_ephi"].__setitem__("kms_encrypted", False)),
        ("COMP015", "rot_366", lambda b: b["hipaa_ephi"].__setitem__("kms_rotation_days", 366)),
        ("COMP015", "ephi_log", lambda b: b["hipaa_ephi"].__setitem__("ephi_in_logs", True)),
        ("COMP015", "rot_0", lambda b: b["hipaa_ephi"].__setitem__("kms_rotation_days", 0)),
        ("COMP016", "idle_16", lambda b: b["hipaa_access"].__setitem__("idle_logoff_minutes", 16)),
        ("COMP016", "idle_0", lambda b: b["hipaa_access"].__setitem__("idle_logoff_minutes", 0)),
        ("COMP016", "shared_1", lambda b: b["hipaa_access"].__setitem__("shared_accounts_count", 1)),
        ("COMP016", "shared_neg", lambda b: b["hipaa_access"].__setitem__("shared_accounts_count", -1)),
        ("COMP017", "ret_2189", lambda b: b["audit_retention"].__setitem__("retention_days", 2189)),
        ("COMP017", "ret_365", lambda b: b["audit_retention"].__setitem__("retention_days", 365)),
        ("COMP017", "no_worm", lambda b: b["audit_retention"].__setitem__("worm_immutable_storage", False)),
        ("COMP017", "missing_ar", lambda b: b.__setitem__("audit_retention", {})),
        ("COMP018", "hmac_off", lambda b: b["evidence_ledger"].__setitem__("hmac_enabled", False)),
        ("COMP018", "alg_sha1", lambda b: b["evidence_ledger"].__setitem__("algorithm", "SHA1")),
        ("COMP018", "no_redact", lambda b: b["evidence_ledger"].__setitem__("pii_redaction_enforced", False)),
        ("COMP018", "missing_el", lambda b: b.__setitem__("evidence_ledger", {})),
    ]
    for idx, (rid, label, fn) in enumerate(mutations, start=1):
        def _mk_m(r=rid, f=fn):
            def test_fn(self):
                b = copy.deepcopy(hardened_compliance_bundle())
                f(b)
                res = audit_compliance_bundle(b)
                self.assertIn(r, [x.rule_id for x in res])
                sarif = export_sarif_210(res)
                self.assertIn(r, [x["ruleId"] for x in sarif["runs"][0]["results"]])
            return test_fn
        setattr(TestComplianceAsCodeAuditorCore, f"test_mut_{idx:03d}_{rid.lower()}_{label}", _mk_m())

    # 2. 72 Pairwise multi-framework compliance drift combinations
    first_mut = {}
    for rid, _, fn in mutations:
        first_mut.setdefault(rid, fn)
    pairs = []
    for a in range(1, 19):
        for off in (1, 4, 7, 11):
            b_idx = ((a - 1 + off) % 18) + 1
            if a != b_idx:
                pairs.append((f"COMP{a:03d}", f"COMP{b_idx:03d}"))
    for idx, (r1, r2) in enumerate(pairs[:72], start=1):
        def _mk_p(a=r1, b_id=r2):
            def test_fn(self):
                bundle = copy.deepcopy(hardened_compliance_bundle())
                first_mut[a](bundle)
                first_mut[b_id](bundle)
                ids = {x.rule_id for x in audit_compliance_bundle(bundle)}
                self.assertIn(a, ids)
                self.assertIn(b_id, ids)
                self.assertGreaterEqual(len(ids), 2)
            return test_fn
        setattr(TestComplianceAsCodeAuditorCore, f"test_pair_{idx:03d}_{r1.lower()}_{r2.lower()}", _mk_p())

    # 3. 72 Cross-Framework Control Mapping & Evidence Cadence tests
    ctrl_ids = sorted(UNIFIED_CONTROL_MATRIX.keys())
    for idx in range(72):
        cid = ctrl_ids[idx % len(ctrl_ids)]
        fw = ("soc2", "gdpr", "hipaa", "iso27001")[idx % 4]
        def _mk_cm(c=cid, f_name=fw):
            def test_fn(self):
                mapper = CrossFrameworkControlMapper()
                ctrl = mapper.matrix[c]
                self.assertGreater(ctrl.evidence_cadence_days, 0)
                self.assertIn(ctrl, mapper.controls_for_framework(f_name))
            return test_fn
        setattr(TestControlMappingDsarAndBreachEngine, f"test_ctrl_map_{idx+1:02d}_{cid.lower().replace('-','_')}_{fw}", _mk_cm())

    # 4. 80 DSAR Art. 17 Cascade Erasure & SLA Window boundary tests
    for day in range(1, 41):
        def _mk_dsar_ok(d=day):
            def test_fn(self):
                orch = DsarErasureOrchestrator()
                sh = orch.hash_subject_id(f"subj-{d}", "s2027")
                t0 = datetime(2026, 12, 1, 0, 0, tzinfo=timezone.utc)
                orch.open_request(f"T-{d}", sh, t0)
                for st in orch.required_stores:
                    t = orch.record_store_erasure(f"T-{d}", st, t0 + timedelta(days=d))
                expected = "COMPLETED_ON_TIME" if d <= 30 else "COMPLETED_LATE"
                self.assertEqual(t.status, expected)
                ok, _ = orch.evaluate_sla(f"T-{d}", t0 + timedelta(days=d))
                self.assertEqual(ok, d <= 30)
            return test_fn
        setattr(TestControlMappingDsarAndBreachEngine, f"test_dsar_day_{day:02d}", _mk_dsar_ok())

    for idx in range(1, 41):
        def _mk_dsar_partial(k=idx):
            def test_fn(self):
                orch = DsarErasureOrchestrator()
                sh = orch.hash_subject_id(f"partial-{k}", "s2027")
                t0 = datetime(2026, 12, 1, 0, 0, tzinfo=timezone.utc)
                orch.open_request(f"P-{k}", sh, t0)
                partial_count = (k % 3) + 1
                for st in orch.required_stores[:partial_count]:
                    t = orch.record_store_erasure(f"P-{k}", st, t0 + timedelta(days=2))
                self.assertEqual(t.status, "OPEN")
                ok_before, _ = orch.evaluate_sla(f"P-{k}", t0 + timedelta(days=29))
                ok_after, _ = orch.evaluate_sla(f"P-{k}", t0 + timedelta(days=31))
                self.assertTrue(ok_before)
                self.assertFalse(ok_after)
            return test_fn
        setattr(TestControlMappingDsarAndBreachEngine, f"test_dsar_partial_{idx:02d}", _mk_dsar_partial())

    # 5. 60 Breach Notification Timer tests (GDPR 72h + HIPAA 500 threshold)
    for idx in range(1, 61):
        def _mk_br(k=idx):
            def test_fn(self):
                d0 = datetime(2026, 12, 14, 0, 0, tzinfo=timezone.utc)
                hrs = k * 2
                affected = 450 + k * 2
                plan = BreachNotificationTimer.evaluate(d0, d0 + timedelta(hours=hrs), affected)
                self.assertEqual(plan.gdpr_within_72h, hrs <= 72)
                self.assertEqual(plan.hipaa_hhs_immediate_required, affected >= 500)
            return test_fn
        setattr(TestControlMappingDsarAndBreachEngine, f"test_breach_sla_{idx:02d}", _mk_br())

    # 6. 60 PII/ePHI Leakage Firewall tests
    pii_templates = [
        lambda k: f"user_ssn=123-45-{1000+k:04d}",
        lambda k: f"patient_contact=member{k}@healthcorp.org",
        lambda k: f"chart=MRN-{100000+k}",
        lambda k: f"card=4111-2222-3333-{1000+k:04d}",
    ]
    for idx in range(60):
        gen = pii_templates[idx % len(pii_templates)]
        def _mk_pii(k=idx, g=gen):
            def test_fn(self):
                led = ComplianceEvidenceLedger(b"laabe-pii-firewall-key-2027-ok!!")
                dig = hashlib.sha256(f"a-{k}".encode("utf-8")).hexdigest()
                with self.assertRaises(ValueError):
                    led.append_evidence("2026-12-14T16:00:00Z", "UC-LOG-01", "HIPAA", g(k), dig, "PASS", "ci-bot")
            return test_fn
        setattr(TestComplianceEvidenceLedger, f"test_pii_firewall_{idx+1:02d}", _mk_pii())

    # 7. 53 Tamper-Evident Evidence Chain Length & Tamper Position tests (total = 480)
    for idx in range(1, 27):
        def _mk_elen(n=idx):
            def test_fn(self):
                led = ComplianceEvidenceLedger(b"laabe-ev-chain-length-key-2027!!")
                dig = hashlib.sha256(f"ev-{n}".encode("utf-8")).hexdigest()
                for s in range(n):
                    led.append_evidence(f"2026-12-14T16:00:{s%60:02d}Z", f"UC-C-{s:02d}", "SOC2", f"snap_{s}.json", dig, "PASS", "ci-bot")
                ok, msg = led.verify_chain()
                self.assertTrue(ok, msg)
                self.assertEqual(msg, f"VERIFIED:{n}")
            return test_fn
        setattr(TestComplianceEvidenceLedger, f"test_evidence_chain_len_{idx:02d}", _mk_elen())

    for idx in range(27):
        def _mk_etamp(pos=idx):
            def test_fn(self):
                led = ComplianceEvidenceLedger(b"laabe-ev-chain-tamper-key-2027!!")
                dig = hashlib.sha256(b"fixed-evidence-blob").hexdigest()
                for s in range(27):
                    led.append_evidence(f"2026-12-14T16:02:{s%60:02d}Z", f"UC-C-{s:02d}", "GDPR", f"snap_{s}.json", dig, "PASS", "ci-bot")
                led._records[pos].status = "FAIL"
                ok, msg = led.verify_chain()
                self.assertFalse(ok)
                self.assertIn(f"seq={pos + 1}", msg)
            return test_fn
        setattr(TestComplianceEvidenceLedger, f"test_evidence_tamper_pos_{idx:02d}", _mk_etamp())


_attach_matrix_tests()

if __name__ == "__main__":
    unittest.main()
