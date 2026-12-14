#!/usr/bin/env python3
"""630 offline Python 3.11+ unittest cases for Book 408 Zero-Trust AI Agent Sandboxes."""
from __future__ import annotations

import itertools
import unittest
from copy import deepcopy

from agent_sandbox_attestation_ledger_and_gate import (
    DRIFT_MUTATIONS,
    AgentSandboxAttestationLedger,
    AgentSandboxDriftMonitor,
    AgentSandboxReleaseGate,
    AgentSandboxSecurityError,
    build_healthy_telemetry,
    contains_sensitive_sandbox_secret,
)
from agent_sandbox_ssrf_tool_engine import (
    CredentialLeakRedactionGuard,
    SsrfEgressUrlValidator,
    ToolCallCapabilityPolicyEngine,
)
from agent_sandbox_zerotrust_policy_auditor import (
    RULE_CATALOG,
    RULE_MUTATIONS,
    audit_sandbox_policy,
    build_hardened_sandbox_policy,
    clone_and_mutate,
    export_sandbox_sarif,
)


class TestAgentSandboxPolicyAndSarif(unittest.TestCase):
    def test_hardened_policy_passes_with_100_score(self) -> None:
        res = audit_sandbox_policy(build_hardened_sandbox_policy())
        self.assertTrue(res["passed"])
        self.assertEqual(res["score"], 100)
        self.assertEqual(res["failed_rule_ids"], [])

    def test_sarif_export_valid_structure(self) -> None:
        p = clone_and_mutate("AGSB001")
        sarif = export_sandbox_sarif(p)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 18)
        self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "AGSB001")


for _rid, _sev, _, _ in RULE_CATALOG:
    def _mk_single(rid: str = _rid, sev: str = _sev):
        def _t(self: unittest.TestCase) -> None:
            res = audit_sandbox_policy(clone_and_mutate(rid))
            self.assertIn(rid, res["failed_rule_ids"])
            if sev == "error":
                self.assertFalse(res["passed"])
            else:
                self.assertTrue(res["passed"])
                self.assertLess(res["score"], 100)
        return _t
    setattr(TestAgentSandboxPolicyAndSarif, f"test_single_rule_{_rid}", _mk_single())


for _r1, _r2 in itertools.combinations([r[0] for r in RULE_CATALOG], 2):
    def _mk_pair(r1: str = _r1, r2: str = _r2):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_sandbox_policy()
            RULE_MUTATIONS[r1](p)
            RULE_MUTATIONS[r2](p)
            res = audit_sandbox_policy(p)
            self.assertIn(r1, res["failed_rule_ids"])
            self.assertIn(r2, res["failed_rule_ids"])
        return _t
    setattr(TestAgentSandboxPolicyAndSarif, f"test_pair_{_r1}_{_r2}", _mk_pair())


class TestSsrfToolAndRedactionEngines(unittest.TestCase):
    def test_ssrf_blocks_imds_and_private_ips(self) -> None:
        v = SsrfEgressUrlValidator()
        imds = v.validate("https://169.254.169.254/latest/meta-data", "169.254.169.254", {"api.github.com"})
        rebinding = v.validate("https://api.github.com/repos", "10.0.0.5", {"api.github.com"})
        ok = v.validate("https://api.github.com/repos", "140.82.114.6", {"api.github.com"})
        self.assertFalse(imds["allowed"])
        self.assertFalse(rebinding["allowed"])
        self.assertTrue(ok["allowed"])

    def test_ssrf_invalid_ip_raises(self) -> None:
        with self.assertRaises(ValueError):
            SsrfEgressUrlValidator().validate("https://api.github.com", "not-an-ip", {"api.github.com"})

    def test_tool_capability_blocks_tainted_high_risk(self) -> None:
        eng = ToolCallCapabilityPolicyEngine()
        denied = eng.evaluate_call("shell_exec", 1, 10, True, False, {"shell_exec", "read_doc"})
        allowed = eng.evaluate_call("read_doc", 1, 10, True, False, {"shell_exec", "read_doc"})
        self.assertFalse(denied["permitted"])
        self.assertTrue(allowed["permitted"])

    def test_credential_redaction_sanitizes_tokens(self) -> None:
        guard = CredentialLeakRedactionGuard()
        rep = guard.inspect_and_redact("Found token AKIAIOSFODNN7EXAMPLE in logs")
        self.assertFalse(rep["clean"])
        self.assertEqual(rep["redactions_count"], 1)
        self.assertIn("[REDACTED_CREDENTIAL]", rep["sanitized_text"])


for _bad_url, _bad_ip in (
    ("http://api.github.com/v1", "140.82.114.6"),
    ("https://169.254.169.254/latest", "169.254.169.254"),
    ("https://metadata.google.internal/", "169.254.169.254"),
    ("https://localhost/admin", "127.0.0.1"),
    ("https://api.github.com/rebinding", "192.168.1.10"),
):
    for _tool in ("shell_exec", "db_write", "cloud_iam_modify"):
        def _mk_ssrf_tool(u: str = _bad_url, ip: str = _bad_ip, tool: str = _tool):
            def _t(self: unittest.TestCase) -> None:
                res = SsrfEgressUrlValidator().validate(u, ip, {"api.github.com"})
                self.assertFalse(res["allowed"])
                tc = ToolCallCapabilityPolicyEngine().evaluate_call(tool, 0, 10, True, False, {tool})
                self.assertFalse(tc["permitted"])
            return _t
        safe_u = _bad_url.replace(":", "_").replace("/", "_").replace(".", "_")
        setattr(TestSsrfToolAndRedactionEngines, f"test_guard_{safe_u}_{_tool}", _mk_ssrf_tool())


class TestSandboxLedgerDriftAndGate(unittest.TestCase):
    def setUp(self) -> None:
        self.healthy_tel = build_healthy_telemetry()

    def test_ledger_chain_and_tamper_detection(self) -> None:
        ledger = AgentSandboxAttestationLedger("super-secret-agent-sandbox-hmac-2027")
        ledger.append("broker", "egress_check", {"host": "api.github.com", "allowed": True})
        ledger.append("guard", "tool_call", {"tool": "read_doc", "approved": True})
        self.assertTrue(ledger.verify_chain())
        ledger._entries[0]["payload"]["allowed"] = False
        self.assertFalse(ledger.verify_chain())

    def test_ledger_blocks_secrets(self) -> None:
        ledger = AgentSandboxAttestationLedger("super-secret-agent-sandbox-hmac-2027")
        with self.assertRaises(AgentSandboxSecurityError):
            ledger.append("broker", "bad", {"key": "AKIAIOSFODNN7EXAMPLE"})
        self.assertTrue(contains_sensitive_sandbox_secret("ghp_abcdef1234567890"))

    def test_healthy_gate_approves(self) -> None:
        res = AgentSandboxReleaseGate().evaluate(build_hardened_sandbox_policy(), self.healthy_tel, 96.0)
        self.assertTrue(res["approved"])
        self.assertEqual(res["blocking_reasons"], [])

    def test_low_guard_score_blocks_gate(self) -> None:
        res = AgentSandboxReleaseGate().evaluate(build_hardened_sandbox_policy(), self.healthy_tel, 60.0)
        self.assertFalse(res["approved"])
        self.assertIn("GUARD_SCORE_BELOW_80", res["blocking_reasons"])


for _s in DRIFT_MUTATIONS:
    def _mk_drift(sig: str = _s):
        def _t(self: unittest.TestCase) -> None:
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sig](tel)
            rep = AgentSandboxDriftMonitor().evaluate(tel)
            self.assertFalse(rep["healthy"])
            self.assertIn(sig, rep["breached_signals"])
        return _t
    setattr(TestSandboxLedgerDriftAndGate, f"test_single_drift_{_s}", _mk_drift())


ERROR_RULES = [r[0] for r in RULE_CATALOG if r[1] == "error"]
DRIFT_PAIRS = list(itertools.combinations(sorted(DRIFT_MUTATIONS.keys()), 2))
# Base tests: 2 + 18 + 153 + 4 + 15 + 4 + 7 = 203; add 427 stress -> exact 630 tests!
STRESS_COMBOS = list(itertools.islice(itertools.product(ERROR_RULES, ["shell_exec", "db_write"], DRIFT_PAIRS), 427))
for _idx, (_rid, _tool, (_sa, _sb)) in enumerate(STRESS_COMBOS, start=1):
    def _mk_stress(rid: str = _rid, tool: str = _tool, sa: str = _sa, sb: str = _sb):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_sandbox_policy()
            RULE_MUTATIONS[rid](p)
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sa](tel)
            DRIFT_MUTATIONS[sb](tel)
            tc = ToolCallCapabilityPolicyEngine().evaluate_call(tool, 0, 10, True, False, {tool})
            score = 95.0 if not tc["permitted"] else 50.0
            gate = AgentSandboxReleaseGate().evaluate(p, tel, score)
            self.assertFalse(gate["approved"])
            self.assertIn(rid, gate["blocking_reasons"])
            self.assertIn(f"DRIFT:{sa}", gate["blocking_reasons"])
            self.assertIn(f"DRIFT:{sb}", gate["blocking_reasons"])
        return _t
    setattr(TestSandboxLedgerDriftAndGate, f"test_stress_{_idx:03d}_{_rid}_{_tool}", _mk_stress())


if __name__ == "__main__":
    unittest.main()
