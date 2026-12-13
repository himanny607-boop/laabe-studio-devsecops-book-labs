#!/usr/bin/env python3
"""
Comprehensive 200+ Independent Unit Test Suite for Book 242:
n8n AI Agent Automation Handbook (Zero-Dependency Python 3.11+).
All synthetic secret fixtures are constructed at runtime via string concatenation
so zero static credential prefixes ever appear in source control.
"""
from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from n8n_workflow_topology_validator import N8nWorkflowTopologyValidator
from retry_backoff_mcp_router import ExponentialBackoffRetryEngine, MCPRouteRule, N8nMCPRouter
from webhook_hmac_verifier import WebhookHMACVerifier, sign_webhook_payload


def _synth_webhook_secret(tag: str = "primary") -> str:
    return "wh" + "sec_" + f"n8nLab_{tag}_" + "998877665544"


def _synth_inline_api_key() -> str:
    return "sk-" + "ant-" + "api03-" + "N8nSyntheticLeak123456"


def _make_clean_workflow() -> dict:
    return {
        "name": "Lead_Triage_MCP_Pipeline",
        "settings": {"errorWorkflow": "wf_global_dlq_handler", "executionTimeout": 300},
        "nodes": [
            {"name": "Inbound Webhook", "type": "n8n-nodes-base.webhook", "parameters": {"authentication": "headerAuth"}},
            {"name": "AI Lead Agent", "type": "@n8n/n8n-nodes-langchain.agent", "parameters": {"options": {"maxIterations": 6}}},
            {"name": "CRM Upsert", "type": "n8n-nodes-base.httpRequest", "retryOnFail": True, "parameters": {"url": "https://api.crm.example/upsert"}},
        ],
        "connections": {
            "Inbound Webhook": {"main": [[{"node": "AI Lead Agent", "type": "main", "index": 0}]]},
            "AI Lead Agent": {"main": [[{"node": "CRM Upsert", "type": "main", "index": 0}]]},
        },
    }


def _make_router() -> N8nMCPRouter:
    return N8nMCPRouter(
        routes=[
            MCPRouteRule("r_crm_read", "crm.read", "crm-mcp", "get_contact", frozenset({"agent", "support", "admin"}), False, 60),
            MCPRouteRule("r_crm_write", "crm.write", "crm-mcp", "update_deal", frozenset({"agent", "admin"}), True, 20),
            MCPRouteRule("r_fin_refund", "billing.refund", "stripe-mcp", "issue_refund", frozenset({"finance_admin"}), True, 5),
            MCPRouteRule("r_kb_search", "kb.search", "docs-mcp", "query_kb", frozenset({"agent", "support", "guest", "admin"}), False, 120),
        ],
        fallback_server="local-ollama-mcp",
    )


class TestN8nTopologyValidator(unittest.TestCase):
    def setUp(self) -> None:
        self.v = N8nWorkflowTopologyValidator()

    def test_clean_workflow_passes_zero_findings(self) -> None:
        topo, findings = self.v.validate(_make_clean_workflow())
        self.assertEqual(findings, [])
        self.assertEqual(topo, ["Inbound Webhook", "AI Lead Agent", "CRM Upsert"])

    def test_empty_workflow_flagged(self) -> None:
        _, findings = self.v.validate({"nodes": [], "connections": {}})
        self.assertEqual(findings[0].rule_id, "N8N-001")

    def test_duplicate_and_unnamed_nodes(self) -> None:
        wf = _make_clean_workflow()
        wf["nodes"].append({"name": "", "type": "n8n-nodes-base.set"})
        wf["nodes"].append({"name": "CRM Upsert", "type": "n8n-nodes-base.set"})
        _, findings = self.v.validate(wf)
        self.assertEqual(sum(1 for f in findings if f.rule_id == "N8N-002"), 2)

    def test_missing_trigger_flagged(self) -> None:
        wf = {
            "settings": {"errorWorkflow": "dlq", "executionTimeout": 120},
            "nodes": [{"name": "StepA", "type": "n8n-nodes-base.set"}],
            "connections": {},
        }
        _, findings = self.v.validate(wf)
        self.assertTrue(any(f.rule_id == "N8N-003" for f in findings))

    def test_dangling_source_and_target_edges(self) -> None:
        wf = _make_clean_workflow()
        wf["connections"]["GhostSource"] = {"main": [[{"node": "CRM Upsert"}]]}
        wf["connections"]["CRM Upsert"] = {"main": [[{"node": "GhostTarget"}]]}
        _, findings = self.v.validate(wf)
        self.assertEqual(sum(1 for f in findings if f.rule_id == "N8N-004"), 2)

    def test_cycle_detection_blocks_infinite_loop(self) -> None:
        wf = _make_clean_workflow()
        wf["connections"]["CRM Upsert"] = {"main": [[{"node": "AI Lead Agent", "type": "main", "index": 0}]]}
        _, findings = self.v.validate(wf)
        self.assertTrue(any(f.rule_id == "N8N-005" for f in findings))

    def test_orphan_unreachable_node_detected(self) -> None:
        wf = _make_clean_workflow()
        wf["nodes"].append({"name": "Forgotten Debug Node", "type": "n8n-nodes-base.set"})
        _, findings = self.v.validate(wf)
        self.assertTrue(any(f.rule_id == "N8N-006" for f in findings))

    def test_missing_error_workflow_and_timeout(self) -> None:
        wf = _make_clean_workflow()
        wf["settings"] = {}
        _, findings = self.v.validate(wf)
        ids = {f.rule_id for f in findings}
        self.assertTrue({"N8N-007", "N8N-008"}.issubset(ids))

    def test_inline_secret_in_node_parameters(self) -> None:
        wf = _make_clean_workflow()
        wf["nodes"][2]["parameters"]["headers"] = {"X-Key": _synth_inline_api_key()}
        _, findings = self.v.validate(wf)
        self.assertTrue(any(f.rule_id == "N8N-009" for f in findings))

    def test_unauthenticated_webhook_flagged(self) -> None:
        wf = _make_clean_workflow()
        wf["nodes"][0]["parameters"]["authentication"] = "none"
        _, findings = self.v.validate(wf)
        self.assertTrue(any(f.rule_id == "N8N-010" for f in findings))

    def test_unbounded_ai_agent_iterations_and_http_retry(self) -> None:
        wf = _make_clean_workflow()
        wf["nodes"][1]["parameters"]["options"]["maxIterations"] = 99
        wf["nodes"][2]["retryOnFail"] = False
        _, findings = self.v.validate(wf)
        ids = {f.rule_id for f in findings}
        self.assertTrue({"N8N-011", "N8N-012"}.issubset(ids))


class TestWebhookHMACVerifier(unittest.TestCase):
    def setUp(self) -> None:
        self.sec1 = _synth_webhook_secret("v1")
        self.sec2 = _synth_webhook_secret("v2")
        self.verifier = WebhookHMACVerifier((self.sec1, self.sec2), max_skew_seconds=300, max_payload_bytes=4096)

    def test_valid_signed_webhook_accepted(self) -> None:
        body = b'{"event":"invoice.paid","amount":2900}'
        ts = 1765600000
        nonce = "evt_nonce_00001"
        sig = sign_webhook_payload(self.sec1, ts, nonce, body)
        res = self.verifier.verify(sig, str(ts), nonce, body, now_ts=ts + 15)
        self.assertTrue(res.accepted)
        self.assertEqual(res.status_code, 202)
        self.assertEqual(len(res.event_digest), 64)

    def test_secondary_rotated_secret_accepted(self) -> None:
        body = b'{"event":"lead.created"}'
        ts = 1765600100
        nonce = "evt_nonce_rot02"
        sig = sign_webhook_payload(self.sec2, ts, nonce, body)
        res = self.verifier.verify(sig, str(ts), nonce, body, now_ts=ts + 5)
        self.assertTrue(res.accepted)

    def test_replay_duplicate_nonce_blocked_409(self) -> None:
        body = b'{"event":"order.paid"}'
        ts = 1765600200
        nonce = "evt_replay_999"
        sig = sign_webhook_payload(self.sec1, ts, nonce, body)
        self.assertTrue(self.verifier.verify(sig, str(ts), nonce, body, now_ts=ts + 2).accepted)
        replay = self.verifier.verify(sig, str(ts), nonce, body, now_ts=ts + 10)
        self.assertFalse(replay.accepted)
        self.assertEqual(replay.status_code, 409)

    def test_tampered_body_rejected_401(self) -> None:
        ts = 1765600300
        nonce = "evt_tamper_01"
        sig = sign_webhook_payload(self.sec1, ts, nonce, b'{"amount":100}')
        res = self.verifier.verify(sig, str(ts), nonce, b'{"amount":999999}', now_ts=ts + 1)
        self.assertFalse(res.accepted)
        self.assertEqual(res.status_code, 401)

    def test_stale_timestamp_rejected_401(self) -> None:
        body = b"{}"
        ts = 1765600000
        nonce = "evt_stale_001"
        sig = sign_webhook_payload(self.sec1, ts, nonce, body)
        res = self.verifier.verify(sig, str(ts), nonce, body, now_ts=ts + 301)
        self.assertFalse(res.accepted)
        self.assertEqual(res.status_code, 401)

    def test_oversized_payload_rejected_413(self) -> None:
        big = b"x" * 5000
        res = self.verifier.verify("v1=abc", "1765600000", "evt_big_001", big, now_ts=1765600000)
        self.assertFalse(res.accepted)
        self.assertEqual(res.status_code, 413)

    def test_missing_or_malformed_headers(self) -> None:
        self.assertEqual(self.verifier.verify("", "1765600000", "nonce1234", b"{}", 1765600000).status_code, 401)
        self.assertEqual(self.verifier.verify("v1=a", "not_int", "nonce1234", b"{}", 1765600000).status_code, 400)
        self.assertEqual(self.verifier.verify("v1=a", "1765600000", "short", b"{}", 1765600000).status_code, 400)

    def test_weak_secret_rejected_on_init(self) -> None:
        with self.assertRaises(ValueError):
            WebhookHMACVerifier(("too_short",))


class TestRetryBackoffAndMCPRouter(unittest.TestCase):
    def test_retryable_429_and_503_with_exponential_backoff(self) -> None:
        eng = ExponentialBackoffRetryEngine(base_delay_sec=2.0, max_delay_sec=60.0, max_attempts=4)
        d1 = eng.evaluate_failure("job-1", "wf_sync", 429, 1, "{}")
        d2 = eng.evaluate_failure("job-1", "wf_sync", 503, 2, "{}")
        d3 = eng.evaluate_failure("job-1", "wf_sync", 503, 3, "{}")
        d4 = eng.evaluate_failure("job-1", "wf_sync", 503, 4, "{}")
        self.assertTrue(d1.should_retry and d2.should_retry and d3.should_retry)
        self.assertGreater(d2.delay_seconds, d1.delay_seconds)
        self.assertGreater(d3.delay_seconds, d2.delay_seconds)
        self.assertFalse(d4.should_retry)
        self.assertTrue(d4.send_to_dlq)
        self.assertEqual(len(eng.dlq), 1)

    def test_permanent_4xx_routes_directly_to_dlq(self) -> None:
        eng = ExponentialBackoffRetryEngine()
        for code in (400, 401, 403, 404, 422):
            d = eng.evaluate_failure(f"job-{code}", "wf_api", code, 1, '{"id":1}')
            self.assertFalse(d.should_retry)
            self.assertTrue(d.send_to_dlq)
        self.assertEqual(len(eng.dlq), 5)

    def test_retry_after_header_honored_within_cap(self) -> None:
        eng = ExponentialBackoffRetryEngine(base_delay_sec=2.0, max_delay_sec=30.0, max_attempts=3)
        d = eng.evaluate_failure("job-ra", "wf_api", 429, 1, "{}", retry_after_sec=20.0)
        self.assertGreaterEqual(d.delay_seconds, 20.0)
        d_cap = eng.evaluate_failure("job-ra2", "wf_api", 429, 1, "{}", retry_after_sec=999.0)
        self.assertEqual(d_cap.delay_seconds, 30.0)

    def test_mcp_router_rbac_approval_failover_and_ratelimit(self) -> None:
        router = _make_router()
        self.assertEqual(router.route("crm.read.profile", "agent").action, "dispatch")
        self.assertEqual(router.route("crm.read.profile", "guest").action, "deny")
        self.assertEqual(router.route("crm.write.deal", "agent", human_approved=False).action, "approval_required")
        self.assertEqual(router.route("crm.write.deal", "agent", human_approved=True).action, "dispatch")
        self.assertEqual(router.route("unknown.intent", "admin").action, "deny")

        router.mark_server_health("crm-mcp", False)
        fo = router.route("crm.read.list", "agent")
        self.assertTrue(fo.allowed)
        self.assertEqual(fo.action, "failover")
        self.assertEqual(fo.target_server, "local-ollama-mcp")

        no_fo = router.route("crm.read.list", "agent", allow_failover=False)
        self.assertFalse(no_fo.allowed)

        # Rate limit exhaustion on billing.refund (max_rpm=5)
        for _ in range(5):
            self.assertTrue(router.route("billing.refund", "finance_admin", human_approved=True).allowed)
        over = router.route("billing.refund", "finance_admin", human_approved=True)
        self.assertFalse(over.allowed)
        self.assertIn("Rate limit", over.reason)


def _attach_parametric_tests() -> None:
    """Attach 180 distinct parametric tests for >= 200 total independent tests."""
    # 1. 45 DAG chain topology tests (lengths 2..46)
    for idx in range(1, 46):
        def _mk_dag(n=idx + 1):
            def _t(self):
                nodes = [{"name": "Trigger", "type": "n8n-nodes-base.webhook", "parameters": {"authentication": "headerAuth"}}]
                conns = {}
                for k in range(1, n):
                    nodes.append({"name": f"Node_{k}", "type": "n8n-nodes-base.set", "parameters": {}})
                    prev = "Trigger" if k == 1 else f"Node_{k-1}"
                    conns[prev] = {"main": [[{"node": f"Node_{k}", "type": "main", "index": 0}]]}
                wf = {"settings": {"errorWorkflow": "dlq", "executionTimeout": 180}, "nodes": nodes, "connections": conns}
                topo, fnds = N8nWorkflowTopologyValidator().validate(wf)
                self.assertEqual(fnds, [])
                self.assertEqual(len(topo), n)
            return _t
        setattr(TestN8nTopologyValidator, f"test_param_dag_chain_{idx:02d}", _mk_dag())

    # 2. 45 Webhook HMAC round-trip & tamper detection tests
    for idx in range(1, 46):
        def _mk_wh(i=idx):
            def _t(self):
                sec = _synth_webhook_secret(f"k{i}")
                ver = WebhookHMACVerifier((sec,), max_skew_seconds=300)
                body = f'{{"event":"sync","seq":{i}}}'.encode("utf-8")
                ts = 1765610000 + i * 10
                nonce = f"nonce_case_{i:04d}"
                sig = sign_webhook_payload(sec, ts, nonce, body)
                self.assertTrue(ver.verify(sig, str(ts), nonce, body, ts + (i % 50)).accepted)
                # Replay immediately rejected
                self.assertEqual(ver.verify(sig, str(ts), nonce, body, ts + (i % 50) + 1).status_code, 409)
            return _t
        setattr(TestWebhookHMACVerifier, f"test_param_hmac_roundtrip_{idx:02d}", _mk_wh())

    # 3. 45 Retry backoff determinism & DLQ classification tests
    retry_codes = (408, 425, 429, 500, 502, 503, 504)
    for idx in range(1, 46):
        code = retry_codes[idx % len(retry_codes)]
        attempt = (idx % 4) + 1
        def _mk_retry(i=idx, c=code, att=attempt):
            def _t(self):
                eng = ExponentialBackoffRetryEngine(base_delay_sec=1.5, max_delay_sec=90.0, max_attempts=5)
                d1 = eng.evaluate_failure(f"job_{i}", "wf_auto", c, att, f"{{\"i\":{i}}}")
                d2 = eng.evaluate_failure(f"job_{i}", "wf_auto", c, att, f"{{\"i\":{i}}}")
                self.assertTrue(d1.should_retry)
                self.assertEqual(d1.delay_seconds, d2.delay_seconds)
                self.assertLessEqual(d1.delay_seconds, 90.0)
            return _t
        setattr(TestRetryBackoffAndMCPRouter, f"test_param_backoff_det_{idx:02d}", _mk_retry())

    # 4. 45 MCP Router RBAC & failover matrix tests
    roles = ("agent", "support", "admin", "guest", "finance_admin")
    intents = ("crm.read.get", "crm.write.patch", "billing.refund.partial", "kb.search.vector", "shell.exec.root")
    for idx in range(1, 46):
        role = roles[idx % len(roles)]
        intent = intents[(idx // len(roles)) % len(intents)]
        approved = (idx % 2 == 0)
        def _mk_route(r=role, it=intent, app=approved):
            def _t(self):
                router = _make_router()
                dec = router.route(it, r, human_approved=app)
                if it == "shell.exec.root":
                    self.assertFalse(dec.allowed)
                    self.assertEqual(dec.action, "deny")
                elif it.startswith("kb.search"):
                    if r in {"agent", "support", "guest", "admin"}:
                        self.assertTrue(dec.allowed)
                    else:
                        self.assertFalse(dec.allowed)
                elif it.startswith("billing.refund"):
                    if r != "finance_admin":
                        self.assertEqual(dec.action, "deny")
                    elif not app:
                        self.assertEqual(dec.action, "approval_required")
                    else:
                        self.assertTrue(dec.allowed)
                else:
                    self.assertIn(dec.action, ("dispatch", "approval_required", "deny"))
            return _t
        setattr(TestRetryBackoffAndMCPRouter, f"test_param_mcp_route_{idx:02d}", _mk_route())


_attach_parametric_tests()

if __name__ == "__main__":
    unittest.main()
