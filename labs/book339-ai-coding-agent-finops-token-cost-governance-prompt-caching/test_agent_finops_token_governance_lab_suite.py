#!/usr/bin/env python3
"""
Book 339 Companion Lab (Lab #122) -- 480-Test Offline Verification Suite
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
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agent_finops_governance_auditor import (
    RULES_CATALOG,
    audit_agent_finops_bundle,
    export_sarif_210,
    hardened_reference_bundle,
    main as auditor_main,
    vulnerable_reference_bundle,
)
from token_cost_and_prompt_cache_engine import (
    DEFAULT_PRICING_CATALOG,
    PromptCacheSimulator,
    PromptPrefixFingerprint,
    TieredModelRouter,
    TurnUsage,
)
from budget_circuit_breaker_and_finops_ledger import (
    AgentBudgetCircuitBreaker,
    CircuitBreakerPolicy,
    FinOpsChargebackLedger,
)


class TestAgentFinOpsAuditorCore(unittest.TestCase):
    def test_hardened_bundle_zero_findings(self) -> None:
        findings = audit_agent_finops_bundle(hardened_reference_bundle())
        self.assertEqual(findings, [])

    def test_vulnerable_bundle_triggers_all_18_rules(self) -> None:
        findings = audit_agent_finops_bundle(vulnerable_reference_bundle())
        triggered = {f.rule_id for f in findings}
        self.assertEqual(triggered, set(RULES_CATALOG.keys()))

    def test_non_dict_bundle_fails_closed(self) -> None:
        findings = audit_agent_finops_bundle(["invalid"])  # type: ignore[arg-type]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "AFIN001")

    def test_sarif_210_structure_and_fingerprints(self) -> None:
        findings = audit_agent_finops_bundle(vulnerable_reference_bundle())
        sarif = export_sarif_210(findings, target_uri="vuln.json")
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"]), 1)
        run = sarif["runs"][0]
        self.assertEqual(len(run["tool"]["driver"]["rules"]), 18)
        self.assertEqual(len(run["results"]), 18)
        for res in run["results"]:
            self.assertIn("primaryLocationLineHash", res["partialFingerprints"])
            self.assertEqual(len(res["partialFingerprints"]["primaryLocationLineHash"]), 32)

    def test_cli_list_rules_and_audit_sarif(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = auditor_main(["--list-rules"])
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertEqual(len(parsed), 18)

        with tempfile.TemporaryDirectory() as td:
            hp = Path(td) / "hardened.json"
            vp = Path(td) / "vuln.json"
            hp.write_text(json.dumps(hardened_reference_bundle()), encoding="utf-8")
            vp.write_text(json.dumps(vulnerable_reference_bundle()), encoding="utf-8")

            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc_h = auditor_main(["--audit", str(hp), "--format", "json"])
            self.assertEqual(rc_h, 0)
            self.assertEqual(json.loads(buf2.getvalue())["finding_count"], 0)

            buf3 = io.StringIO()
            with redirect_stdout(buf3):
                rc_v = auditor_main(["--audit", str(vp), "--format", "sarif"])
            self.assertEqual(rc_v, 1)
            self.assertEqual(json.loads(buf3.getvalue())["version"], "2.1.0")


class TestPromptCacheAndRoutingEngine(unittest.TestCase):
    def test_prefix_stability_clean_vs_busters(self) -> None:
        fp = PromptPrefixFingerprint(min_cacheable_tokens=1024)
        clean_prefix = ("Deterministic repo architecture guideline and style specification. " * 90).strip()
        rep = fp.analyze(clean_prefix)
        self.assertTrue(rep.stable)
        self.assertTrue(rep.cache_eligible)
        self.assertEqual(rep.busters_found, ())
        self.assertEqual(len(rep.prefix_sha256), 64)

        dirty = clean_prefix + " generated at 2026-12-14T16:00:00Z uuid 550e8400-e29b-41d4-a716-446655440000"
        rep2 = fp.analyze(dirty)
        self.assertFalse(rep2.stable)
        self.assertFalse(rep2.cache_eligible)
        self.assertIn("iso_timestamp", rep2.busters_found)
        self.assertIn("uuid_v4", rep2.busters_found)

    def test_cache_simulator_savings_and_breakeven(self) -> None:
        sim = PromptCacheSimulator()
        turns = [TurnUsage(static_prefix_tokens=20000, dynamic_input_tokens=1200, output_tokens=800, cache_warm=True) for _ in range(12)]
        res = sim.simulate_session("standard", turns)
        self.assertEqual(res.turns, 12)
        self.assertLess(res.cached_usd, res.baseline_usd)
        self.assertGreater(res.savings_pct, 50.0)
        self.assertAlmostEqual(res.cache_hit_ratio, 11 / 12, places=3)
        self.assertEqual(res.break_even_turns, 2)

    def test_router_downgrades_under_tight_budget(self) -> None:
        router = TieredModelRouter()
        tier1, r1 = router.select_tier("security_architecture", 40000, remaining_budget_usd=2.0)
        self.assertEqual(tier1, "frontier")
        self.assertEqual(r1, "primary_route")

        tier2, r2 = router.select_tier("security_architecture", 40000, remaining_budget_usd=0.20)
        self.assertEqual(tier2, "standard")
        self.assertIn("budget_downgrade", r2)

        tier3, r3 = router.select_tier("security_architecture", 40000, remaining_budget_usd=0.02)
        self.assertEqual(tier3, "mini")
        self.assertIn("budget_downgrade", r3)

    def test_invalid_inputs_rejected(self) -> None:
        sim = PromptCacheSimulator()
        with self.assertRaises(KeyError):
            sim.compute_turn_cost("unknown", 1000, 100, 100)
        with self.assertRaises(ValueError):
            sim.compute_turn_cost("mini", -1, 100, 100)
        with self.assertRaises(ValueError):
            sim.compute_turn_cost("mini", 100, 100, 100, cache_mode="bogus")
        with self.assertRaises(ValueError):
            sim.simulate_session("mini", [])


class TestBudgetBreakerAndChargebackLedger(unittest.TestCase):
    def test_breaker_transitions_closed_warn_open(self) -> None:
        cb = AgentBudgetCircuitBreaker(CircuitBreakerPolicy(max_session_usd=1.0, warning_ratio=0.80), "sess-001")
        d1 = cb.record_turn(0.50, 20000)
        self.assertEqual(d1.state, "CLOSED")
        self.assertTrue(d1.allowed)
        d2 = cb.record_turn(0.35, 10000)
        self.assertEqual(d2.state, "WARN")
        self.assertTrue(d2.allowed)
        d3 = cb.record_turn(0.20, 5000)
        self.assertEqual(d3.state, "OPEN")
        self.assertFalse(d3.allowed)
        self.assertEqual(d3.reason, "session_usd_cap_exceeded")

    def test_breaker_subagent_budget_inheritance(self) -> None:
        parent = AgentBudgetCircuitBreaker(CircuitBreakerPolicy(max_session_usd=4.0, max_concurrent_subagents=2), "root")
        c1 = parent.spawn_subagent(0.25)
        self.assertLessEqual(c1.policy.max_session_usd, 1.0)
        c2 = parent.spawn_subagent(0.25)
        with self.assertRaises(RuntimeError):
            parent.spawn_subagent(0.25)
        parent.state = "CLOSED"
        dec = parent.release_subagent(0.30, 12000)
        self.assertTrue(dec.allowed)
        self.assertEqual(parent.active_subagents, 1)

    def test_ledger_rejects_secret_leak_and_bad_digest(self) -> None:
        led = FinOpsChargebackLedger(b"laabe-finops-hmac-key-2027-secure")
        good_h = hashlib.sha256(b"prompt").hexdigest()
        with self.assertRaises(ValueError):
            led.append("2026-12-14T16:00:00Z", "sk-live-secret1234567890", "t1", "team1", "r/a", "CC1", "mini", good_h, 0.1, 1000, 0.8)
        with self.assertRaises(ValueError):
            led.append("2026-12-14T16:00:00Z", "s1", "t1", "team1", "r/a", "CC1", "mini", "not-a-sha256", 0.1, 1000, 0.8)
        led.append("2026-12-14T16:00:00Z", "s1", "t1", "team1", "r/a", "CC-100", "standard", good_h, 0.42, 18000, 0.85)
        ok, msg = led.verify_chain()
        self.assertTrue(ok, msg)
        self.assertEqual(led.rollup_by_cost_center(), {"CC-100": 0.42})


def _attach_matrix_tests() -> None:
    # 1. 72 single-rule positive/negative mutations across AFIN001..AFIN018 (4 variants x 18 rules)
    mutations = [
        ("AFIN001", "usd_high", lambda b: b["session_limits"].__setitem__("max_session_usd", 12.0)),
        ("AFIN001", "usd_zero", lambda b: b["session_limits"].__setitem__("max_session_usd", 0.0)),
        ("AFIN001", "tok_high", lambda b: b["session_limits"].__setitem__("max_session_tokens", 900000)),
        ("AFIN001", "tok_neg", lambda b: b["session_limits"].__setitem__("max_session_tokens", -5)),
        ("AFIN002", "no_hard_stop", lambda b: b["budgets"].__setitem__("hard_stop_enabled", False)),
        ("AFIN002", "daily_high", lambda b: b["budgets"].__setitem__("daily_usd_cap", 500.0)),
        ("AFIN002", "monthly_high", lambda b: b["budgets"].__setitem__("monthly_usd_cap", 9000.0)),
        ("AFIN002", "daily_zero", lambda b: b["budgets"].__setitem__("daily_usd_cap", 0)),
        ("AFIN003", "cache_off", lambda b: b["prompt_caching"].__setitem__("enabled", False)),
        ("AFIN003", "unpinned", lambda b: b["prompt_caching"].__setitem__("prefix_hash_pinned", False)),
        ("AFIN003", "min_tok_low", lambda b: b["prompt_caching"].__setitem__("min_cacheable_tokens", 512)),
        ("AFIN003", "min_tok_zero", lambda b: b["prompt_caching"].__setitem__("min_cacheable_tokens", 0)),
        ("AFIN004", "iso_ts", lambda b: b["prompt_caching"].__setitem__("system_prefix_template", "Prefix 2026-12-14T16:00:00Z")),
        ("AFIN004", "tpl_now", lambda b: b["prompt_caching"].__setitem__("system_prefix_template", "Prefix {{timestamp}}")),
        ("AFIN004", "uuid_in", lambda b: b["prompt_caching"].__setitem__("system_prefix_template", "ID 550e8400-e29b-41d4-a716-446655440000")),
        ("AFIN004", "empty_prefix", lambda b: b["prompt_caching"].__setitem__("system_prefix_template", "   ")),
        ("AFIN005", "slo_low", lambda b: b["prompt_caching"].__setitem__("cache_hit_ratio_slo", 0.55)),
        ("AFIN005", "slo_gt1", lambda b: b["prompt_caching"].__setitem__("cache_hit_ratio_slo", 1.2)),
        ("AFIN005", "ttl_short", lambda b: b["prompt_caching"].__setitem__("cache_ttl_seconds", 120)),
        ("AFIN005", "ttl_zero", lambda b: b["prompt_caching"].__setitem__("cache_ttl_seconds", 0)),
        ("AFIN006", "tools_high", lambda b: b["circuit_breaker"].__setitem__("max_consecutive_tool_calls", 40)),
        ("AFIN006", "tools_zero", lambda b: b["circuit_breaker"].__setitem__("max_consecutive_tool_calls", 0)),
        ("AFIN006", "retries_high", lambda b: b["circuit_breaker"].__setitem__("max_identical_error_retries", 5)),
        ("AFIN006", "retries_zero", lambda b: b["circuit_breaker"].__setitem__("max_identical_error_retries", 0)),
        ("AFIN007", "routing_off", lambda b: b["model_routing"].__setitem__("tiered_routing_enabled", False)),
        ("AFIN007", "single_tier", lambda b: b["model_routing"].__setitem__("tiers", ["frontier"])),
        ("AFIN007", "bad_triage", lambda b: b["model_routing"].__setitem__("default_triage_tier", "frontier")),
        ("AFIN007", "empty_tiers", lambda b: b["model_routing"].__setitem__("tiers", [])),
        ("AFIN008", "ctx_high", lambda b: b["context_management"].__setitem__("max_context_tokens", 256000)),
        ("AFIN008", "ctx_zero", lambda b: b["context_management"].__setitem__("max_context_tokens", 0)),
        ("AFIN008", "comp_high", lambda b: b["context_management"].__setitem__("compaction_trigger_ratio", 0.90)),
        ("AFIN008", "comp_low", lambda b: b["context_management"].__setitem__("compaction_trigger_ratio", 0.05)),
        ("AFIN009", "out_high", lambda b: b["session_limits"].__setitem__("max_output_tokens", 16384)),
        ("AFIN009", "out_zero", lambda b: b["session_limits"].__setitem__("max_output_tokens", 0)),
        ("AFIN009", "out_neg", lambda b: b["session_limits"].__setitem__("max_output_tokens", -100)),
        ("AFIN009", "out_8193", lambda b: b["session_limits"].__setitem__("max_output_tokens", 8193)),
        ("AFIN010", "fb_high", lambda b: b["ingestion_guard"].__setitem__("max_file_bytes", 524288)),
        ("AFIN010", "no_lock_ign", lambda b: b["ingestion_guard"].__setitem__("ignore_lockfiles", False)),
        ("AFIN010", "no_bin_blk", lambda b: b["ingestion_guard"].__setitem__("block_binary_files", False)),
        ("AFIN010", "fb_zero", lambda b: b["ingestion_guard"].__setitem__("max_file_bytes", 0)),
        ("AFIN011", "sub_high", lambda b: b["subagents"].__setitem__("max_concurrent", 10)),
        ("AFIN011", "sub_zero", lambda b: b["subagents"].__setitem__("max_concurrent", 0)),
        ("AFIN011", "no_inherit", lambda b: b["subagents"].__setitem__("budget_inheritance", False)),
        ("AFIN011", "sub_7", lambda b: b["subagents"].__setitem__("max_concurrent", 7)),
        ("AFIN012", "ci_min_high", lambda b: b["ci_headless"].__setitem__("max_minutes", 35)),
        ("AFIN012", "ci_usd_high", lambda b: b["ci_headless"].__setitem__("max_usd_per_pr", 5.0)),
        ("AFIN012", "ci_min_zero", lambda b: b["ci_headless"].__setitem__("max_minutes", 0)),
        ("AFIN012", "ci_usd_zero", lambda b: b["ci_headless"].__setitem__("max_usd_per_pr", 0.0)),
        ("AFIN013", "no_tenant", lambda b: b["attribution"].__setitem__("tenant_id", "")),
        ("AFIN013", "no_team", lambda b: b["attribution"].__setitem__("team_id", "")),
        ("AFIN013", "no_cc", lambda b: b["attribution"].__setitem__("cost_center", "")),
        ("AFIN013", "short_req", lambda b: b["attribution"].__setitem__("required_tags", ["tenant_id"])),
        ("AFIN014", "http_url", lambda b: b["alerting"].__setitem__("webhook_url", "http://plain.local/h")),
        ("AFIN014", "warn_high", lambda b: b["alerting"].__setitem__("warning_ratio", 0.85)),
        ("AFIN014", "crit_high", lambda b: b["alerting"].__setitem__("critical_ratio", 0.99)),
        ("AFIN014", "crit_le_warn", lambda b: b["alerting"].__setitem__("critical_ratio", 0.70)),
        ("AFIN015", "no_dryrun", lambda b: b["batch_governance"].__setitem__("dry_run_required", False)),
        ("AFIN015", "batch_high", lambda b: b["batch_governance"].__setitem__("batch_max_usd", 75.0)),
        ("AFIN015", "batch_zero", lambda b: b["batch_governance"].__setitem__("batch_max_usd", 0.0)),
        ("AFIN015", "batch_51", lambda b: b["batch_governance"].__setitem__("batch_max_usd", 51.0)),
        ("AFIN016", "tc_off", lambda b: b["tool_cache"].__setitem__("enabled", False)),
        ("AFIN016", "stdout_high", lambda b: b["tool_cache"].__setitem__("max_tool_stdout_bytes", 65536)),
        ("AFIN016", "stdout_zero", lambda b: b["tool_cache"].__setitem__("max_tool_stdout_bytes", 0)),
        ("AFIN016", "stdout_32769", lambda b: b["tool_cache"].__setitem__("max_tool_stdout_bytes", 32769)),
        ("AFIN017", "raw_prompt", lambda b: b["telemetry"].__setitem__("log_raw_prompts", True)),
        ("AFIN017", "no_redact", lambda b: b["telemetry"].__setitem__("redact_api_keys", False)),
        ("AFIN017", "no_hash", lambda b: b["telemetry"].__setitem__("hash_session_payloads", False)),
        ("AFIN017", "missing_tel", lambda b: b.__setitem__("telemetry", {})),
        ("AFIN018", "hmac_off", lambda b: b["audit_ledger"].__setitem__("hmac_enabled", False)),
        ("AFIN018", "weak_alg", lambda b: b["audit_ledger"].__setitem__("algorithm", "SHA1")),
        ("AFIN018", "ret_short", lambda b: b["audit_ledger"].__setitem__("retention_days", 180)),
        ("AFIN018", "ret_364", lambda b: b["audit_ledger"].__setitem__("retention_days", 364)),
    ]
    for idx, (rid, label, fn) in enumerate(mutations, start=1):
        def _mk_mut(r=rid, f=fn):
            def test_fn(self):
                b = copy.deepcopy(hardened_reference_bundle())
                f(b)
                res = audit_agent_finops_bundle(b)
                ids = [x.rule_id for x in res]
                self.assertIn(r, ids)
                sarif = export_sarif_210(res)
                self.assertIn(r, [x["ruleId"] for x in sarif["runs"][0]["results"]])
            return test_fn
        setattr(TestAgentFinOpsAuditorCore, f"test_mut_{idx:03d}_{rid.lower()}_{label}", _mk_mut())

    # 2. 72 Pairwise multi-rule combinations
    first_mut = {}
    for rid, _, fn in mutations:
        first_mut.setdefault(rid, fn)
    pairs = []
    for a in range(1, 19):
        for offset in (1, 3, 5, 9):
            b_idx = ((a - 1 + offset) % 18) + 1
            if a != b_idx:
                pairs.append((f"AFIN{a:03d}", f"AFIN{b_idx:03d}"))
    for idx, (r1, r2) in enumerate(pairs[:72], start=1):
        def _mk_pair(a=r1, b_id=r2):
            def test_fn(self):
                bundle = copy.deepcopy(hardened_reference_bundle())
                first_mut[a](bundle)
                first_mut[b_id](bundle)
                res = audit_agent_finops_bundle(bundle)
                ids = {x.rule_id for x in res}
                self.assertIn(a, ids)
                self.assertIn(b_id, ids)
                self.assertGreaterEqual(len(ids), 2)
            return test_fn
        setattr(TestAgentFinOpsAuditorCore, f"test_pair_{idx:03d}_{r1.lower()}_{r2.lower()}", _mk_pair())

    # 3. 90 Prompt-Cache ROI & Pricing Grid Simulations (3 tiers x 6 turn counts x 5 prefix sizes)
    tiers = ["mini", "standard", "frontier"]
    turn_counts = [3, 5, 8, 12, 20, 30]
    prefix_sizes = [2048, 8192, 16384, 32768, 65536]
    s_idx = 0
    for tier in tiers:
        for tc in turn_counts:
            for ps in prefix_sizes:
                s_idx += 1
                def _mk_sim(t_name=tier, n_turns=tc, p_tok=ps):
                    def test_fn(self):
                        sim = PromptCacheSimulator()
                        turns = [TurnUsage(p_tok, 800, 400, True) for _ in range(n_turns)]
                        res = sim.simulate_session(t_name, turns)
                        self.assertLess(res.cached_usd, res.baseline_usd)
                        self.assertGreater(res.savings_usd, 0.0)
                        self.assertGreater(res.cache_hit_ratio, 0.60)
                        self.assertEqual(res.break_even_turns, 2)
                    return test_fn
                setattr(TestPromptCacheAndRoutingEngine, f"test_cache_sim_{s_idx:03d}_{tier}_t{tc}_p{ps}", _mk_sim())

    # 4. 60 Tiered Model Router decision matrix (12 task types x 5 budget levels)
    tasks = ["lint", "format", "grep_triage", "commit_msg", "docstring", "unit_test_gen",
             "bugfix", "feature_impl", "code_review", "security_architecture", "distributed_debug", "migration_plan"]
    budgets = [0.005, 0.05, 0.25, 1.00, 5.00]
    r_idx = 0
    for tk in tasks:
        for bg in budgets:
            r_idx += 1
            def _mk_route(task=tk, budget=bg):
                def test_fn(self):
                    router = TieredModelRouter()
                    chosen, reason = router.select_tier(task, 25000, budget)
                    self.assertIn(chosen, DEFAULT_PRICING_CATALOG)
                    self.assertTrue(len(reason) > 0)
                return test_fn
            setattr(TestPromptCacheAndRoutingEngine, f"test_route_{r_idx:03d}_{tk}_{int(bg*1000)}", _mk_route())

    # 5. 50 Prefix Cache-Buster detection matrix
    buster_samples = [
        ("iso", lambda k: f"Static guide line {k}. Time: 2026-12-{(k%28)+1:02d}T10:20:30Z"),
        ("uuid", lambda k: f"Static guide line {k}. ID: 550e8400-e29b-41d4-a716-{k:012d}"),
        ("epoch", lambda k: f"Static guide line {k}. Epoch: 1765700000{k:03d}"),
        ("tpl_ts", lambda k: f"Static guide line {k}. Var: {{{{timestamp}}}}"),
        ("tpl_nonce", lambda k: f"Static guide line {k}. Var: {{{{nonce}}}}"),
    ]
    for idx in range(50):
        kind, gen = buster_samples[idx % len(buster_samples)]
        def _mk_b(k=idx, g=gen):
            def test_fn(self):
                fp = PromptPrefixFingerprint(min_cacheable_tokens=256)
                txt = ("Deterministic prompt specification text. " * 40) + g(k)
                rep = fp.analyze(txt)
                self.assertFalse(rep.stable)
                self.assertFalse(rep.cache_eligible)
                self.assertGreaterEqual(len(rep.busters_found), 1)
            return test_fn
        setattr(TestPromptCacheAndRoutingEngine, f"test_buster_{idx+1:02d}_{kind}", _mk_b())

    # 6. 60 Circuit-Breaker runaway tool-loop, error-retry, and token-cap stress tests
    for idx in range(1, 21):
        def _mk_tool_trip(cap=idx):
            def test_fn(self):
                cb = AgentBudgetCircuitBreaker(CircuitBreakerPolicy(max_consecutive_tool_calls=cap), f"s-tool-{cap}")
                for _ in range(cap):
                    d = cb.record_turn(0.01, 100, is_tool_call=True)
                    self.assertTrue(d.allowed)
                d_trip = cb.record_turn(0.01, 100, is_tool_call=True)
                self.assertFalse(d_trip.allowed)
                self.assertEqual(d_trip.reason, "runaway_tool_call_loop")
            return test_fn
        setattr(TestBudgetBreakerAndChargebackLedger, f"test_tool_loop_cap_{idx:02d}", _mk_tool_trip())

    for idx in range(1, 21):
        def _mk_err_trip(k=idx):
            def test_fn(self):
                limit = (k % 3) + 1
                cb = AgentBudgetCircuitBreaker(CircuitBreakerPolicy(max_identical_error_retries=limit), f"s-err-{k}")
                sig = f"ERR_COMPILE_{k}"
                for _ in range(limit):
                    d = cb.record_turn(0.01, 100, error_signature=sig)
                    self.assertTrue(d.allowed)
                d_trip = cb.record_turn(0.01, 100, error_signature=sig)
                self.assertFalse(d_trip.allowed)
                self.assertEqual(d_trip.reason, "identical_error_retry_loop")
            return test_fn
        setattr(TestBudgetBreakerAndChargebackLedger, f"test_err_retry_cap_{idx:02d}", _mk_err_trip())

    for idx in range(1, 21):
        def _mk_tok_trip(k=idx):
            def test_fn(self):
                cap = 10000 * k
                cb = AgentBudgetCircuitBreaker(CircuitBreakerPolicy(max_session_usd=100.0, max_session_tokens=cap), f"s-tok-{k}")
                d1 = cb.record_turn(0.10, cap)
                self.assertTrue(d1.allowed)
                d2 = cb.record_turn(0.01, 1)
                self.assertFalse(d2.allowed)
                self.assertEqual(d2.reason, "session_token_cap_exceeded")
            return test_fn
        setattr(TestBudgetBreakerAndChargebackLedger, f"test_tok_cap_{idx:02d}", _mk_tok_trip())

    # 7. 64 HMAC-SHA256 Chargeback Ledger chain length & tamper detection tests
    for idx in range(1, 33):
        def _mk_chain(n=idx):
            def test_fn(self):
                led = FinOpsChargebackLedger(b"laabe-ledger-key-length-2027-ok!")
                h = hashlib.sha256(f"p-{n}".encode("utf-8")).hexdigest()
                for s in range(n):
                    led.append(f"2026-12-14T16:00:{s%60:02d}Z", f"sess-{s}", "acme", "eng", "acme/app", f"CC-{s%3}", "standard", h, 0.125, 4000, 0.85)
                ok, msg = led.verify_chain()
                self.assertTrue(ok, msg)
                self.assertEqual(msg, f"VERIFIED:{n}")
                self.assertAlmostEqual(sum(led.rollup_by_cost_center().values()), round(0.125 * n, 6), places=5)
            return test_fn
        setattr(TestBudgetBreakerAndChargebackLedger, f"test_ledger_chain_len_{idx:02d}", _mk_chain())

    for idx in range(32):
        def _mk_tamper(pos=idx):
            def test_fn(self):
                led = FinOpsChargebackLedger(b"laabe-ledger-tamper-key-2027-ok!")
                h = hashlib.sha256(b"prompt-fixed").hexdigest()
                for s in range(32):
                    led.append(f"2026-12-14T16:01:{s%60:02d}Z", f"sess-{s}", "acme", "eng", "acme/app", "CC-9", "mini", h, 0.05, 2000, 0.90)
                led._entries[pos].spend_usd = 999.99
                ok, msg = led.verify_chain()
                self.assertFalse(ok)
                self.assertIn(f"seq={pos + 1}", msg)
            return test_fn
        setattr(TestBudgetBreakerAndChargebackLedger, f"test_ledger_tamper_pos_{idx:02d}", _mk_tamper())


_attach_matrix_tests()

if __name__ == "__main__":
    unittest.main()
