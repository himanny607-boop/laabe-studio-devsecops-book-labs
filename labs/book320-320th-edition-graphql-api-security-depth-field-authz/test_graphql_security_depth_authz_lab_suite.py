#!/usr/bin/env python3
"""
Comprehensive Zero-Dependency Unit Test Suite for Book 320 (320th Milestone / Lab #113):
GraphQL API Security, Depth Limits & Field-Level AuthZ.
Run: PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
"""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict

from graphql_field_authz_and_audit_ledger import (
    FieldLevelAuthzEngine,
    FieldPolicy,
    GraphQLPrincipal,
    GraphQLRateAndBatchGuard,
    GraphQLSecurityAuditLedger,
)
from graphql_query_ast_complexity_engine import GraphQLQuerySecurityAnalyzer, lex_graphql
from graphql_security_depth_authz_auditor import (
    RULE_CATALOG,
    audit_graphql_gateway_config,
    export_sarif_2_1_0,
    main as auditor_main,
)


def make_clean_graphql_config() -> Dict[str, Any]:
    return {
        "introspection_enabled": False,
        "query_limits": {
            "max_depth": 6,
            "max_complexity": 500,
            "max_aliases": 10,
            "batching_enabled": True,
            "max_batch_size": 5,
            "persisted_queries_required": True,
            "allowlist_sha256_enforced": True,
            "max_directives": 8,
            "max_tokens": 1200,
            "reject_circular_fragments": True,
        },
        "authorization": {
            "default_deny_field_authz": True,
            "schema_directives_validated": True,
            "object_ownership_check_enabled": True,
            "tenant_scoped_node_ids": True,
        },
        "error_handling": {
            "field_suggestions_enabled": False,
            "mask_internal_errors": True,
            "strip_stack_traces": True,
        },
        "http_security": {
            "disallow_mutations_over_get": True,
            "require_content_type_json": True,
            "csrf_preflight_header": True,
        },
        "pagination": {
            "max_page_size": 50,
            "require_explicit_limit": True,
        },
        "subscriptions": {
            "authenticate_connection_init": True,
            "max_subscriptions_per_client": 5,
            "idle_timeout_seconds": 180,
        },
        "uploads_and_ssrf": {
            "max_upload_bytes": 5_242_880,
            "block_private_ip_ssrf": True,
        },
        "execution": {
            "resolver_timeout_ms": 3000,
            "dataloader_batching_enabled": True,
        },
        "governance": {
            "fail_closed": True,
            "hmac_audit_ledger_enabled": True,
        },
    }


class TestGraphQLAuditorAndSarif(unittest.TestCase):
    def test_clean_config_scores_100_and_passes(self) -> None:
        rep = audit_graphql_gateway_config(make_clean_graphql_config())
        self.assertEqual(rep.score, 100)
        self.assertTrue(rep.passed)
        self.assertFalse(rep.fail_closed_triggered)
        self.assertEqual(rep.rules_evaluated, 18)
        self.assertEqual(len(rep.findings), 0)

    def test_catalog_has_exact_18_rules(self) -> None:
        self.assertEqual(len(RULE_CATALOG), 18)
        for i in range(1, 19):
            self.assertIn(f"GQL{i:03d}", RULE_CATALOG)

    def test_sarif_export_clean_and_dirty(self) -> None:
        rep_ok = audit_graphql_gateway_config(make_clean_graphql_config(), target="gw.json")
        s_ok = export_sarif_2_1_0(rep_ok)
        self.assertEqual(s_ok["version"], "2.1.0")
        self.assertEqual(len(s_ok["runs"][0]["tool"]["driver"]["rules"]), 18)
        self.assertEqual(len(s_ok["runs"][0]["results"]), 0)

        cfg_bad = make_clean_graphql_config()
        cfg_bad["introspection_enabled"] = True
        cfg_bad["query_limits"]["max_depth"] = 25
        rep_bad = audit_graphql_gateway_config(cfg_bad, target="bad.json")
        s_bad = export_sarif_2_1_0(rep_bad)
        rids = {r["ruleId"] for r in s_bad["runs"][0]["results"]}
        self.assertEqual(rids, {"GQL001", "GQL002"})
        self.assertFalse(s_bad["runs"][0]["properties"]["passed"])

    def test_cli_exit_codes_and_sarif_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p_ok = Path(td) / "ok.json"
            p_bad = Path(td) / "bad.json"
            p_sarif = Path(td) / "report.sarif.json"
            p_ok.write_text(json.dumps(make_clean_graphql_config()), encoding="utf-8")
            bad = make_clean_graphql_config()
            bad["authorization"]["default_deny_field_authz"] = False
            p_bad.write_text(json.dumps(bad), encoding="utf-8")

            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(auditor_main([str(p_ok), "--sarif", str(p_sarif)]), 0)
            self.assertTrue(p_sarif.exists())
            self.assertEqual(json.loads(p_sarif.read_text(encoding="utf-8"))["version"], "2.1.0")
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(auditor_main([str(p_bad)]), 1)

    def test_all_18_rules_trigger_simultaneously(self) -> None:
        bad = {
            "introspection_enabled": True,
            "query_limits": {
                "max_depth": 99,
                "max_complexity": 99999,
                "max_aliases": 500,
                "batching_enabled": True,
                "max_batch_size": 50,
                "persisted_queries_required": False,
                "allowlist_sha256_enforced": False,
                "max_directives": 100,
                "max_tokens": 50000,
                "reject_circular_fragments": False,
            },
            "authorization": {
                "default_deny_field_authz": False,
                "schema_directives_validated": False,
                "object_ownership_check_enabled": False,
                "tenant_scoped_node_ids": False,
            },
            "error_handling": {
                "field_suggestions_enabled": True,
                "mask_internal_errors": False,
                "strip_stack_traces": False,
            },
            "http_security": {
                "disallow_mutations_over_get": False,
                "require_content_type_json": False,
                "csrf_preflight_header": False,
            },
            "pagination": {"max_page_size": 5000, "require_explicit_limit": False},
            "subscriptions": {"authenticate_connection_init": False, "max_subscriptions_per_client": 100, "idle_timeout_seconds": 3600},
            "uploads_and_ssrf": {"max_upload_bytes": 99_999_999, "block_private_ip_ssrf": False},
            "execution": {"resolver_timeout_ms": 60000, "dataloader_batching_enabled": False},
            "governance": {"fail_closed": False, "hmac_audit_ledger_enabled": False},
            "leak": "jwt_secret=superSecretHardcodedKey2027XYZ",
        }
        rep = audit_graphql_gateway_config(bad)
        self.assertEqual(len({f.rule_id for f in rep.findings}), 18)
        self.assertEqual(rep.score, 0)
        self.assertFalse(rep.passed)


_GQL_MUTATIONS = [
    ("GQL001", "introspection_on", lambda c: c.update({"introspection_enabled": True})),
    ("GQL002", "depth_zero", lambda c: c["query_limits"].update({"max_depth": 0})),
    ("GQL002", "depth_nine", lambda c: c["query_limits"].update({"max_depth": 9})),
    ("GQL002", "depth_fifty", lambda c: c["query_limits"].update({"max_depth": 50})),
    ("GQL003", "complexity_zero", lambda c: c["query_limits"].update({"max_complexity": 0})),
    ("GQL003", "complexity_1001", lambda c: c["query_limits"].update({"max_complexity": 1001})),
    ("GQL003", "complexity_50000", lambda c: c["query_limits"].update({"max_complexity": 50000})),
    ("GQL004", "aliases_zero", lambda c: c["query_limits"].update({"max_aliases": 0})),
    ("GQL004", "aliases_16", lambda c: c["query_limits"].update({"max_aliases": 16})),
    ("GQL004", "aliases_100", lambda c: c["query_limits"].update({"max_aliases": 100})),
    ("GQL005", "batch_six", lambda c: c["query_limits"].update({"max_batch_size": 6})),
    ("GQL005", "batch_zero_enabled", lambda c: c["query_limits"].update({"max_batch_size": 0})),
    ("GQL005", "batch_hundred", lambda c: c["query_limits"].update({"max_batch_size": 100})),
    ("GQL006", "persisted_off", lambda c: c["query_limits"].update({"persisted_queries_required": False})),
    ("GQL006", "allowlist_sha_off", lambda c: c["query_limits"].update({"allowlist_sha256_enforced": False})),
    ("GQL007", "default_deny_off", lambda c: c["authorization"].update({"default_deny_field_authz": False})),
    ("GQL007", "schema_directives_off", lambda c: c["authorization"].update({"schema_directives_validated": False})),
    ("GQL008", "ownership_check_off", lambda c: c["authorization"].update({"object_ownership_check_enabled": False})),
    ("GQL008", "tenant_node_ids_off", lambda c: c["authorization"].update({"tenant_scoped_node_ids": False})),
    ("GQL009", "field_suggestions_on", lambda c: c["error_handling"].update({"field_suggestions_enabled": True})),
    ("GQL010", "mask_errors_off", lambda c: c["error_handling"].update({"mask_internal_errors": False})),
    ("GQL010", "strip_stack_off", lambda c: c["error_handling"].update({"strip_stack_traces": False})),
    ("GQL011", "directives_eleven", lambda c: c["query_limits"].update({"max_directives": 11})),
    ("GQL011", "tokens_2500", lambda c: c["query_limits"].update({"max_tokens": 2500})),
    ("GQL011", "circular_frag_allowed", lambda c: c["query_limits"].update({"reject_circular_fragments": False})),
    ("GQL012", "allow_get_mutations", lambda c: c["http_security"].update({"disallow_mutations_over_get": False})),
    ("GQL012", "no_json_ct", lambda c: c["http_security"].update({"require_content_type_json": False})),
    ("GQL012", "no_csrf_header", lambda c: c["http_security"].update({"csrf_preflight_header": False})),
    ("GQL013", "page_size_101", lambda c: c["pagination"].update({"max_page_size": 101})),
    ("GQL013", "page_size_zero", lambda c: c["pagination"].update({"max_page_size": 0})),
    ("GQL013", "no_explicit_limit", lambda c: c["pagination"].update({"require_explicit_limit": False})),
    ("GQL014", "subs_no_auth", lambda c: c["subscriptions"].update({"authenticate_connection_init": False})),
    ("GQL014", "subs_cap_11", lambda c: c["subscriptions"].update({"max_subscriptions_per_client": 11})),
    ("GQL014", "subs_idle_301", lambda c: c["subscriptions"].update({"idle_timeout_seconds": 301})),
    ("GQL015", "upload_over_10mb", lambda c: c["uploads_and_ssrf"].update({"max_upload_bytes": 10_485_761})),
    ("GQL015", "ssrf_block_off", lambda c: c["uploads_and_ssrf"].update({"block_private_ip_ssrf": False})),
    ("GQL016", "hardcoded_jwt_token", lambda c: c.update({"debug": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcDEF1234567890"})),
    ("GQL016", "hardcoded_api_secret", lambda c: c.update({"debug": "api_secret=abcdef0123456789abcdef0123456789"})),
    ("GQL016", "hardcoded_pem", lambda c: c.update({"debug": "-----BEGIN RSA PRIVATE KEY-----"})),
    ("GQL017", "resolver_timeout_6000", lambda c: c["execution"].update({"resolver_timeout_ms": 6000})),
    ("GQL017", "dataloader_off", lambda c: c["execution"].update({"dataloader_batching_enabled": False})),
    ("GQL018", "fail_open", lambda c: c["governance"].update({"fail_closed": False})),
    ("GQL018", "no_hmac_ledger", lambda c: c["governance"].update({"hmac_audit_ledger_enabled": False})),
]


class TestGraphQLAuditorMutations(unittest.TestCase):
    pass


for _rid, _lbl, _fn in _GQL_MUTATIONS:
    def _mk_mut(rid: str, fn: Any):
        def _t(self: unittest.TestCase) -> None:
            cfg = make_clean_graphql_config()
            fn(cfg)
            rep = audit_graphql_gateway_config(cfg)
            self.assertIn(rid, [f.rule_id for f in rep.findings])
            self.assertLess(rep.score, 100)
        return _t
    setattr(TestGraphQLAuditorMutations, f"test_rule_{_rid}_{_lbl}", _mk_mut(_rid, _fn))


class TestGraphQLQueryAstAndComplexity(unittest.TestCase):
    def setUp(self) -> None:
        self.an = GraphQLQuerySecurityAnalyzer(
            max_depth=5,
            max_complexity=200,
            max_aliases=5,
            max_directives=4,
            max_tokens=300,
            max_page_size=25,
            allow_introspection=False,
            field_weights={"orders": 2, "search": 10, "invoice": 3},
        )

    def test_valid_simple_query(self) -> None:
        q = 'query GetUser { user(id: "u1") { id email orders(first: 5) { id total } } }'
        d = self.an.analyze(q)
        self.assertTrue(d.allowed)
        self.assertEqual(d.depth, 3)
        self.assertEqual(d.alias_count, 0)
        self.assertIn("query.user.orders.total", d.field_paths)

    def test_blocks_introspection_schema_and_type(self) -> None:
        d1 = self.an.analyze("{ __schema { types { name } } }")
        self.assertFalse(d1.allowed)
        self.assertEqual(d1.violation_code, "INTROSPECTION_BLOCKED")
        d2 = self.an.analyze('{ __type(name: "User") { fields { name } } }')
        self.assertFalse(d2.allowed)
        self.assertEqual(d2.violation_code, "INTROSPECTION_BLOCKED")

    def test_blocks_deeply_nested_query(self) -> None:
        q = "{ a { b { c { d { e { f } } } } } }"
        d = self.an.analyze(q)
        self.assertFalse(d.allowed)
        self.assertEqual(d.violation_code, "DEPTH_LIMIT_EXCEEDED")
        self.assertEqual(d.depth, 6)

    def test_blocks_alias_amplification(self) -> None:
        q = "{ a1: login a2: login a3: login a4: login a5: login a6: login }"
        d = self.an.analyze(q)
        self.assertFalse(d.allowed)
        self.assertEqual(d.violation_code, "ALIAS_LIMIT_EXCEEDED")
        self.assertEqual(d.alias_count, 6)

    def test_blocks_directive_overloading(self) -> None:
        q = "{ user @a @b @c @d @e { id } }"
        d = self.an.analyze(q)
        self.assertFalse(d.allowed)
        self.assertEqual(d.violation_code, "DIRECTIVE_LIMIT_EXCEEDED")

    def test_blocks_circular_fragment_dos(self) -> None:
        q = """
        query Loop { user { ...A } }
        fragment A on User { id ...B }
        fragment B on User { email ...A }
        """
        d = self.an.analyze(q)
        self.assertFalse(d.allowed)
        self.assertEqual(d.violation_code, "CIRCULAR_FRAGMENT")

    def test_blocks_undefined_fragment(self) -> None:
        d = self.an.analyze("query X { user { ...MissingFrag } }")
        self.assertFalse(d.allowed)
        self.assertEqual(d.violation_code, "UNDEFINED_FRAGMENT")

    def test_valid_fragment_and_inline_fragment_depth_counted(self) -> None:
        q = """
        query F {
          node(id: "1") {
            ... on User {
              ...UserCore
            }
          }
        }
        fragment UserCore on User {
          id
          profile { avatarUrl }
        }
        """
        d = self.an.analyze(q)
        self.assertTrue(d.allowed)
        self.assertEqual(d.depth, 3)

    def test_pagination_cap_literal_and_variable(self) -> None:
        d_lit = self.an.analyze("{ orders(first: 100) { id } }")
        self.assertFalse(d_lit.allowed)
        self.assertEqual(d_lit.violation_code, "PAGINATION_CAP_EXCEEDED")

        d_var = self.an.analyze("query Q($n: Int) { orders(first: $n) { id } }", variables={"n": 50})
        self.assertFalse(d_var.allowed)
        self.assertEqual(d_var.violation_code, "PAGINATION_CAP_EXCEEDED")

        d_ok = self.an.analyze("query Q($n: Int) { orders(first: $n) { id } }", variables={"n": 10})
        self.assertTrue(d_ok.allowed)

    def test_complexity_explosion_blocked(self) -> None:
        q = "{ orders(first: 20) { id items(first: 20) { sku price } } }"
        d = self.an.analyze(q)
        self.assertFalse(d.allowed)
        self.assertEqual(d.violation_code, "COMPLEXITY_LIMIT_EXCEEDED")
        self.assertGreater(d.complexity, 200)

    def test_persisted_query_sha256_allowlist(self) -> None:
        allowed_q = "query Health { status }"
        h = GraphQLQuerySecurityAnalyzer.hash_query(allowed_q)
        an_pq = GraphQLQuerySecurityAnalyzer(persisted_allowlist={h})
        self.assertTrue(an_pq.analyze("query   Health {  status  }").allowed)
        bad = an_pq.analyze("query Other { secret }")
        self.assertFalse(bad.allowed)
        self.assertEqual(bad.violation_code, "PERSISTED_QUERY_DENIED")

    def test_token_limit_and_lex_error(self) -> None:
        tiny = GraphQLQuerySecurityAnalyzer(max_tokens=5)
        d = tiny.analyze("{ a b c d e f g }")
        self.assertFalse(d.allowed)
        self.assertEqual(d.violation_code, "TOKEN_LIMIT_EXCEEDED")
        with self.assertRaises(ValueError):
            lex_graphql("{ user ? }")


class TestFieldAuthzRateGuardAndLedger(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = FieldLevelAuthzEngine(
            policies=[
                FieldPolicy("Query.health", allow_anonymous=True, require_owner_or_tenant_match=False),
                FieldPolicy("User.id", required_roles=("member", "tenant_admin"), required_scopes=("user:read",)),
                FieldPolicy("User.email", required_roles=("member", "tenant_admin"), required_scopes=("user:read", "pii:read")),
                FieldPolicy("Mutation.refundInvoice", required_roles=("billing_admin", "tenant_admin"), required_scopes=("billing:write",), require_mfa=True),
            ],
            default_deny=True,
        )
        self.alice = GraphQLPrincipal("sub-alice", "tenant-1", ("member",), ("user:read", "pii:read"), mfa_verified=False)
        self.admin = GraphQLPrincipal("sub-admin", "tenant-1", ("tenant_admin", "billing_admin"), ("user:read", "pii:read", "billing:write"), mfa_verified=True)
        self.guard = GraphQLRateAndBatchGuard(capacity_cost=300.0, refill_per_sec=50.0, max_batch_size=5, max_subscriptions_per_client=3)

    def test_default_deny_unmapped_field(self) -> None:
        d = self.engine.authorize_field(type_field="User.ssn", principal=self.admin, resource_tenant_id="tenant-1")
        self.assertFalse(d.allowed)
        self.assertEqual(d.code, "UNMAPPED_FIELD_DENIED")

    def test_public_field_allows_anonymous(self) -> None:
        d = self.engine.authorize_field(type_field="Query.health", principal=None)
        self.assertTrue(d.allowed)

    def test_protected_field_denies_anonymous(self) -> None:
        d = self.engine.authorize_field(type_field="User.id", principal=None, resource_tenant_id="tenant-1")
        self.assertFalse(d.allowed)
        self.assertEqual(d.code, "UNAUTHENTICATED")

    def test_bola_cross_tenant_denied(self) -> None:
        d = self.engine.authorize_field(type_field="User.email", principal=self.alice, resource_tenant_id="tenant-2", resource_owner_sub="sub-alice")
        self.assertFalse(d.allowed)
        self.assertEqual(d.code, "TENANT_BOLA_DENIED")

    def test_bola_other_user_object_denied_for_member_allowed_for_tenant_admin(self) -> None:
        d_mem = self.engine.authorize_field(type_field="User.email", principal=self.alice, resource_tenant_id="tenant-1", resource_owner_sub="sub-bob")
        self.assertFalse(d_mem.allowed)
        self.assertEqual(d_mem.code, "OBJECT_BOLA_DENIED")

        d_adm = self.engine.authorize_field(type_field="User.email", principal=self.admin, resource_tenant_id="tenant-1", resource_owner_sub="sub-bob")
        self.assertTrue(d_adm.allowed)

    def test_step_up_mfa_required_for_refund(self) -> None:
        no_mfa_admin = GraphQLPrincipal("sub-a2", "tenant-1", ("billing_admin",), ("billing:write",), mfa_verified=False)
        d_no = self.engine.authorize_field(type_field="Mutation.refundInvoice", principal=no_mfa_admin, resource_tenant_id="tenant-1")
        self.assertFalse(d_no.allowed)
        self.assertEqual(d_no.code, "MFA_REQUIRED")
        d_ok = self.engine.authorize_field(type_field="Mutation.refundInvoice", principal=self.admin, resource_tenant_id="tenant-1")
        self.assertTrue(d_ok.allowed)

    def test_http_csrf_and_batch_guards(self) -> None:
        self.assertFalse(self.guard.check_http_request(method="GET", content_type="", csrf_header_present=False, contains_mutation=True, batch_size=1)[0])
        self.assertFalse(self.guard.check_http_request(method="POST", content_type="text/plain", csrf_header_present=True, contains_mutation=False, batch_size=1)[0])
        self.assertFalse(self.guard.check_http_request(method="POST", content_type="application/json", csrf_header_present=False, contains_mutation=False, batch_size=1)[0])
        self.assertFalse(self.guard.check_http_request(method="POST", content_type="application/json", csrf_header_present=True, contains_mutation=False, batch_size=6)[0])
        self.assertTrue(self.guard.check_http_request(method="POST", content_type="application/json; charset=utf-8", csrf_header_present=True, contains_mutation=True, batch_size=5)[0])

    def test_cost_bucket_and_subscriptions(self) -> None:
        ok1, rem1 = self.guard.consume_cost("c1", 200.0, 100.0)
        self.assertTrue(ok1)
        self.assertEqual(rem1, 100.0)
        ok2, _ = self.guard.consume_cost("c1", 150.0, 100.5)  # refilled 25 -> 125 < 150
        self.assertFalse(ok2)
        ok3, _ = self.guard.consume_cost("c1", 150.0, 102.0)  # refilled 100 -> 200 >= 150
        self.assertTrue(ok3)

        self.assertFalse(self.guard.register_subscription("c1", "s1", authenticated=False)[0])
        for sid in ("s1", "s2", "s3"):
            self.assertTrue(self.guard.register_subscription("c1", sid, authenticated=True)[0])
        self.assertFalse(self.guard.register_subscription("c1", "s4", authenticated=True)[0])
        self.guard.unregister_subscription("c1", "s2")
        self.assertTrue(self.guard.register_subscription("c1", "s4", authenticated=True)[0])

    def test_hmac_ledger_chain_and_tamper(self) -> None:
        with self.assertRaises(ValueError):
            GraphQLSecurityAuditLedger(b"short")
        led = GraphQLSecurityAuditLedger(b"laabe-studio-gql-ledger-key-2027")
        for i in range(6):
            led.append(timestamp=1700002000 + i, client_id=f"cli-{i}", operation_hash=f"sha-{i}", complexity=25 + i, decision="ALLOW", reason="ok")
        self.assertTrue(led.verify_chain())
        led._entries[3].complexity = 9999
        self.assertFalse(led.verify_chain())


class TestExpandedGraphQLSecurityMatrices(unittest.TestCase):
    pass


# 1) Depth sweep tests (depths 1..15 against max_depth=7) -> 15 tests
for _dep in range(1, 16):
    def _mk_depth(dep: int):
        def _t(self: unittest.TestCase) -> None:
            an = GraphQLQuerySecurityAnalyzer(max_depth=7, max_complexity=5000)
            q = "{ " + " { ".join(f"f{k}" for k in range(dep)) + " }" * dep
            d = an.analyze(q)
            self.assertEqual(d.depth, dep)
            self.assertEqual(d.allowed, dep <= 7)
        return _t
    setattr(TestExpandedGraphQLSecurityMatrices, f"test_depth_sweep_{_dep:02d}", _mk_depth(_dep))

# 2) Alias sweep tests (aliases 1..20 against max_aliases=10) -> 20 tests
for _al in range(1, 21):
    def _mk_alias(al: int):
        def _t(self: unittest.TestCase) -> None:
            an = GraphQLQuerySecurityAnalyzer(max_aliases=10, max_complexity=5000)
            body = " ".join(f"a{k}: ping" for k in range(al))
            d = an.analyze("{ " + body + " }")
            self.assertEqual(d.alias_count, al)
            self.assertEqual(d.allowed, al <= 10)
        return _t
    setattr(TestExpandedGraphQLSecurityMatrices, f"test_alias_sweep_{_al:02d}", _mk_alias(_al))

# 3) Pagination sweep tests (1..20 values around cap=50) -> 20 tests
for _pi, _pval in enumerate([1, 5, 10, 20, 25, 30, 40, 49, 50, 51, 60, 75, 100, 150, 200, 500, 1000, -1, -50, 9999]):
    def _mk_page(pval: int):
        def _t(self: unittest.TestCase) -> None:
            an = GraphQLQuerySecurityAnalyzer(max_page_size=50, max_complexity=100000)
            d = an.analyze(f"{{ items(first: {pval}) {{ id }} }}")
            self.assertEqual(d.allowed, 0 <= pval <= 50)
        return _t
    setattr(TestExpandedGraphQLSecurityMatrices, f"test_pagination_cap_{_pi:02d}", _mk_page(_pval))

# 4) Directive sweep tests (1..16 against max_directives=8) -> 16 tests
for _dc in range(1, 17):
    def _mk_dir(dc: int):
        def _t(self: unittest.TestCase) -> None:
            an = GraphQLQuerySecurityAnalyzer(max_directives=8)
            ds = " ".join(f"@d{k}" for k in range(dc))
            d = an.analyze(f"{{ user {ds} {{ id }} }}")
            self.assertEqual(d.directive_count, dc)
            self.assertEqual(d.allowed, dc <= 8)
        return _t
    setattr(TestExpandedGraphQLSecurityMatrices, f"test_directive_sweep_{_dc:02d}", _mk_dir(_dc))

# 5) 60 Multi-tenant BOLA & Field-Level AuthZ matrix tests
for _ti in range(1, 21):
    def _mk_bola_ok(tid: str):
        def _t(self: unittest.TestCase) -> None:
            eng = FieldLevelAuthzEngine([FieldPolicy("Invoice.amount", required_roles=("member",), required_scopes=("inv:read",))])
            p = GraphQLPrincipal(f"u-{tid}", tid, ("member",), ("inv:read",))
            ok, _ = eng.authorize_selection_set(type_fields=["Invoice.amount"], principal=p, resource_tenant_id=tid, resource_owner_sub=f"u-{tid}")
            self.assertTrue(ok)
        return _t

    def _mk_bola_xtenant(tid: str, other: str):
        def _t(self: unittest.TestCase) -> None:
            eng = FieldLevelAuthzEngine([FieldPolicy("Invoice.amount", required_roles=("member",), required_scopes=("inv:read",))])
            p = GraphQLPrincipal(f"u-{tid}", tid, ("member",), ("inv:read",))
            ok, decs = eng.authorize_selection_set(type_fields=["Invoice.amount"], principal=p, resource_tenant_id=other, resource_owner_sub=f"u-{tid}")
            self.assertFalse(ok)
            self.assertEqual(decs[0].code, "TENANT_BOLA_DENIED")
        return _t

    def _mk_bola_scope(tid: str):
        def _t(self: unittest.TestCase) -> None:
            eng = FieldLevelAuthzEngine([FieldPolicy("Invoice.amount", required_roles=("member",), required_scopes=("inv:read", "pii:read"))])
            p = GraphQLPrincipal(f"u-{tid}", tid, ("member",), ("inv:read",))
            ok, decs = eng.authorize_selection_set(type_fields=["Invoice.amount"], principal=p, resource_tenant_id=tid, resource_owner_sub=f"u-{tid}")
            self.assertFalse(ok)
            self.assertEqual(decs[0].code, "SCOPE_DENIED")
        return _t

    setattr(TestExpandedGraphQLSecurityMatrices, f"test_bola_same_tenant_{_ti:02d}", _mk_bola_ok(f"t-{_ti:02d}"))
    setattr(TestExpandedGraphQLSecurityMatrices, f"test_bola_cross_tenant_blocked_{_ti:02d}", _mk_bola_xtenant(f"t-{_ti:02d}", f"t-{_ti+40:02d}"))
    setattr(TestExpandedGraphQLSecurityMatrices, f"test_bola_missing_scope_blocked_{_ti:02d}", _mk_bola_scope(f"t-{_ti:02d}"))

# 6) 40 HTTP CSRF & batch matrix tests
for _hi in range(1, 21):
    def _mk_batch(bsz: int):
        def _t(self: unittest.TestCase) -> None:
            g = GraphQLRateAndBatchGuard(max_batch_size=5)
            ok, _ = g.check_http_request(method="POST", content_type="application/json", csrf_header_present=True, contains_mutation=False, batch_size=bsz)
            self.assertEqual(ok, 1 <= bsz <= 5)
        return _t

    def _mk_cost(cost_val: int):
        def _t(self: unittest.TestCase) -> None:
            g = GraphQLRateAndBatchGuard(capacity_cost=500.0, refill_per_sec=10.0)
            ok, _ = g.consume_cost(f"cli-{cost_val}", float(cost_val), 1000.0)
            self.assertEqual(ok, cost_val <= 500)
        return _t

    setattr(TestExpandedGraphQLSecurityMatrices, f"test_http_batch_size_{_hi:02d}", _mk_batch(_hi))
    setattr(TestExpandedGraphQLSecurityMatrices, f"test_cost_bucket_{_hi:02d}", _mk_cost(_hi * 40))

# 7) 40 Persisted Query & Complexity Weighted Matrix tests
for _wi in range(1, 21):
    def _mk_pq(idx: int):
        def _t(self: unittest.TestCase) -> None:
            q = f"query Op{idx} {{ item(id: \"{idx}\") {{ id name }} }}"
            h = GraphQLQuerySecurityAnalyzer.hash_query(q)
            an = GraphQLQuerySecurityAnalyzer(persisted_allowlist={h})
            self.assertTrue(an.analyze(q).allowed)
            self.assertFalse(an.analyze(f"query Op{idx} {{ item(id: \"{idx+1}\") {{ id }} }}").allowed)
        return _t

    def _mk_weight(w: int):
        def _t(self: unittest.TestCase) -> None:
            an = GraphQLQuerySecurityAnalyzer(max_complexity=100, field_weights={"heavy": w})
            d = an.analyze("{ heavy { id } }")
            self.assertEqual(d.complexity, w + 1)
            self.assertEqual(d.allowed, (w + 1) <= 100)
        return _t

    setattr(TestExpandedGraphQLSecurityMatrices, f"test_persisted_hash_case_{_wi:02d}", _mk_pq(_wi))
    setattr(TestExpandedGraphQLSecurityMatrices, f"test_weighted_complexity_{_wi:02d}", _mk_weight(_wi * 10))

# 8) 30 HMAC Ledger tamper tests
_GQL_TAMPER_FIELDS = ["timestamp", "client_id", "operation_hash", "complexity", "decision", "reason"]
for _pos in range(5):
    for _fld in _GQL_TAMPER_FIELDS:
        def _mk_gql_tamper(pos: int, fld: str):
            def _t(self: unittest.TestCase) -> None:
                led = GraphQLSecurityAuditLedger(b"laabe-studio-gql-tamper-2027-key")
                for k in range(5):
                    led.append(timestamp=1700005000 + k, client_id=f"c{k}", operation_hash=f"h{k}", complexity=10 + k, decision="ALLOW", reason="ok")
                self.assertTrue(led.verify_chain())
                if fld in ("timestamp", "complexity"):
                    setattr(led._entries[pos], fld, getattr(led._entries[pos], fld) + 77)
                else:
                    setattr(led._entries[pos], fld, "FORGED")
                self.assertFalse(led.verify_chain())
            return _t
        setattr(TestExpandedGraphQLSecurityMatrices, f"test_gql_ledger_tamper_p{ _pos }_{ _fld }", _mk_gql_tamper(_pos, _fld))

# 9) 55 Subscription & Introspection / Fragment / Operator Edge tests
for _si in range(1, 21):
    def _mk_sub_cap(cap: int):
        def _t(self: unittest.TestCase) -> None:
            g = GraphQLRateAndBatchGuard(max_subscriptions_per_client=cap)
            for k in range(cap):
                self.assertTrue(g.register_subscription("ws-client", f"sub-{k}", authenticated=True)[0])
            self.assertFalse(g.register_subscription("ws-client", "sub-overflow", authenticated=True)[0])
        return _t
    setattr(TestExpandedGraphQLSecurityMatrices, f"test_ws_subscription_cap_{_si:02d}", _mk_sub_cap(_si))

for _fi in range(1, 36):
    def _mk_frag_depth(n_fields: int):
        def _t(self: unittest.TestCase) -> None:
            an = GraphQLQuerySecurityAnalyzer(max_depth=5, max_complexity=500)
            fields = " ".join(f"f{k}" for k in range(n_fields))
            q = f"query Q {{ user {{ ...F }} }} fragment F on User {{ {fields} }}"
            d = an.analyze(q)
            self.assertTrue(d.allowed)
            self.assertEqual(d.depth, 2)
            self.assertEqual(d.complexity, 1 + n_fields)
        return _t
    setattr(TestExpandedGraphQLSecurityMatrices, f"test_fragment_spread_cost_{_fi:02d}", _mk_frag_depth(_fi))


if __name__ == "__main__":
    unittest.main()
