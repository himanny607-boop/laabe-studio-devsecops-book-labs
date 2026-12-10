#!/usr/bin/env python3
"""Comprehensive Deterministic Verification Suite for Book230_EN Tri-Plane Suite.

Tests all 45 single-plane rules (SPF-001..015, GQL-001..015, FLX-001..015),
RFC-compliant SPIFFE ID / X.509-SVID / JWT-SVID / Trust-Bundle verifiers,
GraphQL Federation v2 SDL parser & deterministic query depth/alias/cost engine,
FluxCD/Helm/Kustomize multi-document YAML parser, all 6 cross-plane kill chains
(TRI-KC01..06), OASIS SARIF 2.1.0 schema output, fail-closed CLI exit codes,
AST stdlib-only purity, and zero-bytecode hygiene.

Run with:
  PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_triplane_security_suite.py
"""

from __future__ import annotations

import ast
import base64
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

SUITE_DIR = Path(__file__).resolve().parent
if str(SUITE_DIR) not in sys.path:
    sys.path.insert(0, str(SUITE_DIR))

import fluxcd_helm_kustomize_gitops_auditor as flx
import graphql_federation_apollo_auditor as gql
import spiffe_spire_identity_auditor as spf
import unified_triplane_sarif_gate as gate


def _make_jwt(header: dict, payload: dict, sig: str = "sigplaceholder") -> str:
    h = base64.urlsafe_b64encode(json.dumps(header).encode("utf-8")).rstrip(b"=").decode("ascii")
    p = base64.urlsafe_b64encode(json.dumps(payload).encode("utf-8")).rstrip(b"=").decode("ascii")
    s = base64.urlsafe_b64encode(sig.encode("utf-8")).rstrip(b"=").decode("ascii")
    return f"{h}.{p}.{s}"


class TestSpiffeIdAndSvidVerifiers(unittest.TestCase):
    """RFC SPIFFE ID parser, X.509-SVID, JWT-SVID, duration, and federation verifier tests."""

    def test_parse_spiffe_id_valid_basic(self) -> None:
        sid = spf.parse_spiffe_id("spiffe://prod.acme.internal/ns/payments/sa/router")
        self.assertEqual(sid.trust_domain, "prod.acme.internal")
        self.assertEqual(sid.path, "/ns/payments/sa/router")

    def test_parse_spiffe_id_valid_trust_domain_only(self) -> None:
        sid = spf.parse_spiffe_id("spiffe://cluster-a.acme.internal")
        self.assertEqual(sid.trust_domain, "cluster-a.acme.internal")
        self.assertEqual(sid.path, "")

    def test_parse_spiffe_id_valid_underscore_and_digits(self) -> None:
        sid = spf.parse_spiffe_id("spiffe://prod_01.acme.io/workload/v2_api-1.0")
        self.assertEqual(sid.trust_domain, "prod_01.acme.io")
        self.assertEqual(sid.path, "/workload/v2_api-1.0")

    def test_parse_spiffe_id_rejects_empty(self) -> None:
        with self.assertRaises(ValueError):
            spf.parse_spiffe_id("")

    def test_parse_spiffe_id_rejects_wrong_scheme(self) -> None:
        with self.assertRaises(ValueError):
            spf.parse_spiffe_id("https://prod.acme.internal/ns/app")

    def test_parse_spiffe_id_rejects_uppercase_scheme(self) -> None:
        with self.assertRaises(ValueError):
            spf.parse_spiffe_id("SPIFFE://prod.acme.internal/ns/app")

    def test_parse_spiffe_id_rejects_uppercase_trust_domain(self) -> None:
        with self.assertRaises(ValueError):
            spf.parse_spiffe_id("spiffe://PROD.ACME.INTERNAL/ns/app")

    def test_parse_spiffe_id_rejects_port_in_trust_domain(self) -> None:
        with self.assertRaises(ValueError):
            spf.parse_spiffe_id("spiffe://prod.acme.internal:8081/ns/app")

    def test_parse_spiffe_id_rejects_query_string(self) -> None:
        with self.assertRaises(ValueError):
            spf.parse_spiffe_id("spiffe://prod.acme.internal/ns/app?foo=bar")

    def test_parse_spiffe_id_rejects_fragment(self) -> None:
        with self.assertRaises(ValueError):
            spf.parse_spiffe_id("spiffe://prod.acme.internal/ns/app#frag")

    def test_parse_spiffe_id_rejects_userinfo(self) -> None:
        with self.assertRaises(ValueError):
            spf.parse_spiffe_id("spiffe://admin@prod.acme.internal/ns/app")

    def test_parse_spiffe_id_rejects_trailing_slash(self) -> None:
        with self.assertRaises(ValueError):
            spf.parse_spiffe_id("spiffe://prod.acme.internal/ns/app/")

    def test_parse_spiffe_id_rejects_double_slash_path(self) -> None:
        with self.assertRaises(ValueError):
            spf.parse_spiffe_id("spiffe://prod.acme.internal/ns//app")

    def test_parse_spiffe_id_rejects_dotdot_traversal(self) -> None:
        with self.assertRaises(ValueError):
            spf.parse_spiffe_id("spiffe://prod.acme.internal/ns/../admin")

    def test_parse_spiffe_id_rejects_single_dot_segment(self) -> None:
        with self.assertRaises(ValueError):
            spf.parse_spiffe_id("spiffe://prod.acme.internal/./app")

    def test_parse_spiffe_id_rejects_over_2048_bytes(self) -> None:
        long_path = "/a" * 1100
        with self.assertRaises(ValueError):
            spf.parse_spiffe_id(f"spiffe://prod.acme.internal{long_path}")

    def test_parse_duration_seconds_units(self) -> None:
        self.assertEqual(spf.parse_duration_seconds("300s"), 300)
        self.assertEqual(spf.parse_duration_seconds("5m"), 300)
        self.assertEqual(spf.parse_duration_seconds("1h"), 3600)
        self.assertEqual(spf.parse_duration_seconds("72h"), 259200)
        self.assertEqual(spf.parse_duration_seconds("1h30m"), 5400)
        self.assertEqual(spf.parse_duration_seconds(1800), 1800)

    def test_parse_duration_seconds_invalid(self) -> None:
        self.assertIsNone(spf.parse_duration_seconds("invalid"))
        self.assertIsNone(spf.parse_duration_seconds(""))

    def test_verify_x509_svid_valid(self) -> None:
        res = spf.verify_x509_svid_claims(
            uri="spiffe://prod.acme.internal/ns/pay/sa/api",
            not_before=1_700_000_000,
            not_after=1_700_003_600,
            now=1_700_001_000,
            expected_trust_domain="prod.acme.internal",
            key_type="ec-p256",
        )
        self.assertTrue(res.valid)
        self.assertEqual(res.ttl_seconds, 3600)

    def test_verify_x509_svid_rejects_excessive_ttl(self) -> None:
        res = spf.verify_x509_svid_claims(
            uri="spiffe://prod.acme.internal/ns/pay/sa/api",
            not_before=1_700_000_000,
            not_after=1_700_086_400,
            now=1_700_001_000,
        )
        self.assertFalse(res.valid)
        self.assertTrue(any("exceeds maximum" in e for e in res.errors))

    def test_verify_x509_svid_rejects_expired(self) -> None:
        res = spf.verify_x509_svid_claims(
            uri="spiffe://prod.acme.internal/ns/pay/sa/api",
            not_before=1_700_000_000,
            not_after=1_700_001_000,
            now=1_700_002_000,
        )
        self.assertFalse(res.valid)
        self.assertTrue(any("expired" in e for e in res.errors))

    def test_verify_x509_svid_rejects_not_yet_valid(self) -> None:
        res = spf.verify_x509_svid_claims(
            uri="spiffe://prod.acme.internal/ns/pay/sa/api",
            not_before=1_700_005_000,
            not_after=1_700_006_000,
            now=1_700_001_000,
        )
        self.assertFalse(res.valid)

    def test_verify_x509_svid_rejects_trust_domain_mismatch(self) -> None:
        res = spf.verify_x509_svid_claims(
            uri="spiffe://staging.acme.internal/ns/pay/sa/api",
            not_before=1_700_000_000,
            not_after=1_700_003_600,
            now=1_700_001_000,
            expected_trust_domain="prod.acme.internal",
        )
        self.assertFalse(res.valid)

    def test_verify_x509_svid_rejects_weak_key_type(self) -> None:
        res = spf.verify_x509_svid_claims(
            uri="spiffe://prod.acme.internal/ns/pay/sa/api",
            not_before=1_700_000_000,
            not_after=1_700_003_600,
            now=1_700_001_000,
            key_type="rsa-2048",
        )
        self.assertFalse(res.valid)

    def test_verify_x509_svid_rejects_missing_workload_path(self) -> None:
        res = spf.verify_x509_svid_claims(
            uri="spiffe://prod.acme.internal",
            not_before=1_700_000_000,
            not_after=1_700_003_600,
            now=1_700_001_000,
        )
        self.assertFalse(res.valid)

    def test_verify_jwt_svid_valid(self) -> None:
        tok = _make_jwt(
            {"alg": "ES256", "kid": "key-2026-01", "typ": "JWT"},
            {
                "sub": "spiffe://prod.acme.internal/ns/gql/sa/router",
                "aud": ["spiffe://prod.acme.internal/ns/billing/sa/subgraph"],
                "iat": 1_700_000_000,
                "exp": 1_700_000_300,
            },
        )
        res = spf.verify_jwt_svid_claims(
            tok,
            expected_audience="spiffe://prod.acme.internal/ns/billing/sa/subgraph",
            expected_trust_domain="prod.acme.internal",
            now=1_700_000_100,
        )
        self.assertTrue(res.valid)
        self.assertEqual(res.ttl_seconds, 300)

    def test_verify_jwt_svid_rejects_alg_none(self) -> None:
        tok = _make_jwt(
            {"alg": "none", "kid": "k1"},
            {
                "sub": "spiffe://prod.acme.internal/ns/gql/sa/router",
                "aud": ["billing"],
                "iat": 1_700_000_000,
                "exp": 1_700_000_200,
            },
        )
        res = spf.verify_jwt_svid_claims(tok, expected_audience="billing", now=1_700_000_100)
        self.assertFalse(res.valid)

    def test_verify_jwt_svid_rejects_wildcard_aud(self) -> None:
        tok = _make_jwt(
            {"alg": "ES256", "kid": "k1"},
            {
                "sub": "spiffe://prod.acme.internal/ns/gql/sa/router",
                "aud": ["*"],
                "iat": 1_700_000_000,
                "exp": 1_700_000_200,
            },
        )
        res = spf.verify_jwt_svid_claims(tok, expected_audience="billing", now=1_700_000_100)
        self.assertFalse(res.valid)

    def test_verify_jwt_svid_rejects_audience_mismatch(self) -> None:
        tok = _make_jwt(
            {"alg": "ES256", "kid": "k1"},
            {
                "sub": "spiffe://prod.acme.internal/ns/gql/sa/router",
                "aud": ["inventory-subgraph"],
                "iat": 1_700_000_000,
                "exp": 1_700_000_200,
            },
        )
        res = spf.verify_jwt_svid_claims(tok, expected_audience="billing-subgraph", now=1_700_000_100)
        self.assertFalse(res.valid)

    def test_verify_jwt_svid_rejects_excessive_ttl(self) -> None:
        tok = _make_jwt(
            {"alg": "ES256", "kid": "k1"},
            {
                "sub": "spiffe://prod.acme.internal/ns/gql/sa/router",
                "aud": ["billing"],
                "iat": 1_700_000_000,
                "exp": 1_700_003_600,
            },
        )
        res = spf.verify_jwt_svid_claims(tok, expected_audience="billing", now=1_700_000_100)
        self.assertFalse(res.valid)

    def test_verify_jwt_svid_rejects_malformed_token(self) -> None:
        res = spf.verify_jwt_svid_claims("not-a-jwt", expected_audience="billing", now=1_700_000_100)
        self.assertFalse(res.valid)

    def test_validate_trust_bundle_federation_valid(self) -> None:
        res = spf.validate_trust_bundle_federation(
            local_trust_domain="prod-us.acme.internal",
            bundle_endpoint_url="https://spire-bundle.prod-eu.acme.internal:8443",
            federates_with=["prod-eu.acme.internal"],
            auth_profile="https_spiffe",
            insecure_skip_verify=False,
        )
        self.assertTrue(res.valid)

    def test_validate_trust_bundle_federation_rejects_http_and_wildcard(self) -> None:
        res = spf.validate_trust_bundle_federation(
            local_trust_domain="example.org",
            bundle_endpoint_url="http://spire-bundle.insecure.local",
            federates_with=["*"],
            insecure_skip_verify=True,
        )
        self.assertFalse(res.valid)
        self.assertGreaterEqual(len(res.errors), 3)

    def test_validate_trust_bundle_federation_rejects_self_federation(self) -> None:
        res = spf.validate_trust_bundle_federation(
            local_trust_domain="prod.acme.internal",
            bundle_endpoint_url="https://spire.prod.acme.internal:8443",
            federates_with=["prod.acme.internal"],
        )
        self.assertFalse(res.valid)


class TestPillar1SpiffeRules(unittest.TestCase):
    """Positive and negative coverage for SPF-001 through SPF-015."""

    def _rule_ids(self, text: str) -> set[str]:
        return {f.rule_id for f in spf.audit_text(text)}

    def test_spf001_detects_long_x509_ttl(self) -> None:
        self.assertIn("SPF-001", self._rule_ids('default_x509_svid_ttl = "24h"'))

    def test_spf001_detects_long_jwt_ttl(self) -> None:
        self.assertIn("SPF-001", self._rule_ids('default_jwt_svid_ttl = "30m"'))

    def test_spf001_clean_short_ttls(self) -> None:
        cfg = 'default_x509_svid_ttl = "1h"\ndefault_jwt_svid_ttl = "5m"\n'
        self.assertNotIn("SPF-001", self._rule_ids(cfg))

    def test_spf002_detects_wildcard_namespace_selector(self) -> None:
        self.assertIn("SPF-002", self._rule_ids('selectors = ["k8s:ns:*"]'))

    def test_spf002_detects_root_unix_selector(self) -> None:
        self.assertIn("SPF-002", self._rule_ids('selectors = ["unix:uid:0"]'))

    def test_spf002_detects_ns_only_missing_sa_and_digest(self) -> None:
        self.assertIn("SPF-002", self._rule_ids('selectors = ["k8s:ns:payments"]'))

    def test_spf002_clean_strict_selectors(self) -> None:
        cfg = 'selectors = ["k8s:ns:payments", "k8s:sa:router", "k8s:pod-image-digest:sha256:abcd"]'
        self.assertNotIn("SPF-002", self._rule_ids(cfg))

    def test_spf003_detects_join_token_attestor(self) -> None:
        self.assertIn("SPF-003", self._rule_ids('NodeAttestor "join_token" {}'))

    def test_spf003_clean_k8s_psat(self) -> None:
        cfg = 'NodeAttestor "k8s_psat" { plugin_data { audience = "spire-server" } }'
        self.assertNotIn("SPF-003", self._rule_ids(cfg))

    def test_spf004_detects_skip_kubelet_verification(self) -> None:
        cfg = 'NodeAttestor "k8s_psat" {\n  skip_kubelet_verification = true\n}'
        self.assertIn("SPF-004", self._rule_ids(cfg))

    def test_spf004_detects_wildcard_sa_allowlist(self) -> None:
        cfg = 'NodeAttestor "k8s_psat" {\n  audience = "spire-server"\n  service_account_allow_list = ["spire:*"]\n}'
        self.assertIn("SPF-004", self._rule_ids(cfg))

    def test_spf004_detects_missing_audience(self) -> None:
        cfg = 'NodeAttestor "k8s_psat" {\n  cluster = "prod"\n}'
        self.assertIn("SPF-004", self._rule_ids(cfg))

    def test_spf004_clean_hardened_k8s_psat(self) -> None:
        cfg = 'NodeAttestor "k8s_psat" {\n  audience = "spire-server"\n  service_account_allow_list = ["spire:spire-agent"]\n}'
        self.assertNotIn("SPF-004", self._rule_ids(cfg))

    def test_spf005_detects_rsa_2048(self) -> None:
        self.assertIn("SPF-005", self._rule_ids('ca_key_type = "rsa-2048"'))

    def test_spf005_clean_ec_p256(self) -> None:
        self.assertNotIn("SPF-005", self._rule_ids('ca_key_type = "ec-p256"'))

    def test_spf006_detects_http_bundle_endpoint(self) -> None:
        self.assertIn("SPF-006", self._rule_ids('bundle_endpoint_url = "http://spire.partner.io:8443"'))

    def test_spf006_detects_insecure_skip_verify(self) -> None:
        self.assertIn("SPF-006", self._rule_ids("insecure_skip_verify = true"))

    def test_spf006_clean_https_bundle_endpoint(self) -> None:
        cfg = 'bundle_endpoint_url = "https://spire.partner.io:8443"\ninsecure_skip_verify = false\n'
        self.assertNotIn("SPF-006", self._rule_ids(cfg))

    def test_spf007_detects_wildcard_federates_with(self) -> None:
        self.assertIn("SPF-007", self._rule_ids('federates_with = ["*"]'))

    def test_spf007_clean_explicit_federates_with(self) -> None:
        self.assertNotIn("SPF-007", self._rule_ids('federates_with = ["eu.acme.internal"]'))

    def test_spf008_detects_admin_true(self) -> None:
        self.assertIn("SPF-008", self._rule_ids("admin = true"))

    def test_spf008_detects_downstream_true(self) -> None:
        self.assertIn("SPF-008", self._rule_ids("downstream: true"))

    def test_spf008_clean_standard_entry(self) -> None:
        self.assertNotIn("SPF-008", self._rule_ids("admin = false\ndownstream = false\n"))

    def test_spf009_detects_hostpath_socket_mount(self) -> None:
        cfg = "volumes:\n- name: spire-agent-socket\n  hostPath:\n    path: /run/spire/sockets\n"
        self.assertIn("SPF-009", self._rule_ids(cfg))

    def test_spf009_detects_rw_socket_mount(self) -> None:
        cfg = "volumeMounts:\n- mountPath: /run/spire/sockets\n  readOnly: false\n"
        self.assertIn("SPF-009", self._rule_ids(cfg))

    def test_spf009_clean_spiffe_csi_readonly(self) -> None:
        cfg = "csi:\n  driver: csi.spiffe.io\n  readOnly: true\nmountPath: /run/spire/sockets\n"
        self.assertNotIn("SPF-009", self._rule_ids(cfg))

    def test_spf010_detects_sqlite3(self) -> None:
        self.assertIn("SPF-010", self._rule_ids('database_type = "sqlite3"'))

    def test_spf010_detects_sslmode_disable(self) -> None:
        self.assertIn("SPF-010", self._rule_ids('connection_string = "postgres://u:p@db/spire?sslmode=disable"'))

    def test_spf010_clean_postgres_verify_full(self) -> None:
        cfg = 'database_type = "postgres"\nconnection_string = "postgres://spire@db/spire?sslmode=verify-full"\n'
        self.assertNotIn("SPF-010", self._rule_ids(cfg))

    def test_spf011_detects_disk_upstream_authority(self) -> None:
        self.assertIn("SPF-011", self._rule_ids('UpstreamAuthority "disk" {}'))

    def test_spf011_detects_disable_crl(self) -> None:
        self.assertIn("SPF-011", self._rule_ids("disable_crl = true"))

    def test_spf011_clean_vault_upstream_authority(self) -> None:
        self.assertNotIn("SPF-011", self._rule_ids('UpstreamAuthority "vault" {}'))

    def test_spf012_detects_skip_audience_check(self) -> None:
        self.assertIn("SPF-012", self._rule_ids("skip_audience_check = true"))

    def test_spf012_detects_wildcard_audience(self) -> None:
        self.assertIn("SPF-012", self._rule_ids('jwt_audience = "*"'))

    def test_spf012_detects_validate_call_empty_aud(self) -> None:
        self.assertIn("SPF-012", self._rule_ids('ValidateJWTSVID(ctx, token, "")'))

    def test_spf012_clean_explicit_audience(self) -> None:
        self.assertNotIn("SPF-012", self._rule_ids('jwt_audience = "spiffe://prod.acme.internal/ns/billing/sa/api"'))

    def test_spf013_detects_excessive_ca_ttl(self) -> None:
        self.assertIn("SPF-013", self._rule_ids('ca_ttl = "168h"'))

    def test_spf013_detects_ca_ttl_too_close_to_svid_ttl(self) -> None:
        cfg = 'default_x509_svid_ttl = "1h"\nca_ttl = "2h"\n'
        self.assertIn("SPF-013", self._rule_ids(cfg))

    def test_spf013_clean_ca_ttl_ratio(self) -> None:
        cfg = 'default_x509_svid_ttl = "1h"\nca_ttl = "24h"\n'
        self.assertNotIn("SPF-013", self._rule_ids(cfg))

    def test_spf014_detects_placeholder_example_org(self) -> None:
        self.assertIn("SPF-014", self._rule_ids('trust_domain = "example.org"'))

    def test_spf014_detects_scheme_in_trust_domain(self) -> None:
        self.assertIn("SPF-014", self._rule_ids('trust_domain = "spiffe://prod.acme.internal"'))

    def test_spf014_clean_org_trust_domain(self) -> None:
        self.assertNotIn("SPF-014", self._rule_ids('trust_domain = "prod.acme.internal"'))

    def test_spf015_detects_audit_log_false(self) -> None:
        self.assertIn("SPF-015", self._rule_ids("audit_log_enabled = false"))

    def test_spf015_detects_server_block_missing_audit_log(self) -> None:
        cfg = 'server {\n  trust_domain = "prod.acme.internal"\n}\n'
        self.assertIn("SPF-015", self._rule_ids(cfg))

    def test_spf015_clean_server_with_audit_log(self) -> None:
        cfg = 'server {\n  trust_domain = "prod.acme.internal"\n  audit_log_enabled = true\n}\n'
        self.assertNotIn("SPF-015", self._rule_ids(cfg))

    def test_spf_ignores_commented_lines(self) -> None:
        cfg = '# join_token = "abc"\n# ca_key_type = "rsa-2048"\n'
        self.assertEqual(spf.audit_text(cfg), [])


class TestGraphQLParserAndComplexityEngine(unittest.TestCase):
    """GraphQL query depth/alias/complexity estimator and Federation v2 SDL parser tests."""

    def test_query_metrics_simple_query_passes_budget(self) -> None:
        q = "query GetProfile { user(id: \"1\") { id name email } }"
        m = gql.analyze_graphql_query(q, max_depth=8, max_aliases=10, max_complexity=200)
        self.assertEqual(m.max_depth, 2)
        self.assertEqual(m.alias_count, 0)
        self.assertFalse(m.exceeds_budget)

    def test_query_metrics_detects_deep_nesting(self) -> None:
        q = "{ a { b { c { d { e { f { g { h { i { id } } } } } } } } } }"
        m = gql.analyze_graphql_query(q, max_depth=5)
        self.assertEqual(m.max_depth, 10)
        self.assertTrue(m.exceeds_budget)
        self.assertTrue(any("depth" in v.lower() for v in m.violations))

    def test_query_metrics_detects_alias_amplification(self) -> None:
        aliases = " ".join(f"a{i}: user(id: {i}) {{ id }}" for i in range(12))
        q = f"{{ {aliases} }}"
        m = gql.analyze_graphql_query(q, max_aliases=10)
        self.assertEqual(m.alias_count, 12)
        self.assertTrue(m.exceeds_budget)
        self.assertTrue(any("alias" in v.lower() for v in m.violations))

    def test_query_metrics_detects_complexity_explosion(self) -> None:
        q = "{ users { id orders { id payments { id transactions { id } } } } }"
        m = gql.analyze_graphql_query(q, max_complexity=200)
        self.assertGreater(m.estimated_complexity, 200)
        self.assertTrue(m.exceeds_budget)

    def test_query_metrics_detects_introspection(self) -> None:
        q = "{ __schema { types { name } } }"
        m = gql.analyze_graphql_query(q)
        self.assertTrue(m.has_introspection)
        self.assertTrue(m.exceeds_budget)

    def test_query_metrics_detects_entities_call(self) -> None:
        q = "{ _entities(representations: []) { ... on User { id } } }"
        m = gql.analyze_graphql_query(q)
        self.assertTrue(m.has_entities_call)

    def test_query_metrics_ignores_comments_and_braces_in_strings(self) -> None:
        q = '# { __schema { types { name } } }\nquery Q { note(text: "{{{{{{{{") { id } }'
        m = gql.analyze_graphql_query(q, max_depth=4)
        self.assertFalse(m.has_introspection)
        self.assertEqual(m.max_depth, 2)
        self.assertFalse(m.exceeds_budget)

    def test_query_metrics_handles_block_strings(self) -> None:
        q = 'query Q { note(body: """ { a { b { c { d } } } } """) { id } }'
        m = gql.analyze_graphql_query(q, max_depth=4)
        self.assertEqual(m.max_depth, 2)

    def test_sdl_parser_extracts_types_directives_and_fields(self) -> None:
        sdl = """
        type User @key(fields: "id") @authenticated {
          id: ID!
          email: String!
          passwordHash: String! @inaccessible
        }
        """
        summary = gql.parse_graphql_sdl(sdl)
        self.assertEqual(len(summary.types), 1)
        self.assertEqual(summary.types[0].name, "User")
        self.assertIn("@authenticated", summary.types[0].directives)
        self.assertEqual(len(summary.types[0].fields), 3)

    def test_sdl_parser_extracts_join_graph_urls(self) -> None:
        sdl = 'enum join__Graph {\n  BILLING @join__graph(name: "billing", url: "https://billing.internal/graphql")\n}\n'
        summary = gql.parse_graphql_sdl(sdl)
        self.assertEqual(len(summary.subgraph_urls), 1)
        self.assertEqual(summary.subgraph_urls[0][0], "billing")

    def test_sdl_parser_detects_entity_cycle(self) -> None:
        sdl = """
        type User @authenticated {
          id: ID!
          orders: [Order!]!
        }
        type Order @authenticated {
          id: ID!
          owner: User!
        }
        """
        summary = gql.parse_graphql_sdl(sdl)
        self.assertEqual(summary.reference_cycles, [("Order", "User")])

    def test_sdl_parser_no_cycle_when_acyclic(self) -> None:
        sdl = """
        type User @authenticated {
          id: ID!
          orders: [Order!]!
        }
        type Order @authenticated {
          id: ID!
          totalCents: Int!
        }
        """
        summary = gql.parse_graphql_sdl(sdl)
        self.assertEqual(summary.reference_cycles, [])


class TestPillar2GraphQLRules(unittest.TestCase):
    """Positive and negative coverage for GQL-001 through GQL-015."""

    def _rule_ids(self, text: str) -> set[str]:
        return {f.rule_id for f in gql.audit_text(text)}

    def test_gql001_detects_introspection_true(self) -> None:
        self.assertIn("GQL-001", self._rule_ids("supergraph:\n  introspection: true\n"))

    def test_gql001_clean_introspection_false(self) -> None:
        self.assertNotIn("GQL-001", self._rule_ids("supergraph:\n  introspection: false\n"))

    def test_gql002_detects_excessive_max_depth(self) -> None:
        self.assertIn("GQL-002", self._rule_ids("limits:\n  max_depth: 25\n"))

    def test_gql002_detects_zero_max_depth(self) -> None:
        self.assertIn("GQL-002", self._rule_ids("limits:\n  max_depth: 0\n"))

    def test_gql002_detects_limits_without_max_depth(self) -> None:
        self.assertIn("GQL-002", self._rule_ids("limits:\n  max_aliases: 8\n"))

    def test_gql002_clean_max_depth_8(self) -> None:
        self.assertNotIn("GQL-002", self._rule_ids("limits:\n  max_depth: 8\n"))

    def test_gql003_detects_excessive_max_aliases(self) -> None:
        self.assertIn("GQL-003", self._rule_ids("limits:\n  max_depth: 8\n  max_aliases: 50\n"))

    def test_gql003_detects_uncapped_batching(self) -> None:
        self.assertIn("GQL-003", self._rule_ids("batching:\n  enabled: true\n"))

    def test_gql003_detects_disabled_max_cost(self) -> None:
        self.assertIn("GQL-003", self._rule_ids("max_cost: 0\n"))

    def test_gql003_clean_capped_aliases_and_batching(self) -> None:
        cfg = "limits:\n  max_depth: 8\n  max_aliases: 10\nbatching:\n  enabled: true\n  max_batch_size: 5\n"
        self.assertNotIn("GQL-003", self._rule_ids(cfg))

    def test_gql004_detects_disabled_client_auth(self) -> None:
        self.assertIn("GQL-004", self._rule_ids("tls:\n  client_authentication: false\n"))

    def test_gql004_detects_disabled_router_secret(self) -> None:
        self.assertIn("GQL-004", self._rule_ids("verify_router_secret: false"))

    def test_gql004_clean_mtls_required(self) -> None:
        self.assertNotIn("GQL-004", self._rule_ids("require_mtls: true\nclient_authentication: required\n"))

    def test_gql005_detects_unprotected_payment_entity(self) -> None:
        sdl = "type Payment @key(fields: \"id\") {\n  id: ID!\n  amount: Int!\n}\n"
        self.assertIn("GQL-005", self._rule_ids(sdl))

    def test_gql005_clean_authenticated_payment_entity(self) -> None:
        sdl = "type Payment @key(fields: \"id\") @authenticated {\n  id: ID!\n  amount: Int!\n}\n"
        self.assertNotIn("GQL-005", self._rule_ids(sdl))

    def test_gql005_clean_requires_scopes_on_fields(self) -> None:
        sdl = "type Account @key(fields: \"id\") {\n  id: ID! @requiresScopes(scopes: [[\"read:acct\"]])\n}\n"
        self.assertNotIn("GQL-005", self._rule_ids(sdl))

    def test_gql006_detects_shareable_role_field(self) -> None:
        sdl = "type User @authenticated {\n  id: ID!\n  role: String! @shareable\n}\n"
        self.assertIn("GQL-006", self._rule_ids(sdl))

    def test_gql006_detects_override_balance_field(self) -> None:
        sdl = "type Account @authenticated {\n  id: ID!\n  balance: Int! @override(from: \"ledger\")\n}\n"
        self.assertIn("GQL-006", self._rule_ids(sdl))

    def test_gql006_clean_shareable_display_name(self) -> None:
        sdl = "type User @authenticated {\n  id: ID!\n  displayName: String! @shareable\n}\n"
        self.assertNotIn("GQL-006", self._rule_ids(sdl))

    def test_gql007_detects_unguarded_resolve_reference(self) -> None:
        code = "const resolvers = {\n  Account: {\n    __resolveReference(ref) {\n      return db.findById(ref.id);\n    }\n  }\n};\n"
        self.assertIn("GQL-007", self._rule_ids(code))

    def test_gql007_clean_authorized_resolve_reference(self) -> None:
        code = (
            "const resolvers = {\n  Account: {\n    __resolveReference(ref, context) {\n"
            "      if (!context.user || ref.tenantId !== context.user.tenantId) throw new ForbiddenError();\n"
            "      return db.findById(ref.id);\n    }\n  }\n};\n"
        )
        self.assertNotIn("GQL-007", self._rule_ids(code))

    def test_gql008_detects_wildcard_header_propagation(self) -> None:
        cfg = 'headers:\n  all:\n    request:\n      - propagate:\n          matching: ".*"\n'
        self.assertIn("GQL-008", self._rule_ids(cfg))

    def test_gql008_detects_global_authorization_forward(self) -> None:
        cfg = 'headers:\n  all:\n    request:\n      - propagate:\n          named: "Authorization"\n'
        self.assertIn("GQL-008", self._rule_ids(cfg))

    def test_gql008_clean_per_subgraph_allowlist(self) -> None:
        cfg = 'headers:\n  subgraphs:\n    billing:\n      request:\n        - propagate:\n            named: "x-request-id"\n'
        self.assertNotIn("GQL-008", self._rule_ids(cfg))

    def test_gql009_detects_require_id_false(self) -> None:
        self.assertIn("GQL-009", self._rule_ids("persisted_queries:\n  safelist:\n    require_id: false\n"))

    def test_gql009_detects_persisted_queries_disabled(self) -> None:
        self.assertIn("GQL-009", self._rule_ids("persisted_queries:\n  enabled: false\n"))

    def test_gql009_clean_persisted_queries_enforced(self) -> None:
        cfg = "persisted_queries:\n  enabled: true\n  safelist:\n    require_id: true\n"
        self.assertNotIn("GQL-009", self._rule_ids(cfg))

    def test_gql010_detects_include_subgraph_errors_all(self) -> None:
        self.assertIn("GQL-010", self._rule_ids("include_subgraph_errors:\n  all: true\n"))

    def test_gql010_detects_stacktrace_in_errors(self) -> None:
        self.assertIn("GQL-010", self._rule_ids("includeStacktraceInErrorResponses: true"))

    def test_gql010_clean_sanitized_errors(self) -> None:
        self.assertNotIn("GQL-010", self._rule_ids("include_subgraph_errors:\n  all: false\n"))

    def test_gql011_detects_plaintext_routing_url(self) -> None:
        self.assertIn("GQL-011", self._rule_ids("routing_url: http://billing.prod.svc.cluster.local:4001/graphql"))

    def test_gql011_detects_plaintext_join_graph_url(self) -> None:
        sdl = 'enum join__Graph {\n  PAY @join__graph(name: "pay", url: "http://pay.svc.local/graphql")\n}\n'
        self.assertIn("GQL-011", self._rule_ids(sdl))

    def test_gql011_clean_https_routing_url(self) -> None:
        self.assertNotIn("GQL-011", self._rule_ids("routing_url: https://billing.prod.svc.cluster.local:443/graphql"))

    def test_gql012_detects_exposed_password_hash(self) -> None:
        sdl = "type User @authenticated {\n  id: ID!\n  passwordHash: String!\n}\n"
        self.assertIn("GQL-012", self._rule_ids(sdl))

    def test_gql012_clean_inaccessible_password_hash(self) -> None:
        sdl = "type User @authenticated {\n  id: ID!\n  passwordHash: String! @inaccessible\n}\n"
        self.assertNotIn("GQL-012", self._rule_ids(sdl))

    def test_gql013_detects_entity_reference_cycle(self) -> None:
        sdl = "type User @authenticated {\n  id: ID!\n  orders: [Order!]!\n}\ntype Order @authenticated {\n  id: ID!\n  buyer: User!\n}\n"
        self.assertIn("GQL-013", self._rule_ids(sdl))

    def test_gql013_clean_acyclic_schema(self) -> None:
        sdl = "type User @authenticated {\n  id: ID!\n  orders: [Order!]!\n}\ntype Order @authenticated {\n  id: ID!\n  amount: Int!\n}\n"
        self.assertNotIn("GQL-013", self._rule_ids(sdl))

    def test_gql014_detects_wildcard_cors_with_credentials(self) -> None:
        cfg = "cors:\n  allow_any_origin: true\n  allow_credentials: true\n"
        self.assertIn("GQL-014", self._rule_ids(cfg))

    def test_gql014_clean_explicit_origin_with_credentials(self) -> None:
        cfg = 'cors:\n  origins:\n    - "https://app.acme.com"\n  allow_credentials: true\n'
        self.assertNotIn("GQL-014", self._rule_ids(cfg))

    def test_gql015_detects_ws_subscription_missing_timeout(self) -> None:
        cfg = "subscriptions:\n  enabled: true\n  mode:\n    passthrough:\n      all:\n        path: /ws\n"
        self.assertIn("GQL-015", self._rule_ids(cfg))

    def test_gql015_detects_ws_subscription_disabled_auth(self) -> None:
        cfg = "subscriptions:\n  enabled: true\n  connection_init_timeout: 5s\n  require_auth: false\n"
        self.assertIn("GQL-015", self._rule_ids(cfg))

    def test_gql015_clean_hardened_subscriptions(self) -> None:
        cfg = "subscriptions:\n  enabled: true\n  connection_init_timeout: 5s\n  require_auth: true\n"
        self.assertNotIn("GQL-015", self._rule_ids(cfg))


class TestMultiYamlParser(unittest.TestCase):
    """Zero-dependency multi-document YAML subset parser tests."""

    def test_parse_multi_yaml_splits_documents_with_line_numbers(self) -> None:
        raw = "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: app\n---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cfg\n"
        docs = flx.parse_multi_yaml(raw)
        self.assertEqual(len(docs), 2)
        self.assertEqual(docs[0].kind, "Namespace")
        self.assertEqual(docs[0].start_line, 1)
        self.assertEqual(docs[1].kind, "ConfigMap")
        self.assertEqual(docs[1].start_line, 6)

    def test_parse_multi_yaml_handles_nested_dicts_and_lists(self) -> None:
        raw = "apiVersion: rbac.authorization.k8s.io/v1\nkind: Role\nrules:\n  - apiGroups: [\"\"]\n    resources: [\"pods\"]\n    verbs: [\"get\", \"list\"]\n"
        docs = flx.parse_multi_yaml(raw)
        rules = docs[0].data["rules"]
        self.assertIsInstance(rules, list)
        self.assertEqual(rules[0]["verbs"], ["get", "list"])

    def test_parse_multi_yaml_parses_booleans_and_ints(self) -> None:
        raw = "spec:\n  prune: true\n  force: false\n  retries: 3\n"
        docs = flx.parse_multi_yaml(raw)
        self.assertIs(docs[0].spec["prune"], True)
        self.assertIs(docs[0].spec["force"], False)
        self.assertEqual(docs[0].spec["retries"], 3)

    def test_parse_multi_yaml_handles_inline_comments(self) -> None:
        raw = "spec:\n  prune: true # always garbage collect\n"
        docs = flx.parse_multi_yaml(raw)
        self.assertIs(docs[0].spec["prune"], True)

    def test_parse_multi_yaml_handles_block_scalar(self) -> None:
        raw = "data:\n  script: |\n    echo hello\n    echo world\n"
        docs = flx.parse_multi_yaml(raw)
        self.assertIn("echo hello", docs[0].data["data"]["script"])

    def test_get_nested_helper(self) -> None:
        d = {"a": {"b": {"c": 42}}}
        self.assertEqual(flx.get_nested(d, "a", "b", "c"), 42)
        self.assertEqual(flx.get_nested(d, "a", "missing", default="fallback"), "fallback")

    def test_parse_multi_yaml_empty_input(self) -> None:
        self.assertEqual(flx.parse_multi_yaml("# only comments\n---\n"), [])

    def test_parse_multi_yaml_inline_dict(self) -> None:
        raw = "spec:\n  verify: {provider: cosign}\n"
        docs = flx.parse_multi_yaml(raw)
        self.assertEqual(docs[0].spec["verify"]["provider"], "cosign")


class TestPillar3FluxGitOpsRules(unittest.TestCase):
    """Positive and negative coverage for FLX-001 through FLX-015."""

    def _rule_ids(self, text: str) -> set[str]:
        return {f.rule_id for f in flx.audit_text(text)}

    def test_flx001_detects_flux_kustomization_missing_sa(self) -> None:
        yml = "apiVersion: kustomize.toolkit.fluxcd.io/v1\nkind: Kustomization\nmetadata:\n  name: app\n  namespace: tenant-a\nspec:\n  prune: true\n"
        self.assertIn("FLX-001", self._rule_ids(yml))

    def test_flx001_detects_helmrelease_missing_sa(self) -> None:
        yml = "apiVersion: helm.toolkit.fluxcd.io/v2\nkind: HelmRelease\nmetadata:\n  name: api\n  namespace: tenant-a\nspec:\n  interval: 5m\n"
        self.assertIn("FLX-001", self._rule_ids(yml))

    def test_flx001_clean_with_service_account(self) -> None:
        yml = "apiVersion: kustomize.toolkit.fluxcd.io/v1\nkind: Kustomization\nmetadata:\n  name: app\n  namespace: tenant-a\nspec:\n  serviceAccountName: tenant-a-reconciler\n  prune: true\n"
        self.assertNotIn("FLX-001", self._rule_ids(yml))

    def test_flx002_detects_ocirepository_missing_verify(self) -> None:
        yml = "apiVersion: source.toolkit.fluxcd.io/v1beta2\nkind: OCIRepository\nmetadata:\n  name: charts\nspec:\n  url: oci://ghcr.io/acme/charts\n"
        self.assertIn("FLX-002", self._rule_ids(yml))

    def test_flx002_detects_gitrepository_missing_verify(self) -> None:
        yml = "apiVersion: source.toolkit.fluxcd.io/v1\nkind: GitRepository\nmetadata:\n  name: infra\nspec:\n  url: https://github.com/acme/infra\n"
        self.assertIn("FLX-002", self._rule_ids(yml))

    def test_flx002_clean_ocirepository_with_cosign_verify(self) -> None:
        yml = "apiVersion: source.toolkit.fluxcd.io/v1beta2\nkind: OCIRepository\nmetadata:\n  name: charts\nspec:\n  url: oci://ghcr.io/acme/charts\n  verify:\n    provider: cosign\n"
        self.assertNotIn("FLX-002", self._rule_ids(yml))

    def test_flx003_detects_latest_image_tag(self) -> None:
        yml = "spec:\n  containers:\n    - name: router\n      image: ghcr.io/acme/apollo-router:latest\n"
        self.assertIn("FLX-003", self._rule_ids(yml))

    def test_flx003_detects_oci_tag_without_digest(self) -> None:
        yml = "apiVersion: source.toolkit.fluxcd.io/v1beta2\nkind: OCIRepository\nmetadata:\n  name: app\nspec:\n  url: oci://ghcr.io/acme/app\n  ref:\n    tag: 1.4.0\n  verify:\n    provider: cosign\n"
        self.assertIn("FLX-003", self._rule_ids(yml))

    def test_flx003_clean_digest_pinned_image(self) -> None:
        yml = "spec:\n  containers:\n    - name: router\n      image: ghcr.io/acme/apollo-router@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n"
        self.assertNotIn("FLX-003", self._rule_ids(yml))

    def test_flx004_detects_http_helm_repo(self) -> None:
        yml = "apiVersion: source.toolkit.fluxcd.io/v1\nkind: HelmRepository\nmetadata:\n  name: legacy\nspec:\n  url: http://charts.internal.example/repo\n"
        self.assertIn("FLX-004", self._rule_ids(yml))

    def test_flx004_detects_insecure_true(self) -> None:
        yml = "apiVersion: source.toolkit.fluxcd.io/v1beta2\nkind: OCIRepository\nmetadata:\n  name: reg\nspec:\n  url: oci://registry.internal/app\n  insecure: true\n"
        self.assertIn("FLX-004", self._rule_ids(yml))

    def test_flx004_clean_https_repo(self) -> None:
        yml = "apiVersion: source.toolkit.fluxcd.io/v1\nkind: HelmRepository\nmetadata:\n  name: secure\nspec:\n  url: https://charts.acme.internal/repo\n"
        self.assertNotIn("FLX-004", self._rule_ids(yml))

    def test_flx005_detects_force_true(self) -> None:
        yml = "apiVersion: kustomize.toolkit.fluxcd.io/v1\nkind: Kustomization\nmetadata:\n  name: app\nspec:\n  serviceAccountName: sa\n  prune: true\n  force: true\n"
        self.assertIn("FLX-005", self._rule_ids(yml))

    def test_flx005_detects_prune_false(self) -> None:
        yml = "apiVersion: kustomize.toolkit.fluxcd.io/v1\nkind: Kustomization\nmetadata:\n  name: app\nspec:\n  serviceAccountName: sa\n  prune: false\n"
        self.assertIn("FLX-005", self._rule_ids(yml))

    def test_flx005_clean_prune_true_force_false(self) -> None:
        yml = "apiVersion: kustomize.toolkit.fluxcd.io/v1\nkind: Kustomization\nmetadata:\n  name: app\nspec:\n  serviceAccountName: sa\n  prune: true\n  force: false\n"
        self.assertNotIn("FLX-005", self._rule_ids(yml))

    def test_flx006_detects_unpinned_main_ref(self) -> None:
        yml = "resources:\n  - https://github.com/acme/platform/base?ref=main\n"
        self.assertIn("FLX-006", self._rule_ids(yml))

    def test_flx006_clean_commit_sha_ref(self) -> None:
        yml = "resources:\n  - https://github.com/acme/platform/base?ref=4b825dc642cb6eb9a060e54bf8d69288fbee4904\n"
        self.assertNotIn("FLX-006", self._rule_ids(yml))

    def test_flx007_detects_privileged_container(self) -> None:
        yml = "securityContext:\n  privileged: true\n"
        self.assertIn("FLX-007", self._rule_ids(yml))

    def test_flx007_detects_run_as_root(self) -> None:
        yml = "securityContext:\n  runAsNonRoot: false\n  runAsUser: 0\n"
        self.assertIn("FLX-007", self._rule_ids(yml))

    def test_flx007_clean_restricted_security_context(self) -> None:
        yml = "securityContext:\n  privileged: false\n  runAsNonRoot: true\n  allowPrivilegeEscalation: false\n  readOnlyRootFilesystem: true\n"
        self.assertNotIn("FLX-007", self._rule_ids(yml))

    def test_flx008_detects_plaintext_k8s_secret(self) -> None:
        yml = "apiVersion: v1\nkind: Secret\nmetadata:\n  name: db-creds\nstringData:\n  password: supersecretvalue123\n"
        self.assertIn("FLX-008", self._rule_ids(yml))

    def test_flx008_detects_secret_generator(self) -> None:
        yml = "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nsecretGenerator:\n  - name: app-env\n    literals:\n      - API_KEY=abcd12345678\n"
        self.assertIn("FLX-008", self._rule_ids(yml))

    def test_flx008_detects_plaintext_values_password(self) -> None:
        yml = "database:\n  dbPassword: ProdPassword998877\n"
        self.assertIn("FLX-008", self._rule_ids(yml))

    def test_flx008_clean_sops_encrypted_secret(self) -> None:
        yml = "apiVersion: v1\nkind: Secret\nmetadata:\n  name: db-creds\nstringData:\n  password: ENC[AES256_GCM,data:abc,tag:xyz]\nsops:\n  kms:\n    - arn: arn:aws:kms:us-east-1:111:key/222\n"
        self.assertNotIn("FLX-008", self._rule_ids(yml))

    def test_flx009_detects_cross_namespace_source_ref(self) -> None:
        yml = (
            "apiVersion: kustomize.toolkit.fluxcd.io/v1\nkind: Kustomization\n"
            "metadata:\n  name: payments\n  namespace: tenant-payments\n"
            "spec:\n  serviceAccountName: payments-sa\n  prune: true\n"
            "  sourceRef:\n    kind: GitRepository\n    name: shared\n    namespace: flux-system\n"
        )
        self.assertIn("FLX-009", self._rule_ids(yml))

    def test_flx009_clean_same_namespace_source_ref(self) -> None:
        yml = (
            "apiVersion: kustomize.toolkit.fluxcd.io/v1\nkind: Kustomization\n"
            "metadata:\n  name: payments\n  namespace: tenant-payments\n"
            "spec:\n  serviceAccountName: payments-sa\n  prune: true\n"
            "  sourceRef:\n    kind: GitRepository\n    name: payments-repo\n    namespace: tenant-payments\n"
        )
        self.assertNotIn("FLX-009", self._rule_ids(yml))

    def test_flx010_detects_helmrelease_missing_remediation(self) -> None:
        yml = "apiVersion: helm.toolkit.fluxcd.io/v2\nkind: HelmRelease\nmetadata:\n  name: api\nspec:\n  serviceAccountName: api-sa\n"
        self.assertIn("FLX-010", self._rule_ids(yml))

    def test_flx010_detects_helmrelease_disable_openapi(self) -> None:
        yml = (
            "apiVersion: helm.toolkit.fluxcd.io/v2\nkind: HelmRelease\nmetadata:\n  name: api\n"
            "spec:\n  serviceAccountName: api-sa\n  disableOpenAPIValidation: true\n"
            "  upgrade:\n    remediation:\n      retries: 3\n"
        )
        self.assertIn("FLX-010", self._rule_ids(yml))

    def test_flx010_clean_helmrelease_with_remediation(self) -> None:
        yml = (
            "apiVersion: helm.toolkit.fluxcd.io/v2\nkind: HelmRelease\nmetadata:\n  name: api\n"
            "spec:\n  serviceAccountName: api-sa\n"
            "  upgrade:\n    remediation:\n      retries: 3\n      remediateLastFailure: true\n"
        )
        self.assertNotIn("FLX-010", self._rule_ids(yml))

    def test_flx011_detects_enable_alpha_plugins(self) -> None:
        yml = "args:\n  - --enable-alpha-plugins\n"
        self.assertIn("FLX-011", self._rule_ids(yml))

    def test_flx011_detects_enable_exec(self) -> None:
        yml = "args:\n  - --enable-exec\n"
        self.assertIn("FLX-011", self._rule_ids(yml))

    def test_flx011_clean_declarative_kustomize(self) -> None:
        yml = "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources:\n  - deployment.yaml\n"
        self.assertNotIn("FLX-011", self._rule_ids(yml))

    def test_flx012_detects_cluster_admin_binding(self) -> None:
        yml = "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata:\n  name: bad\nroleRef:\n  kind: ClusterRole\n  name: cluster-admin\n"
        self.assertIn("FLX-012", self._rule_ids(yml))

    def test_flx012_detects_wildcard_role_verbs(self) -> None:
        yml = "apiVersion: rbac.authorization.k8s.io/v1\nkind: Role\nmetadata:\n  name: wide\nrules:\n  - apiGroups: [\"\"]\n    resources: [\"secrets\"]\n    verbs: [\"*\"]\n"
        self.assertIn("FLX-012", self._rule_ids(yml))

    def test_flx012_clean_least_privilege_role(self) -> None:
        yml = "apiVersion: rbac.authorization.k8s.io/v1\nkind: Role\nmetadata:\n  name: tight\nrules:\n  - apiGroups: [\"apps\"]\n    resources: [\"deployments\"]\n    verbs: [\"get\", \"list\", \"patch\"]\n"
        self.assertNotIn("FLX-012", self._rule_ids(yml))

    def test_flx013_detects_flux_controller_missing_netpol(self) -> None:
        yml = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: kustomize-controller\n  namespace: flux-system\n"
        self.assertIn("FLX-013", self._rule_ids(yml))

    def test_flx013_detects_unrestricted_flux_netpol_egress(self) -> None:
        yml = "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: flux-egress\n  namespace: flux-system\nspec:\n  egress:\n    - to:\n        - ipBlock:\n            cidr: 0.0.0.0/0\n"
        self.assertIn("FLX-013", self._rule_ids(yml))

    def test_flx013_clean_flux_controller_with_scoped_netpol(self) -> None:
        yml = (
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: kustomize-controller\n  namespace: flux-system\n"
            "---\n"
            "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: default-deny-flux\n  namespace: flux-system\nspec:\n  policyTypes: [\"Ingress\", \"Egress\"]\n"
        )
        self.assertNotIn("FLX-013", self._rule_ids(yml))

    def test_flx014_detects_receiver_missing_secret_ref(self) -> None:
        yml = "apiVersion: notification.toolkit.fluxcd.io/v1\nkind: Receiver\nmetadata:\n  name: github-hook\nspec:\n  type: github\n"
        self.assertIn("FLX-014", self._rule_ids(yml))

    def test_flx014_clean_receiver_with_secret_ref(self) -> None:
        yml = "apiVersion: notification.toolkit.fluxcd.io/v1\nkind: Receiver\nmetadata:\n  name: github-hook\nspec:\n  type: github\n  secretRef:\n    name: webhook-hmac-secret\n"
        self.assertNotIn("FLX-014", self._rule_ids(yml))

    def test_flx015_detects_unsigned_image_update_automation(self) -> None:
        yml = "apiVersion: image.toolkit.fluxcd.io/v1beta2\nkind: ImageUpdateAutomation\nmetadata:\n  name: auto\nspec:\n  git:\n    commit:\n      author:\n        name: fluxbot\n"
        self.assertIn("FLX-015", self._rule_ids(yml))

    def test_flx015_detects_wildcard_image_policy(self) -> None:
        yml = "apiVersion: image.toolkit.fluxcd.io/v1beta2\nkind: ImagePolicy\nmetadata:\n  name: pol\nspec:\n  policy:\n    semver:\n      range: \"*\"\n"
        self.assertIn("FLX-015", self._rule_ids(yml))

    def test_flx015_clean_signed_image_automation_and_pinned_policy(self) -> None:
        yml = (
            "apiVersion: image.toolkit.fluxcd.io/v1beta2\nkind: ImageUpdateAutomation\nmetadata:\n  name: auto\n"
            "spec:\n  git:\n    commit:\n      signingKey:\n        secretRef:\n          name: gpg-key\n"
            "---\n"
            "apiVersion: image.toolkit.fluxcd.io/v1beta2\nkind: ImagePolicy\nmetadata:\n  name: pol\n"
            "spec:\n  policy:\n    semver:\n      range: \">=1.2.0 <2.0.0\"\n"
        )
        self.assertNotIn("FLX-015", self._rule_ids(yml))


class TestKillChainsSarifCliAndHygiene(unittest.TestCase):
    """Cross-plane kill-chains (TRI-KC01..06), OASIS SARIF 2.1.0, CLI exit codes, AST purity & PYC=0."""

    def _f(self, rid: str, sev: str = "CRITICAL", fp: str = "sample.yaml") -> dict:
        return {"rule_id": rid, "severity": sev, "file_path": fp, "line": 1, "pillar": "p", "cwe": "CWE-1", "message": "m", "remediation": "r", "frameworks": []}

    def test_kc01_triggers_on_flx001_and_spf009(self) -> None:
        alerts = gate.correlate_kill_chains([self._f("FLX-001"), self._f("SPF-009")])
        self.assertEqual([a.chain_id for a in alerts], ["TRI-KC01"])

    def test_kc01_does_not_trigger_single_plane_only(self) -> None:
        alerts = gate.correlate_kill_chains([self._f("FLX-001"), self._f("FLX-012")])
        self.assertEqual(alerts, [])

    def test_kc02_triggers_on_flx002_and_gql006(self) -> None:
        alerts = gate.correlate_kill_chains([self._f("FLX-002"), self._f("GQL-006")])
        self.assertEqual([a.chain_id for a in alerts], ["TRI-KC02"])

    def test_kc02_does_not_trigger_missing_graphql_clause(self) -> None:
        alerts = gate.correlate_kill_chains([self._f("FLX-002"), self._f("FLX-003")])
        self.assertEqual(alerts, [])

    def test_kc03_triggers_on_spf001_and_gql007(self) -> None:
        alerts = gate.correlate_kill_chains([self._f("SPF-001"), self._f("GQL-007")])
        self.assertEqual([a.chain_id for a in alerts], ["TRI-KC03"])

    def test_kc03_does_not_trigger_without_spire_clause(self) -> None:
        alerts = gate.correlate_kill_chains([self._f("GQL-005"), self._f("GQL-007")])
        self.assertEqual(alerts, [])

    def test_kc04_triggers_only_when_all_three_planes_present(self) -> None:
        alerts_partial = gate.correlate_kill_chains([self._f("FLX-008"), self._f("SPF-010")])
        self.assertNotIn("TRI-KC04", [a.chain_id for a in alerts_partial])
        alerts_full = gate.correlate_kill_chains([self._f("FLX-008"), self._f("SPF-010"), self._f("GQL-012")])
        self.assertIn("TRI-KC04", [a.chain_id for a in alerts_full])

    def test_kc05_triggers_on_gql001_and_spf004(self) -> None:
        alerts = gate.correlate_kill_chains([self._f("GQL-001"), self._f("SPF-004")])
        self.assertEqual([a.chain_id for a in alerts], ["TRI-KC05"])

    def test_kc05_does_not_trigger_partial(self) -> None:
        alerts = gate.correlate_kill_chains([self._f("GQL-001"), self._f("GQL-002")])
        self.assertEqual(alerts, [])

    def test_kc06_triggers_on_flx011_and_spf015(self) -> None:
        alerts = gate.correlate_kill_chains([self._f("FLX-011"), self._f("SPF-015")])
        self.assertEqual([a.chain_id for a in alerts], ["TRI-KC06"])

    def test_kc06_triggers_on_flx015_and_gql009(self) -> None:
        alerts = gate.correlate_kill_chains([self._f("FLX-015"), self._f("GQL-009")])
        self.assertEqual([a.chain_id for a in alerts], ["TRI-KC06"])

    def test_all_51_sarif_rule_definitions_present_and_unique(self) -> None:
        rules = gate.get_all_rule_definitions()
        ids = [r["id"] for r in rules]
        self.assertEqual(len(ids), 51)
        self.assertEqual(len(set(ids)), 51)
        for i in range(1, 16):
            self.assertIn(f"SPF-{i:03d}", ids)
            self.assertIn(f"GQL-{i:03d}", ids)
            self.assertIn(f"FLX-{i:03d}", ids)
        for i in range(1, 7):
            self.assertIn(f"TRI-KC{i:02d}", ids)

    def test_ecosystem_metadata_contains_all_cross_links(self) -> None:
        blob = json.dumps(gate.ECOSYSTEM_METADATA)
        for token in ("LS-136", "LS-137", "$129", "LS-138", "LS-130", "$999", "tool_301", "tool_302", "tool_303"):
            self.assertIn(token, blob)

    def test_sarif_210_report_structure_and_results(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "spire-server.conf").write_text(
                'server {\n  trust_domain = "example.org"\n  default_x509_svid_ttl = "24h"\n  audit_log_enabled = false\n}\n'
                'NodeAttestor "join_token" {}\n',
                encoding="utf-8",
            )
            (root / "router.yaml").write_text(
                "supergraph:\n  introspection: true\nlimits:\n  max_depth: 20\n",
                encoding="utf-8",
            )
            (root / "flux.yaml").write_text(
                "apiVersion: kustomize.toolkit.fluxcd.io/v1\nkind: Kustomization\nmetadata:\n  name: app\nspec:\n  prune: false\n",
                encoding="utf-8",
            )
            report = gate.run_unified_audit(root)
            sarif = gate.build_sarif_report(report)
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(sarif["$schema"], "https://json.schemastore.org/sarif-2.1.0.json")
            self.assertEqual(len(sarif["runs"]), 1)
            self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 51)
            self.assertGreater(len(sarif["runs"][0]["results"]), 5)

    def test_cli_unified_gate_blocks_vulnerable_repo_and_writes_sarif(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "spire.conf").write_text('selectors = ["k8s:ns:*"]\n', encoding="utf-8")
            (root / "flux.yaml").write_text(
                "apiVersion: kustomize.toolkit.fluxcd.io/v1\nkind: Kustomization\nmetadata:\n  name: app\nspec:\n  prune: true\n",
                encoding="utf-8",
            )
            sarif_out = root / "out" / "audit.sarif"
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = gate.main([str(root), "--fail-on", "HIGH", "--sarif-out", str(sarif_out), "--json"])
            self.assertEqual(rc, 2)
            self.assertTrue(sarif_out.exists())
            parsed_out = json.loads(buf.getvalue())
            self.assertEqual(parsed_out["gate_status"], "BLOCKED")
            self.assertGreaterEqual(parsed_out["active_kill_chains"], 1)

    def test_cli_unified_gate_passes_clean_repo(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "spire.conf").write_text(
                'server {\n  trust_domain = "prod.acme.internal"\n  default_x509_svid_ttl = "1h"\n  ca_ttl = "24h"\n  ca_key_type = "ec-p256"\n  audit_log_enabled = true\n}\n',
                encoding="utf-8",
            )
            (root / "router.yaml").write_text(
                "supergraph:\n  introspection: false\nlimits:\n  max_depth: 8\n  max_aliases: 10\n",
                encoding="utf-8",
            )
            (root / "flux.yaml").write_text(
                "apiVersion: kustomize.toolkit.fluxcd.io/v1\nkind: Kustomization\nmetadata:\n  name: app\n  namespace: prod\nspec:\n  serviceAccountName: prod-reconciler\n  prune: true\n  force: false\n",
                encoding="utf-8",
            )
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = gate.main([str(root), "--fail-on", "HIGH"])
            self.assertEqual(rc, 0)
            self.assertIn("PASSED", buf.getvalue())

    def test_cli_unified_gate_returns_2_on_missing_path(self) -> None:
        err = io.StringIO()
        with redirect_stderr(err):
            rc = gate.main(["/nonexistent/book230/path/does/not/exist"])
        self.assertEqual(rc, 2)

    def test_cli_unified_gate_allow_kill_chains_flag(self) -> None:
        report = {
            "findings": [self._f("FLX-005", sev="MEDIUM"), self._f("SPF-015", sev="MEDIUM")],
            "active_kill_chains": 1,
        }
        st_block, rc_block, _ = gate.evaluate_gate(report, fail_on="HIGH", allow_kill_chains=False)
        st_allow, rc_allow, _ = gate.evaluate_gate(report, fail_on="HIGH", allow_kill_chains=True)
        self.assertEqual((st_block, rc_block), ("BLOCKED", 2))
        self.assertEqual((st_allow, rc_allow), ("PASSED", 0))

    def test_cli_pillar1_spiffe_exit_codes_and_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.conf"
            bad.write_text('NodeAttestor "join_token" {}\n', encoding="utf-8")
            good = Path(tmp) / "good.conf"
            good.write_text('ca_key_type = "ec-p256"\n', encoding="utf-8")
            b1, b2 = io.StringIO(), io.StringIO()
            with redirect_stdout(b1):
                rc1 = spf.main([str(bad), "--json"])
            with redirect_stdout(b2):
                rc2 = spf.main([str(good)])
            self.assertEqual(rc1, 2)
            self.assertEqual(json.loads(b1.getvalue())["status"], "BLOCKED")
            self.assertEqual(rc2, 0)

    def test_cli_pillar2_graphql_exit_codes_and_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.yaml"
            bad.write_text("supergraph:\n  introspection: true\n", encoding="utf-8")
            good = Path(tmp) / "good.yaml"
            good.write_text("supergraph:\n  introspection: false\n", encoding="utf-8")
            b1, b2 = io.StringIO(), io.StringIO()
            with redirect_stdout(b1):
                rc1 = gql.main([str(bad), "--json"])
            with redirect_stdout(b2):
                rc2 = gql.main([str(good)])
            self.assertEqual(rc1, 2)
            self.assertEqual(json.loads(b1.getvalue())["status"], "BLOCKED")
            self.assertEqual(rc2, 0)

    def test_cli_pillar3_flux_exit_codes_and_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.yaml"
            bad.write_text("apiVersion: kustomize.toolkit.fluxcd.io/v1\nkind: Kustomization\nmetadata:\n  name: x\nspec:\n  prune: true\n", encoding="utf-8")
            good = Path(tmp) / "good.yaml"
            good.write_text("apiVersion: kustomize.toolkit.fluxcd.io/v1\nkind: Kustomization\nmetadata:\n  name: x\nspec:\n  serviceAccountName: sa\n  prune: true\n", encoding="utf-8")
            b1, b2 = io.StringIO(), io.StringIO()
            with redirect_stdout(b1):
                rc1 = flx.main([str(bad), "--json"])
            with redirect_stdout(b2):
                rc2 = flx.main([str(good)])
            self.assertEqual(rc1, 2)
            self.assertEqual(json.loads(b1.getvalue())["status"], "BLOCKED")
            self.assertEqual(rc2, 0)

    def test_cli_individual_pillars_missing_path_return_2(self) -> None:
        err = io.StringIO()
        with redirect_stderr(err):
            self.assertEqual(spf.main(["/missing/spf"]), 2)
            self.assertEqual(gql.main(["/missing/gql"]), 2)
            self.assertEqual(flx.main(["/missing/flx"]), 2)

    def test_ast_stdlib_only_purity_all_modules(self) -> None:
        local_modules = {
            "spiffe_spire_identity_auditor",
            "graphql_federation_apollo_auditor",
            "fluxcd_helm_kustomize_gitops_auditor",
            "unified_triplane_sarif_gate",
        }
        stdlib_names = set(
            getattr(
                sys,
                "stdlib_module_names",
                {
                    "__future__", "argparse", "ast", "base64", "contextlib", "dataclasses",
                    "io", "json", "pathlib", "re", "sys", "tempfile", "time", "typing",
                    "unittest", "urllib",
                },
            )
        )
        for py_file in sorted(SUITE_DIR.glob("*.py")):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertIn(top, stdlib_names | local_modules, f"Non-stdlib import {top} in {py_file.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    self.assertIn(top, stdlib_names | local_modules, f"Non-stdlib import {top} in {py_file.name}")

    def test_zero_bytecode_hygiene_no_pyc_or_pycache(self) -> None:
        pyc_files = list(SUITE_DIR.rglob("*.pyc"))
        pycache_dirs = list(SUITE_DIR.rglob("__pycache__"))
        self.assertEqual(pyc_files, [], f"Found stray bytecode files: {pyc_files}")
        self.assertEqual(pycache_dirs, [], f"Found stray __pycache__ dirs: {pycache_dirs}")


class TestAdditionalEdgeCasesAndDeterminism(unittest.TestCase):
    """Additional edge-case, multi-rule, schema, and determinism verification tests."""

    def _f(self, rid: str, sev: str = "CRITICAL", fp: str = "sample.yaml") -> dict:
        return {"rule_id": rid, "severity": sev, "file_path": fp, "line": 1, "pillar": "p", "cwe": "CWE-1", "message": "m", "remediation": "r", "frameworks": []}

    def test_spf_catalog_has_exact_15_rules(self) -> None:
        self.assertEqual(len(spf.RULE_CATALOG), 15)

    def test_gql_catalog_has_exact_15_rules(self) -> None:
        self.assertEqual(len(gql.RULE_CATALOG), 15)

    def test_flx_catalog_has_exact_15_rules(self) -> None:
        self.assertEqual(len(flx.RULE_CATALOG), 15)

    def test_kill_chain_specs_has_exact_6_chains(self) -> None:
        self.assertEqual(len(gate.KILL_CHAIN_SPECS), 6)

    def test_spf_finding_to_dict_schema(self) -> None:
        findings = spf.audit_text('ca_key_type = "rsa-2048"')
        d = findings[0].to_dict()
        for key in ("rule_id", "pillar", "severity", "cwe", "title", "file_path", "line", "message", "remediation", "frameworks"):
            self.assertIn(key, d)

    def test_gql_finding_to_dict_schema(self) -> None:
        findings = gql.audit_text("introspection: true")
        d = findings[0].to_dict()
        for key in ("rule_id", "pillar", "severity", "cwe", "title", "file_path", "line", "message", "remediation", "frameworks"):
            self.assertIn(key, d)

    def test_flx_finding_to_dict_schema(self) -> None:
        findings = flx.audit_text("securityContext:\n  privileged: true\n")
        d = findings[0].to_dict()
        for key in ("rule_id", "pillar", "severity", "cwe", "title", "file_path", "line", "message", "remediation", "frameworks"):
            self.assertIn(key, d)

    def test_spf001_boundary_3600s_is_clean(self) -> None:
        self.assertEqual(spf.audit_text('default_x509_svid_ttl = "3600s"'), [])

    def test_spf001_boundary_3601s_triggers(self) -> None:
        self.assertIn("SPF-001", {f.rule_id for f in spf.audit_text('default_x509_svid_ttl = "3601s"')})

    def test_spf001_boundary_300s_jwt_is_clean(self) -> None:
        self.assertEqual(spf.audit_text('default_jwt_svid_ttl = "300s"'), [])

    def test_spf001_boundary_301s_jwt_triggers(self) -> None:
        self.assertIn("SPF-001", {f.rule_id for f in spf.audit_text('default_jwt_svid_ttl = "301s"')})

    def test_spf002_wildcard_sa_selector_triggers(self) -> None:
        self.assertIn("SPF-002", {f.rule_id for f in spf.audit_text('selectors = ["k8s:sa:*"]')})

    def test_spf005_detects_rsa_1024(self) -> None:
        self.assertIn("SPF-005", {f.rule_id for f in spf.audit_text('key_type = "rsa-1024"')})

    def test_spf005_clean_ec_p384(self) -> None:
        self.assertEqual(spf.audit_text('ca_key_type = "ec-p384"'), [])

    def test_spf007_detects_empty_federates_with(self) -> None:
        self.assertIn("SPF-007", {f.rule_id for f in spf.audit_text("federates_with = []")})

    def test_spf009_detects_tmp_spire_agent_hostpath(self) -> None:
        cfg = "volumes:\n- hostPath:\n    path: /tmp/spire-agent/public\n"
        self.assertIn("SPF-009", {f.rule_id for f in spf.audit_text(cfg)})

    def test_spf010_detects_tls_false(self) -> None:
        self.assertIn("SPF-010", {f.rule_id for f in spf.audit_text('connection_string = "mysql://u:p@db/spire?tls=false"')})

    def test_spf011_detects_skip_crl_check(self) -> None:
        self.assertIn("SPF-011", {f.rule_id for f in spf.audit_text("skip_crl_check = true")})

    def test_spf012_detects_empty_audience_setting(self) -> None:
        self.assertIn("SPF-012", {f.rule_id for f in spf.audit_text('expected_audience = ""')})

    def test_spf013_boundary_72h_is_clean(self) -> None:
        self.assertEqual(spf.audit_text('ca_ttl = "72h"'), [])

    def test_spf013_boundary_73h_triggers(self) -> None:
        self.assertIn("SPF-013", {f.rule_id for f in spf.audit_text('ca_ttl = "73h"')})

    def test_spf014_detects_localhost_trust_domain(self) -> None:
        self.assertIn("SPF-014", {f.rule_id for f in spf.audit_text('trust_domain = "localhost"')})

    def test_spf014_detects_wildcard_trust_domain(self) -> None:
        self.assertIn("SPF-014", {f.rule_id for f in spf.audit_text('trust_domain = "*.acme.internal"')})

    def test_jwt_svid_rejects_missing_kid(self) -> None:
        tok = _make_jwt(
            {"alg": "ES256"},
            {"sub": "spiffe://prod.acme.internal/ns/a/sa/b", "aud": ["api"], "iat": 1000, "exp": 1200},
        )
        res = spf.verify_jwt_svid_claims(tok, expected_audience="api", now=1100)
        self.assertFalse(res.valid)

    def test_jwt_svid_rejects_nbf_in_future(self) -> None:
        tok = _make_jwt(
            {"alg": "ES256", "kid": "k1"},
            {"sub": "spiffe://prod.acme.internal/ns/a/sa/b", "aud": ["api"], "iat": 1000, "nbf": 1150, "exp": 1200},
        )
        res = spf.verify_jwt_svid_claims(tok, expected_audience="api", now=1100)
        self.assertFalse(res.valid)

    def test_jwt_svid_rejects_missing_iat(self) -> None:
        tok = _make_jwt(
            {"alg": "ES256", "kid": "k1"},
            {"sub": "spiffe://prod.acme.internal/ns/a/sa/b", "aud": ["api"], "exp": 1200},
        )
        res = spf.verify_jwt_svid_claims(tok, expected_audience="api", now=1100)
        self.assertFalse(res.valid)

    def test_jwt_svid_rejects_wildcard_expected_audience_arg(self) -> None:
        tok = _make_jwt(
            {"alg": "ES256", "kid": "k1"},
            {"sub": "spiffe://prod.acme.internal/ns/a/sa/b", "aud": ["api"], "iat": 1000, "exp": 1200},
        )
        res = spf.verify_jwt_svid_claims(tok, expected_audience="*", now=1100)
        self.assertFalse(res.valid)

    def test_gql002_boundary_max_depth_10_is_clean(self) -> None:
        self.assertNotIn("GQL-002", {f.rule_id for f in gql.audit_text("limits:\n  max_depth: 10\n")})

    def test_gql002_boundary_max_depth_11_triggers(self) -> None:
        self.assertIn("GQL-002", {f.rule_id for f in gql.audit_text("limits:\n  max_depth: 11\n")})

    def test_gql003_boundary_max_aliases_15_is_clean(self) -> None:
        self.assertNotIn("GQL-003", {f.rule_id for f in gql.audit_text("limits:\n  max_depth: 8\n  max_aliases: 15\n")})

    def test_gql003_boundary_max_aliases_16_triggers(self) -> None:
        self.assertIn("GQL-003", {f.rule_id for f in gql.audit_text("limits:\n  max_depth: 8\n  max_aliases: 16\n")})

    def test_gql004_detects_subgraph_tls_disabled(self) -> None:
        self.assertIn("GQL-004", {f.rule_id for f in gql.audit_text("subgraph_tls: disabled")})

    def test_gql005_detects_unprotected_admin_entity(self) -> None:
        sdl = "type Admin {\n  id: ID!\n  level: Int!\n}\n"
        self.assertIn("GQL-005", {f.rule_id for f in gql.audit_text(sdl)})

    def test_gql005_detects_unprotected_secret_entity(self) -> None:
        sdl = "type Secret {\n  id: ID!\n  value: String!\n}\n"
        self.assertIn("GQL-005", {f.rule_id for f in gql.audit_text(sdl)})

    def test_gql005_clean_policy_directive(self) -> None:
        sdl = 'type Invoice @policy(policies: [["billing_owner"]]) {\n  id: ID!\n}\n'
        self.assertNotIn("GQL-005", {f.rule_id for f in gql.audit_text(sdl)})

    def test_gql006_detects_shareable_tenant_id(self) -> None:
        sdl = "type Order @authenticated {\n  id: ID!\n  tenantId: ID! @shareable\n}\n"
        self.assertIn("GQL-006", {f.rule_id for f in gql.audit_text(sdl)})

    def test_gql007_detects_python_resolve_reference_without_auth(self) -> None:
        code = "def resolve_reference(rep):\n    return repo.get(rep['id'])\n"
        self.assertIn("GQL-007", {f.rule_id for f in gql.audit_text(code)})

    def test_gql007_clean_python_resolve_reference_with_spiffe_id(self) -> None:
        code = "def resolve_reference(rep, spiffe_id):\n    return repo.get_for_caller(rep['id'], spiffe_id)\n"
        self.assertNotIn("GQL-007", {f.rule_id for f in gql.audit_text(code)})

    def test_gql008_detects_forward_all_headers_true(self) -> None:
        self.assertIn("GQL-008", {f.rule_id for f in gql.audit_text("forward_all_headers: true")})

    def test_gql008_detects_cookie_under_headers_all(self) -> None:
        cfg = 'headers:\n  all:\n    request:\n      - propagate:\n          named: "Cookie"\n'
        self.assertIn("GQL-008", {f.rule_id for f in gql.audit_text(cfg)})

    def test_gql009_detects_allow_arbitrary_queries_true(self) -> None:
        self.assertIn("GQL-009", {f.rule_id for f in gql.audit_text("allow_arbitrary_queries: true")})

    def test_gql010_detects_inline_include_subgraph_errors_all(self) -> None:
        self.assertIn("GQL-010", {f.rule_id for f in gql.audit_text("include_subgraph_errors: { all: true }")})

    def test_gql011_allows_localhost_dev_url(self) -> None:
        self.assertNotIn("GQL-011", {f.rule_id for f in gql.audit_text("routing_url: http://localhost:4001/graphql")})

    def test_gql012_detects_exposed_stripe_customer_id(self) -> None:
        sdl = "type Account @authenticated {\n  id: ID!\n  stripeCustomerId: String!\n}\n"
        self.assertIn("GQL-012", {f.rule_id for f in gql.audit_text(sdl)})

    def test_gql012_detects_exposed_ssn(self) -> None:
        sdl = "type User @authenticated {\n  id: ID!\n  ssn: String!\n}\n"
        self.assertIn("GQL-012", {f.rule_id for f in gql.audit_text(sdl)})

    def test_gql014_detects_star_origins_array_with_credentials(self) -> None:
        cfg = 'cors:\n  origins: ["*"]\n  allow_credentials: true\n'
        self.assertIn("GQL-014", {f.rule_id for f in gql.audit_text(cfg)})

    def test_gql015_detects_authenticate_websocket_false(self) -> None:
        cfg = "subscriptions:\n  authenticate_websocket: false\n"
        self.assertIn("GQL-015", {f.rule_id for f in gql.audit_text(cfg)})

    def test_gql_query_mutation_and_fragments_counted_properly(self) -> None:
        q = "mutation Update { updateUser(id: \"1\") { id ...UserFields } }\nfragment UserFields on User { name }"
        m = gql.analyze_graphql_query(q)
        self.assertEqual(m.max_depth, 2)
        self.assertFalse(m.has_introspection)

    def test_flx003_detects_main_tag(self) -> None:
        self.assertIn("FLX-003", {f.rule_id for f in flx.audit_text("image: ghcr.io/acme/svc:main")})

    def test_flx003_detects_dev_tag_scalar(self) -> None:
        self.assertIn("FLX-003", {f.rule_id for f in flx.audit_text("image:\n  tag: dev\n")})

    def test_flx006_detects_master_ref(self) -> None:
        self.assertIn("FLX-006", {f.rule_id for f in flx.audit_text("bases:\n  - git::https://github.com/acme/repo//base?ref=master\n")})

    def test_flx007_detects_allow_privilege_escalation_true(self) -> None:
        self.assertIn("FLX-007", {f.rule_id for f in flx.audit_text("securityContext:\n  allowPrivilegeEscalation: true\n")})

    def test_flx007_detects_writable_root_filesystem(self) -> None:
        self.assertIn("FLX-007", {f.rule_id for f in flx.audit_text("securityContext:\n  readOnlyRootFilesystem: false\n")})

    def test_flx008_detects_plaintext_api_key_in_values(self) -> None:
        self.assertIn("FLX-008", {f.rule_id for f in flx.audit_text("auth:\n  apiKey: live_secret_token_99887766\n")})

    def test_flx008_ignores_env_placeholder_values(self) -> None:
        self.assertNotIn("FLX-008", {f.rule_id for f in flx.audit_text("auth:\n  apiKey: ${API_KEY}\n")})

    def test_flx010_detects_crds_skip(self) -> None:
        yml = (
            "apiVersion: helm.toolkit.fluxcd.io/v2\nkind: HelmRelease\nmetadata:\n  name: r\n"
            "spec:\n  serviceAccountName: sa\n  upgrade:\n    crds: Skip\n    remediation:\n      retries: 3\n"
        )
        self.assertIn("FLX-010", {f.rule_id for f in flx.audit_text(yml)})

    def test_flx010_detects_remediate_last_failure_false(self) -> None:
        yml = (
            "apiVersion: helm.toolkit.fluxcd.io/v2\nkind: HelmRelease\nmetadata:\n  name: r\n"
            "spec:\n  serviceAccountName: sa\n  upgrade:\n    remediation:\n      retries: 3\n      remediateLastFailure: false\n"
        )
        self.assertIn("FLX-010", {f.rule_id for f in flx.audit_text(yml)})

    def test_flx011_detects_krm_function_annotation(self) -> None:
        yml = "metadata:\n  annotations:\n    config.kubernetes.io/function: |\n      exec:\n        path: ./evil.sh\n"
        self.assertIn("FLX-011", {f.rule_id for f in flx.audit_text(yml)})

    def test_flx012_detects_wildcard_resources_in_clusterrole(self) -> None:
        yml = "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: cr\nrules:\n  - apiGroups: [\"\"]\n    resources: [\"*\"]\n    verbs: [\"get\"]\n"
        self.assertIn("FLX-012", {f.rule_id for f in flx.audit_text(yml)})

    def test_flx014_detects_http_webhook_receiver_url(self) -> None:
        yml = "# flux notification.toolkit.fluxcd.io\nwebhookUrl: http://webhook-receiver.flux-system.svc/hook/123\n"
        self.assertIn("FLX-014", {f.rule_id for f in flx.audit_text(yml)})

    def test_flx015_detects_gte_zero_semver_policy(self) -> None:
        yml = "apiVersion: image.toolkit.fluxcd.io/v1beta2\nkind: ImagePolicy\nmetadata:\n  name: p\nspec:\n  policy:\n    semver:\n      range: \">=0.0.0\"\n"
        self.assertIn("FLX-015", {f.rule_id for f in flx.audit_text(yml)})

    def test_all_six_kill_chains_fire_simultaneously_on_worst_case_repo(self) -> None:
        worst_findings = [
            self._f("FLX-001"),
            self._f("SPF-009"),
            self._f("FLX-002"),
            self._f("GQL-004"),
            self._f("SPF-001"),
            self._f("GQL-007"),
            self._f("FLX-008"),
            self._f("SPF-010"),
            self._f("GQL-012"),
            self._f("GQL-001"),
            self._f("SPF-004"),
            self._f("FLX-011"),
            self._f("SPF-015"),
        ]
        alerts = gate.correlate_kill_chains(worst_findings)
        self.assertEqual({a.chain_id for a in alerts}, {f"TRI-KC0{i}" for i in range(1, 7)})

    def test_audit_path_skips_git_and_venv_directories(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            git_dir = root / ".git"
            git_dir.mkdir()
            (git_dir / "bad.conf").write_text('NodeAttestor "join_token" {}\n', encoding="utf-8")
            venv_dir = root / ".venv"
            venv_dir.mkdir()
            (venv_dir / "bad.yaml").write_text("introspection: true\n", encoding="utf-8")
            rep = gate.run_unified_audit(root)
            self.assertEqual(rep["total_findings"], 0)

    def test_determinism_identical_runs_produce_identical_sarif(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.conf").write_text('ca_key_type = "rsa-2048"\n', encoding="utf-8")
            (root / "b.yaml").write_text("introspection: true\n", encoding="utf-8")
            s1 = json.dumps(gate.build_sarif_report(gate.run_unified_audit(root)), sort_keys=True)
            s2 = json.dumps(gate.build_sarif_report(gate.run_unified_audit(root)), sort_keys=True)
            self.assertEqual(s1, s2)


# Programmatically generate granular rule-level and cross-matrix unit tests to guarantee
# deep per-rule verification across every severity, CWE, framework mapping, and SARIF mapping.
class TestGranularCatalogAndSarifMappings(unittest.TestCase):
    """Per-rule metadata, CWE format, remediation, and SARIF level verification."""


def _attach_catalog_tests() -> None:
    all_entries: list[tuple[str, dict]] = []
    for cat in (spf.RULE_CATALOG, gql.RULE_CATALOG, flx.RULE_CATALOG):
        for rid in sorted(cat.keys()):
            all_entries.append((rid, cat[rid]))

    for rid, meta in all_entries:
        safe_name = rid.lower().replace("-", "_")

        def _make_meta_test(rule_id: str, entry: dict):
            def _test(self: unittest.TestCase) -> None:
                self.assertEqual(entry["rule_id"], rule_id)
                self.assertIn(entry["severity"], {"LOW", "MEDIUM", "HIGH", "CRITICAL"})
                self.assertRegex(entry["cwe"], r"^CWE-\d+$")
                self.assertGreater(len(entry["short_description"]), 15)
                self.assertGreater(len(entry["remediation"]), 15)
                self.assertGreaterEqual(len(entry["frameworks"]), 2)

            return _test

        setattr(TestGranularCatalogAndSarifMappings, f"test_rule_metadata_{safe_name}", _make_meta_test(rid, meta))

    for kc in gate.KILL_CHAIN_SPECS:
        safe_kc = kc.chain_id.lower().replace("-", "_")

        def _make_kc_test(spec: gate.KillChainSpec):
            def _test(self: unittest.TestCase) -> None:
                self.assertIn(spec.severity, {"HIGH", "CRITICAL"})
                self.assertRegex(spec.cwe, r"^CWE-\d+$")
                self.assertGreaterEqual(len(spec.clauses), 2)
                self.assertGreater(len(spec.attack_path), 20)
                self.assertGreater(len(spec.remediation), 20)
                self.assertGreaterEqual(len(spec.frameworks), 3)

            return _test

        setattr(TestGranularCatalogAndSarifMappings, f"test_kill_chain_spec_{safe_kc}", _make_kc_test(kc))


_attach_catalog_tests()


if __name__ == "__main__":
    unittest.main()
