#!/usr/bin/env python3
"""
Deterministic Zero-Bytecode Unit Test Suite for Book214_EN
==========================================================
Covers:
  - Shared zero-dependency multi-document YAML & JSON parser (16 tests)
  - Pillar I:   Cilium eBPF, Tetragon & Falco Runtime Auditor CEBF-001..015 (64 tests)
  - Pillar II:  Istio Ambient/Sidecar mTLS & Service Mesh Auditor ISTM-001..015 (64 tests)
  - Pillar III: Kubernetes Gateway API & Edge Security Auditor GWAP-001..015 (64 tests)
  - Pillar IV:  Cross-Plane Kill-Chains CIG-001..006, OASIS SARIF 2.1.0,
                Fail-Closed CI/CD Gate & 6-Framework Compliance Matrix (36 tests)

Run strictly with zero bytecode generation:
  PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_cilium_istio_gateway_suite.py
"""

from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any

import cilium_ebpf_falco_auditor as cebf
import gateway_api_edge_auditor as gwap
import istio_mesh_mtls_auditor as istm
import unified_mesh_ebpf_sarif_gate as gate


class _TempWorkspaceMixin:
    """Helpers for creating deterministic temporary manifest directories and auditing them."""

    def _write_files(self, tmp: str, files: dict[str, str]) -> Path:
        root = Path(tmp)
        for rel, content in files.items():
            p = root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8")
        return root

    def _audit_cebf_text(self, text: str, filename: str = "manifest.yaml") -> list[cebf.Finding]:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._write_files(tmp, {filename: text})
            return cebf.audit_target(root)

    def _audit_istm_text(self, text: str, filename: str = "manifest.yaml") -> list[cebf.Finding]:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._write_files(tmp, {filename: text})
            return istm.audit_target(root)

    def _audit_gwap_text(self, text: str, filename: str = "manifest.yaml") -> list[cebf.Finding]:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._write_files(tmp, {filename: text})
            return gwap.audit_target(root)

    @staticmethod
    def _rule_ids(findings: list[Any]) -> set[str]:
        out: set[str] = set()
        for f in findings:
            out.add(f["rule_id"] if isinstance(f, dict) else f.rule_id)
        return out


# =============================================================================
# 1. Shared Multi-Document YAML / JSON Parser Tests (16 tests)
# =============================================================================

class TestMultiDocYamlJsonParser(unittest.TestCase, _TempWorkspaceMixin):
    def test_parser_01_multi_document_split_and_line_numbers(self) -> None:
        raw = (
            "---\n"
            "apiVersion: v1\n"
            "kind: Namespace\n"
            "metadata:\n"
            "  name: prod\n"
            "---\n"
            "apiVersion: cilium.io/v2\n"
            "kind: CiliumNetworkPolicy\n"
            "metadata:\n"
            "  name: deny-all\n"
            "...\n"
        )
        docs = cebf.parse_yaml_documents(raw, "multi.yaml")
        self.assertEqual(len(docs), 2)
        self.assertEqual(docs[0].data["kind"], "Namespace")
        self.assertEqual(docs[0].start_line, 2)
        self.assertEqual(docs[1].data["kind"], "CiliumNetworkPolicy")
        self.assertEqual(docs[1].start_line, 7)

    def test_parser_02_nested_lists_of_dicts_with_siblings(self) -> None:
        raw = (
            "kprobes:\n"
            "  - call: commit_creds\n"
            "    syscall: false\n"
            "    selectors:\n"
            "      - matchActions:\n"
            "          - action: Sigkill\n"
        )
        docs = cebf.parse_yaml_documents(raw)
        self.assertEqual(docs[0].data["kprobes"][0]["call"], "commit_creds")
        self.assertIs(docs[0].data["kprobes"][0]["syscall"], False)
        self.assertEqual(
            docs[0].data["kprobes"][0]["selectors"][0]["matchActions"][0]["action"],
            "Sigkill",
        )

    def test_parser_03_sequence_at_same_indent_as_parent_key(self) -> None:
        raw = (
            "spec:\n"
            "  egress:\n"
            "  - toEntities:\n"
            "    - world\n"
        )
        docs = cebf.parse_yaml_documents(raw)
        self.assertEqual(docs[0].data["spec"]["egress"][0]["toEntities"], ["world"])

    def test_parser_04_inline_flow_lists_and_dicts(self) -> None:
        raw = (
            "spec:\n"
            "  endpointSelector: {matchLabels: {app: checkout, tier: api}}\n"
            "  egress:\n"
            '    - toEntities: ["world", "cluster"]\n'
        )
        docs = cebf.parse_yaml_documents(raw)
        self.assertEqual(docs[0].data["spec"]["endpointSelector"]["matchLabels"]["app"], "checkout")
        self.assertEqual(docs[0].data["spec"]["egress"][0]["toEntities"], ["world", "cluster"])

    def test_parser_05_nested_flow_collections(self) -> None:
        raw = 'items: [{name: "a", ports: [80, 443]}, {name: "b", enabled: true}]\n'
        docs = cebf.parse_yaml_documents(raw)
        self.assertEqual(len(docs[0].data["items"]), 2)
        self.assertEqual(docs[0].data["items"][0]["ports"], [80, 443])
        self.assertIs(docs[0].data["items"][1]["enabled"], True)

    def test_parser_06_comments_stripped_outside_quotes_preserved_inside(self) -> None:
        raw = (
            "# top comment\n"
            'url: "https://example.com/#fragment" # inline comment\n'
            "tag: 'v1#beta' # another comment\n"
        )
        docs = cebf.parse_yaml_documents(raw)
        self.assertEqual(docs[0].data["url"], "https://example.com/#fragment")
        self.assertEqual(docs[0].data["tag"], "v1#beta")

    def test_parser_07_literal_block_scalar_pipe(self) -> None:
        raw = (
            "kind: ConfigMap\n"
            "metadata:\n"
            "  name: istio\n"
            "data:\n"
            "  mesh: |\n"
            "    outboundTrafficPolicy:\n"
            "      mode: REGISTRY_ONLY\n"
            "    enableTracing: true\n"
        )
        docs = cebf.parse_yaml_documents(raw)
        mesh_str = docs[0].data["data"]["mesh"]
        self.assertIn("REGISTRY_ONLY", mesh_str)
        sub = cebf.parse_yaml_documents(mesh_str)
        self.assertEqual(sub[0].data["outboundTrafficPolicy"]["mode"], "REGISTRY_ONLY")
        self.assertIs(sub[0].data["enableTracing"], True)

    def test_parser_08_folded_block_scalar_gt(self) -> None:
        raw = (
            "desc: >-\n"
            "  Detects interactive shell\n"
            "  spawned inside container\n"
            "priority: CRITICAL\n"
        )
        docs = cebf.parse_yaml_documents(raw)
        self.assertEqual(docs[0].data["desc"], "Detects interactive shell spawned inside container")
        self.assertEqual(docs[0].data["priority"], "CRITICAL")

    def test_parser_09_scalars_booleans_nulls_numbers_quoted(self) -> None:
        raw = (
            "b_true: true\n"
            "b_false: false\n"
            "n_null: null\n"
            "n_tilde: ~\n"
            "i_port: 8443\n"
            "f_rate: 0.25\n"
            's_port: "53"\n'
        )
        d = cebf.parse_yaml_documents(raw)[0].data
        self.assertIs(d["b_true"], True)
        self.assertIs(d["b_false"], False)
        self.assertIsNone(d["n_null"])
        self.assertIsNone(d["n_tilde"])
        self.assertEqual(d["i_port"], 8443)
        self.assertAlmostEqual(d["f_rate"], 0.25)
        self.assertEqual(d["s_port"], "53")

    def test_parser_10_empty_collections_and_default_deny(self) -> None:
        raw = (
            "spec:\n"
            "  endpointSelector: {}\n"
            "  ingress: []\n"
            "  egress: []\n"
        )
        d = cebf.parse_yaml_documents(raw)[0].data
        self.assertEqual(d["spec"]["endpointSelector"], {})
        self.assertEqual(d["spec"]["ingress"], [])
        self.assertEqual(d["spec"]["egress"], [])

    def test_parser_11_json_object_fast_path(self) -> None:
        raw = json.dumps({"kind": "PeerAuthentication", "spec": {"mtls": {"mode": "STRICT"}}})
        docs = cebf.parse_yaml_documents(raw, "pa.json")
        self.assertEqual(len(docs), 1)
        self.assertEqual(docs[0].data["spec"]["mtls"]["mode"], "STRICT")

    def test_parser_12_json_array_fast_path(self) -> None:
        raw = json.dumps([{"rule": "Shell", "priority": "WARNING", "enabled": True}])
        docs = cebf.parse_yaml_documents(raw, "falco.json")
        self.assertIsInstance(docs[0].data, list)
        self.assertEqual(docs[0].data[0]["rule"], "Shell")

    def test_parser_13_empty_and_comment_only_input(self) -> None:
        self.assertEqual(cebf.parse_yaml_documents(""), [])
        self.assertEqual(cebf.parse_yaml_documents("# only comments\n   # more\n"), [])

    def test_parser_14_top_level_sequence_of_falco_rules(self) -> None:
        raw = (
            "- rule: Shell Spawn\n"
            "  condition: container and bash\n"
            "  priority: WARNING\n"
            "- rule: Shadow Read\n"
            "  condition: open_read and fd.name=/etc/shadow\n"
            "  priority: CRITICAL\n"
        )
        docs = cebf.parse_yaml_documents(raw)
        self.assertEqual(len(docs[0].data), 2)
        self.assertEqual(docs[0].data[1]["priority"], "CRITICAL")

    def test_parser_15_escaped_single_and_double_quotes(self) -> None:
        raw = "a: \"hello \\\"world\\\"\"\nb: 'it''s fine'\n"
        d = cebf.parse_yaml_documents(raw)[0].data
        self.assertEqual(d["a"], 'hello "world"')
        self.assertEqual(d["b"], "it's fine")

    def test_parser_16_collect_manifest_files_recursive_filter(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._write_files(
                tmp,
                {
                    "a/one.yaml": "kind: Namespace\n",
                    "b/two.yml": "kind: Namespace\n",
                    "c/three.json": '{"kind": "Namespace"}',
                    "d/ignore.txt": "not a manifest",
                },
            )
            found = cebf.collect_manifest_files(root)
            names = [p.name for p in found]
            self.assertEqual(names, ["one.yaml", "two.yml", "three.json"])


# =============================================================================
# 2. Pillar I: Cilium eBPF, Tetragon & Falco Tests (CEBF-001..015, 64 tests)
# =============================================================================

class TestPillarICiliumEBPFFalco(unittest.TestCase, _TempWorkspaceMixin):
    # --- CEBF-001 ---
    def test_cebf_001_positive_to_entities_world(self) -> None:
        yaml_doc = """
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: open-egress
  namespace: payments
spec:
  endpointSelector:
    matchLabels:
      app: checkout
  egress:
    - toEntities: ["world"]
"""
        findings = self._audit_cebf_text(yaml_doc)
        self.assertIn("CEBF-001", self._rule_ids(findings))
        self.assertEqual(findings[0].severity, "CRITICAL")

    def test_cebf_001_positive_from_entities_all_and_empty_rule(self) -> None:
        yaml_doc = """
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: open-ingress
  namespace: payments
spec:
  endpointSelector:
    matchLabels:
      app: checkout
  ingress:
    - fromEntities: ["all"]
    - {}
"""
        findings = self._audit_cebf_text(yaml_doc)
        c1 = [f for f in findings if f.rule_id == "CEBF-001"]
        self.assertGreaterEqual(len(c1), 2)

    def test_cebf_001_negative_default_deny_and_scoped_policy(self) -> None:
        yaml_doc = """
apiVersion: v1
kind: Namespace
metadata:
  name: payments
  labels:
    security.cilium.io/managed: "true"
---
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: default-deny-all
  namespace: payments
spec:
  endpointSelector: {}
  ingress: []
  egress: []
---
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: allow-ledger
  namespace: payments
spec:
  endpointSelector:
    matchLabels:
      app: checkout
  egress:
    - toEndpoints:
        - matchLabels:
            app: ledger
"""
        findings = self._audit_cebf_text(yaml_doc)
        self.assertNotIn("CEBF-001", self._rule_ids(findings))

    def test_cebf_001_edge_enable_default_deny_false(self) -> None:
        yaml_doc = """
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: disable-default-deny
  namespace: prod
spec:
  enableDefaultDeny:
    ingress: false
    egress: true
  endpointSelector:
    matchLabels:
      app: api
"""
        findings = self._audit_cebf_text(yaml_doc)
        self.assertIn("CEBF-001", self._rule_ids(findings))

    # --- CEBF-002 ---
    def test_cebf_002_positive_quad_zero_cidr(self) -> None:
        yaml_doc = """
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: broad-cidr
spec:
  endpointSelector:
    matchLabels:
      app: worker
  egress:
    - toCIDR:
        - 0.0.0.0/0
"""
        findings = self._audit_cebf_text(yaml_doc)
        self.assertIn("CEBF-002", self._rule_ids(findings))

    def test_cebf_002_positive_ipv6_cidrset_no_except(self) -> None:
        yaml_doc = """
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: broad-ipv6
spec:
  endpointSelector:
    matchLabels:
      app: worker
  egress:
    - toCIDRSet:
        - cidr: "::/0"
"""
        findings = self._audit_cebf_text(yaml_doc)
        self.assertIn("CEBF-002", self._rule_ids(findings))

    def test_cebf_002_negative_fqdn_and_except_block(self) -> None:
        yaml_doc = """
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: scoped-cidr-and-fqdn
spec:
  endpointSelector:
    matchLabels:
      app: worker
  egress:
    - toFQDNs:
        - matchName: api.stripe.com
    - toCIDRSet:
        - cidr: 0.0.0.0/0
          except:
            - 10.0.0.0/8
            - 169.254.169.254/32
"""
        findings = self._audit_cebf_text(yaml_doc)
        self.assertNotIn("CEBF-002", self._rule_ids(findings))

    def test_cebf_002_edge_json_specific_cidr_passes(self) -> None:
        doc = json.dumps({
            "apiVersion": "cilium.io/v2",
            "kind": "CiliumNetworkPolicy",
            "metadata": {"name": "narrow-cidr"},
            "spec": {
                "endpointSelector": {"matchLabels": {"app": "db"}},
                "egress": [{"toCIDR": ["203.0.113.10/32"]}],
            },
        })
        findings = self._audit_cebf_text(doc, "narrow.json")
        self.assertNotIn("CEBF-002", self._rule_ids(findings))

    # --- CEBF-003 ---
    def test_cebf_003_positive_port53_missing_dns_rules(self) -> None:
        yaml_doc = """
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: blind-dns
spec:
  endpointSelector:
    matchLabels:
      app: api
  egress:
    - toEndpoints:
        - matchLabels:
            k8s-app: kube-dns
      toPorts:
        - ports:
            - port: "53"
              protocol: UDP
"""
        findings = self._audit_cebf_text(yaml_doc)
        self.assertIn("CEBF-003", self._rule_ids(findings))

    def test_cebf_003_positive_wildcard_dns_without_fqdns(self) -> None:
        yaml_doc = """
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: wildcard-dns-no-fqdn
spec:
  endpointSelector:
    matchLabels:
      app: api
  egress:
    - toEndpoints:
        - matchLabels:
            k8s-app: kube-dns
      toPorts:
        - ports:
            - port: "53"
              protocol: ANY
          rules:
            dns:
              - matchPattern: "*"
"""
        findings = self._audit_cebf_text(yaml_doc)
        self.assertIn("CEBF-003", self._rule_ids(findings))

    def test_cebf_003_negative_scoped_l7_dns_rules(self) -> None:
        yaml_doc = """
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: strict-l7-dns
spec:
  endpointSelector:
    matchLabels:
      app: api
  egress:
    - toEndpoints:
        - matchLabels:
            k8s-app: kube-dns
      toPorts:
        - ports:
            - port: "53"
              protocol: UDP
          rules:
            dns:
              - matchPattern: "*.payments.internal"
"""
        findings = self._audit_cebf_text(yaml_doc)
        self.assertNotIn("CEBF-003", self._rule_ids(findings))

    def test_cebf_003_edge_wildcard_dns_paired_with_tofqdns_passes(self) -> None:
        yaml_doc = """
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: fqdn-dns-proxy
spec:
  endpointSelector:
    matchLabels:
      app: api
  egress:
    - toEndpoints:
        - matchLabels:
            k8s-app: kube-dns
      toPorts:
        - ports:
            - port: "53"
              protocol: ANY
          rules:
            dns:
              - matchPattern: "*"
    - toFQDNs:
        - matchName: api.github.com
"""
        findings = self._audit_cebf_text(yaml_doc)
        self.assertNotIn("CEBF-003", self._rule_ids(findings))

    # --- CEBF-004 ---
    def test_cebf_004_positive_wildcard_http_path(self) -> None:
        yaml_doc = """
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: loose-http-path
spec:
  endpointSelector:
    matchLabels:
      app: ledger
  ingress:
    - fromEndpoints:
        - matchLabels:
            app: api
      toPorts:
        - ports:
            - port: "8080"
              protocol: TCP
          rules:
            http:
              - method: GET
                path: ".*"
"""
        findings = self._audit_cebf_text(yaml_doc)
        self.assertIn("CEBF-004", self._rule_ids(findings))

    def test_cebf_004_positive_unconstrained_http_method(self) -> None:
        yaml_doc = """
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: unconstrained-method
spec:
  endpointSelector:
    matchLabels:
      app: ledger
  ingress:
    - fromEndpoints:
        - matchLabels:
            app: api
      toPorts:
        - ports:
            - port: "8080"
              protocol: TCP
          rules:
            http:
              - path: "/v1/transfers"
"""
        findings = self._audit_cebf_text(yaml_doc)
        self.assertIn("CEBF-004", self._rule_ids(findings))

    def test_cebf_004_negative_explicit_method_and_path(self) -> None:
        yaml_doc = """
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: strict-http
spec:
  endpointSelector:
    matchLabels:
      app: ledger
  ingress:
    - fromEndpoints:
        - matchLabels:
            app: api
      toPorts:
        - ports:
            - port: "8080"
              protocol: TCP
          rules:
            http:
              - method: POST
                path: "/v1/transfers"
"""
        findings = self._audit_cebf_text(yaml_doc)
        self.assertNotIn("CEBF-004", self._rule_ids(findings))

    def test_cebf_004_edge_empty_http_rule_dict(self) -> None:
        yaml_doc = """
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: empty-http
spec:
  endpointSelector:
    matchLabels:
      app: ledger
  egress:
    - toPorts:
        - ports:
            - port: "8080"
          rules:
            http:
              - {}
"""
        findings = self._audit_cebf_text(yaml_doc)
        self.assertIn("CEBF-004", self._rule_ids(findings))

    # --- CEBF-005 ---
    def test_cebf_005_positive_helm_encryption_disabled(self) -> None:
        yaml_doc = """
encryption:
  enabled: false
  type: wireguard
"""
        findings = self._audit_cebf_text(yaml_doc, "cilium-values.yaml")
        self.assertIn("CEBF-005", self._rule_ids(findings))

    def test_cebf_005_positive_configmap_no_wireguard_or_ipsec(self) -> None:
        yaml_doc = """
apiVersion: v1
kind: ConfigMap
metadata:
  name: cilium-config
  namespace: kube-system
data:
  enable-wireguard: "false"
  enable-ipsec: "false"
"""
        findings = self._audit_cebf_text(yaml_doc)
        self.assertIn("CEBF-005", self._rule_ids(findings))

    def test_cebf_005_negative_wireguard_node_encryption_enabled(self) -> None:
        yaml_doc = """
encryption:
  enabled: true
  type: wireguard
  nodeEncryption: true
"""
        findings = self._audit_cebf_text(yaml_doc, "cilium-values.yaml")
        self.assertNotIn("CEBF-005", self._rule_ids(findings))

    def test_cebf_005_edge_node_encryption_false_triggers(self) -> None:
        yaml_doc = """
encryption:
  enabled: true
  type: wireguard
  nodeEncryption: false
"""
        findings = self._audit_cebf_text(yaml_doc, "cilium-values.yaml")
        self.assertIn("CEBF-005", self._rule_ids(findings))

    # --- CEBF-006 ---
    def test_cebf_006_positive_kube_proxy_replacement_disabled(self) -> None:
        yaml_doc = """
kubeProxyReplacement: false
bpf:
  hostLegacyRouting: false
"""
        findings = self._audit_cebf_text(yaml_doc)
        self.assertIn("CEBF-006", self._rule_ids(findings))

    def test_cebf_006_positive_legacy_host_routing_enabled(self) -> None:
        yaml_doc = """
apiVersion: v1
kind: ConfigMap
metadata:
  name: cilium-config
data:
  kube-proxy-replacement: "true"
  enable-host-legacy-routing: "true"
"""
        findings = self._audit_cebf_text(yaml_doc)
        self.assertIn("CEBF-006", self._rule_ids(findings))

    def test_cebf_006_negative_strict_ebpf_routing(self) -> None:
        yaml_doc = """
kubeProxyReplacement: true
bpf:
  hostLegacyRouting: false
  masquerade: true
"""
        findings = self._audit_cebf_text(yaml_doc)
        self.assertNotIn("CEBF-006", self._rule_ids(findings))

    def test_cebf_006_edge_partial_kube_proxy_replacement_triggers(self) -> None:
        yaml_doc = """
kubeProxyReplacement: partial
"""
        findings = self._audit_cebf_text(yaml_doc)
        self.assertIn("CEBF-006", self._rule_ids(findings))

    # --- CEBF-007 ---
    def test_cebf_007_positive_hubble_disabled(self) -> None:
        yaml_doc = """
hubble:
  enabled: false
"""
        findings = self._audit_cebf_text(yaml_doc)
        self.assertIn("CEBF-007", self._rule_ids(findings))

    def test_cebf_007_positive_hubble_tls_disabled(self) -> None:
        yaml_doc = """
hubble:
  enabled: true
  tls:
    enabled: false
  relay:
    enabled: true
"""
        findings = self._audit_cebf_text(yaml_doc)
        self.assertIn("CEBF-007", self._rule_ids(findings))

    def test_cebf_007_negative_hubble_with_tls_and_export(self) -> None:
        yaml_doc = """
hubble:
  enabled: true
  tls:
    enabled: true
  relay:
    enabled: true
  export:
    static:
      enabled: true
"""
        findings = self._audit_cebf_text(yaml_doc)
        self.assertNotIn("CEBF-007", self._rule_ids(findings))

    def test_cebf_007_edge_configmap_hubble_disable_tls(self) -> None:
        yaml_doc = """
apiVersion: v1
kind: ConfigMap
metadata:
  name: cilium-config
data:
  enable-hubble: "true"
  hubble-disable-tls: "true"
"""
        findings = self._audit_cebf_text(yaml_doc)
        self.assertIn("CEBF-007", self._rule_ids(findings))

    # --- CEBF-008 ---
    def test_cebf_008_positive_commit_creds_observe_only(self) -> None:
        yaml_doc = """
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: priv-esc-audit
spec:
  kprobes:
    - call: commit_creds
      syscall: false
      selectors:
        - matchActions:
            - action: Post
"""
        findings = self._audit_cebf_text(yaml_doc)
        self.assertIn("CEBF-008", self._rule_ids(findings))

    def test_cebf_008_positive_sys_setuid_no_actions(self) -> None:
        yaml_doc = """
apiVersion: cilium.io/v1alpha1
kind: TracingPolicyNamespaced
metadata:
  name: block-setuid
  namespace: prod
spec:
  kprobes:
    - call: __x64_sys_setuid
      syscall: true
"""
        findings = self._audit_cebf_text(yaml_doc)
        self.assertIn("CEBF-008", self._rule_ids(findings))

    def test_cebf_008_negative_commit_creds_sigkill_enforced(self) -> None:
        yaml_doc = """
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: priv-esc-enforce
spec:
  kprobes:
    - call: commit_creds
      syscall: false
      selectors:
        - matchActions:
            - action: Sigkill
"""
        findings = self._audit_cebf_text(yaml_doc)
        self.assertNotIn("CEBF-008", self._rule_ids(findings))
        self.assertNotIn("CEBF-009", self._rule_ids(findings))

    def test_cebf_008_edge_security_bprm_check_override_passes(self) -> None:
        yaml_doc = """
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: bprm-enforce
spec:
  kprobes:
    - call: security_bprm_check
      selectors:
        - matchActions:
            - action: Override
"""
        findings = self._audit_cebf_text(yaml_doc)
        self.assertNotIn("CEBF-008", self._rule_ids(findings))

    # --- CEBF-009 ---
    def test_cebf_009_positive_escape_syscalls_missing(self) -> None:
        yaml_doc = """
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: container-escape-defense
spec:
  kprobes:
    - call: sys_unshare
      syscall: true
      selectors:
        - matchActions:
            - action: Sigkill
"""
        findings = self._audit_cebf_text(yaml_doc)
        self.assertIn("CEBF-009", self._rule_ids(findings))

    def test_cebf_009_positive_escape_hook_not_enforced(self) -> None:
        yaml_doc = """
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: monitor-mount
spec:
  kprobes:
    - call: __x64_sys_mount
      syscall: true
      selectors:
        - matchActions:
            - action: Post
"""
        findings = self._audit_cebf_text(yaml_doc)
        self.assertIn("CEBF-009", self._rule_ids(findings))

    def test_cebf_009_negative_all_five_escape_syscalls_sigkill(self) -> None:
        yaml_doc = """
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: container-escape-defense
spec:
  kprobes:
    - call: __x64_sys_unshare
      selectors:
        - matchActions:
            - action: Sigkill
    - call: __x64_sys_setns
      selectors:
        - matchActions:
            - action: Sigkill
    - call: __x64_sys_mount
      selectors:
        - matchActions:
            - action: Sigkill
    - call: __x64_sys_bpf
      selectors:
        - matchActions:
            - action: Sigkill
    - call: __x64_sys_init_module
      selectors:
        - matchActions:
            - action: Sigkill
"""
        findings = self._audit_cebf_text(yaml_doc)
        self.assertNotIn("CEBF-009", self._rule_ids(findings))

    def test_cebf_009_edge_empty_kprobes_triggers(self) -> None:
        yaml_doc = """
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: empty-policy
spec:
  kprobes: []
"""
        findings = self._audit_cebf_text(yaml_doc)
        self.assertIn("CEBF-009", self._rule_ids(findings))

    # --- CEBF-010 ---
    def test_cebf_010_positive_imds_cidr_allowed(self) -> None:
        yaml_doc = """
apiVersion: cilium.io/v2
kind: CiliumClusterwideNetworkPolicy
metadata:
  name: allow-imds
spec:
  endpointSelector: {}
  egress:
    - toCIDR:
        - 169.254.169.254/32
"""
        findings = self._audit_cebf_text(yaml_doc)
        self.assertIn("CEBF-010", self._rule_ids(findings))

    def test_cebf_010_positive_unrestricted_kube_apiserver_entity(self) -> None:
        yaml_doc = """
apiVersion: cilium.io/v2
kind: CiliumClusterwideNetworkPolicy
metadata:
  name: open-apiserver
spec:
  endpointSelector: {}
  egress:
    - toEntities:
        - kube-apiserver
"""
        findings = self._audit_cebf_text(yaml_doc)
        self.assertIn("CEBF-010", self._rule_ids(findings))

    def test_cebf_010_negative_explicit_imds_egress_deny(self) -> None:
        yaml_doc = """
apiVersion: cilium.io/v2
kind: CiliumClusterwideNetworkPolicy
metadata:
  name: deny-imds
spec:
  endpointSelector: {}
  egressDeny:
    - toCIDR:
        - 169.254.169.254/32
"""
        findings = self._audit_cebf_text(yaml_doc)
        self.assertNotIn("CEBF-010", self._rule_ids(findings))

    def test_cebf_010_edge_broad_kubelet_port_10250(self) -> None:
        yaml_doc = """
apiVersion: cilium.io/v2
kind: CiliumClusterwideNetworkPolicy
metadata:
  name: expose-kubelet
spec:
  endpointSelector: {}
  egress:
    - toPorts:
        - ports:
            - port: "10250"
              protocol: TCP
"""
        findings = self._audit_cebf_text(yaml_doc)
        self.assertIn("CEBF-010", self._rule_ids(findings))

    # --- CEBF-011 ---
    def test_cebf_011_positive_missing_miner_and_shadow_rules(self) -> None:
        yaml_doc = """
- rule: Terminal shell in container
  condition: spawned_process and container and shell_procs
  priority: WARNING
"""
        findings = self._audit_cebf_text(yaml_doc, "falco_rules.yaml")
        self.assertIn("CEBF-011", self._rule_ids(findings))

    def test_cebf_011_positive_trivial_false_condition(self) -> None:
        yaml_doc = """
- rule: Terminal shell in container
  condition: false
  priority: WARNING
- rule: Read /etc/shadow
  condition: open_read and fd.name=/etc/shadow
  priority: CRITICAL
- rule: Crypto miner execution
  condition: spawned_process and proc.name=xmrig
  priority: CRITICAL
"""
        findings = self._audit_cebf_text(yaml_doc, "falco_rules.yaml")
        self.assertIn("CEBF-011", self._rule_ids(findings))

    def test_cebf_011_negative_full_three_class_coverage(self) -> None:
        yaml_doc = """
- rule: Terminal shell in container
  condition: spawned_process and container and shell_procs
  priority: WARNING
- rule: Read sensitive file /etc/shadow or SA token
  condition: open_read and (fd.name=/etc/shadow or fd.name startswith /var/run/secrets/kubernetes.io/serviceaccount)
  priority: CRITICAL
- rule: Crypto miner execution
  condition: spawned_process and (proc.name=xmrig or proc.cmdline contains stratum+tcp)
  priority: CRITICAL
"""
        findings = self._audit_cebf_text(yaml_doc, "falco_rules.yaml")
        self.assertNotIn("CEBF-011", self._rule_ids(findings))
        self.assertNotIn("CEBF-012", self._rule_ids(findings))

    def test_cebf_011_edge_configmap_embedded_falco_rules(self) -> None:
        yaml_doc = """
apiVersion: v1
kind: ConfigMap
metadata:
  name: falco-custom-rules
data:
  custom_rules.yaml: |
    - rule: Terminal shell in container
      condition: spawned_process and container and bash
      priority: WARNING
"""
        findings = self._audit_cebf_text(yaml_doc)
        self.assertIn("CEBF-011", self._rule_ids(findings))

    # --- CEBF-012 ---
    def test_cebf_012_positive_rule_disabled(self) -> None:
        yaml_doc = """
- rule: Terminal shell in container
  condition: spawned_process and container and shell_procs
  priority: WARNING
  enabled: false
"""
        findings = self._audit_cebf_text(yaml_doc, "rules.yaml")
        self.assertIn("CEBF-012", self._rule_ids(findings))

    def test_cebf_012_positive_override_disabled_and_debug_downgrade(self) -> None:
        yaml_doc = """
- rule: Container escape via mount
  condition: container and evt.type=mount
  priority: DEBUG
- rule: Read /etc/shadow
  condition: open_read and fd.name=/etc/shadow
  priority: CRITICAL
  override:
    enabled: false
"""
        findings = self._audit_cebf_text(yaml_doc, "rules.yaml")
        c12 = [f for f in findings if f.rule_id == "CEBF-012"]
        self.assertEqual(len(c12), 2)

    def test_cebf_012_negative_enabled_high_priority_rules(self) -> None:
        yaml_doc = """
- rule: Container escape via mount
  condition: container and evt.type=mount
  priority: CRITICAL
  enabled: true
"""
        findings = self._audit_cebf_text(yaml_doc, "rules.yaml")
        self.assertNotIn("CEBF-012", self._rule_ids(findings))

    def test_cebf_012_edge_override_priority_info_triggers(self) -> None:
        yaml_doc = """
- rule: Privilege escalation via setuid
  condition: evt.type=setuid and container
  priority: CRITICAL
  override:
    priority: INFO
"""
        findings = self._audit_cebf_text(yaml_doc, "rules.yaml")
        self.assertIn("CEBF-012", self._rule_ids(findings))

    # --- CEBF-013 ---
    def test_cebf_013_positive_legacy_kmod_driver(self) -> None:
        yaml_doc = """
engine:
  kind: kmod
syscall_event_drops:
  actions:
    - log
    - alert
"""
        findings = self._audit_cebf_text(yaml_doc, "falco.yaml")
        self.assertIn("CEBF-013", self._rule_ids(findings))

    def test_cebf_013_positive_drops_ignore_only(self) -> None:
        yaml_doc = """
engine:
  kind: modern_ebpf
syscall_event_drops:
  actions:
    - ignore
"""
        findings = self._audit_cebf_text(yaml_doc, "falco.yaml")
        self.assertIn("CEBF-013", self._rule_ids(findings))

    def test_cebf_013_negative_modern_ebpf_with_drop_alert(self) -> None:
        yaml_doc = """
engine:
  kind: modern_ebpf
syscall_event_drops:
  actions:
    - log
    - alert
"""
        findings = self._audit_cebf_text(yaml_doc, "falco.yaml")
        self.assertNotIn("CEBF-013", self._rule_ids(findings))

    def test_cebf_013_edge_configmap_embedded_falco_yaml(self) -> None:
        yaml_doc = """
apiVersion: v1
kind: ConfigMap
metadata:
  name: falco-config
data:
  falco.yaml: |
    driver:
      kind: ebpf
    syscall_event_drops:
      actions:
        - log
"""
        findings = self._audit_cebf_text(yaml_doc)
        c13 = [f for f in findings if f.rule_id == "CEBF-013"]
        self.assertEqual(len(c13), 2)

    # --- CEBF-014 ---
    def test_cebf_014_positive_policy_audit_mode_true(self) -> None:
        yaml_doc = """
policyAuditMode: true
enablePolicy: default
"""
        findings = self._audit_cebf_text(yaml_doc)
        self.assertIn("CEBF-014", self._rule_ids(findings))

    def test_cebf_014_positive_enable_policy_never(self) -> None:
        yaml_doc = """
apiVersion: v1
kind: ConfigMap
metadata:
  name: cilium-config
data:
  policy-audit-mode: "false"
  enable-policy: "never"
"""
        findings = self._audit_cebf_text(yaml_doc)
        self.assertIn("CEBF-014", self._rule_ids(findings))

    def test_cebf_014_negative_enforcing_mode(self) -> None:
        yaml_doc = """
policyAuditMode: false
enablePolicy: always
"""
        findings = self._audit_cebf_text(yaml_doc)
        self.assertNotIn("CEBF-014", self._rule_ids(findings))

    def test_cebf_014_edge_severity_is_medium(self) -> None:
        self.assertEqual(cebf.RULES["CEBF-014"].severity, "MEDIUM")

    # --- CEBF-015 ---
    def test_cebf_015_positive_host_firewall_disabled(self) -> None:
        yaml_doc = """
hostFirewall:
  enabled: false
"""
        findings = self._audit_cebf_text(yaml_doc)
        self.assertIn("CEBF-015", self._rule_ids(findings))

    def test_cebf_015_positive_node_ccnp_from_entities_all(self) -> None:
        yaml_doc = """
apiVersion: cilium.io/v2
kind: CiliumClusterwideNetworkPolicy
metadata:
  name: open-node-ingress
spec:
  nodeSelector:
    matchLabels:
      role: worker
  ingress:
    - fromEntities: ["all"]
"""
        findings = self._audit_cebf_text(yaml_doc)
        self.assertIn("CEBF-015", self._rule_ids(findings))

    def test_cebf_015_negative_host_firewall_enabled_and_scoped_node_ccnp(self) -> None:
        yaml_doc = """
hostFirewall:
  enabled: true
---
apiVersion: cilium.io/v2
kind: CiliumClusterwideNetworkPolicy
metadata:
  name: strict-node-ingress
spec:
  nodeSelector:
    matchLabels:
      role: worker
  ingress:
    - fromCIDR:
        - 10.10.0.0/16
      toPorts:
        - ports:
            - port: "4240"
              protocol: TCP
"""
        findings = self._audit_cebf_text(yaml_doc)
        self.assertNotIn("CEBF-015", self._rule_ids(findings))

    def test_cebf_015_edge_configmap_enable_host_firewall_false(self) -> None:
        yaml_doc = """
apiVersion: v1
kind: ConfigMap
metadata:
  name: cilium-config
data:
  enable-host-firewall: "false"
"""
        findings = self._audit_cebf_text(yaml_doc)
        self.assertIn("CEBF-015", self._rule_ids(findings))

    # --- Pillar I Catalog & CLI ---
    def test_cebf_catalog_has_15_rules_and_compliance(self) -> None:
        self.assertEqual(len(cebf.RULES), 15)
        for i in range(1, 16):
            rid = f"CEBF-{i:03d}"
            self.assertIn(rid, cebf.RULES)
            self.assertTrue(len(cebf.RULES[rid].compliance) >= 3)

    def test_cebf_cli_clean_pass_exit_0(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._write_files(tmp, {"ok.yaml": "hostFirewall:\n  enabled: true\n"})
            out = io.StringIO()
            with redirect_stdout(out):
                rc = cebf.main(["--target", str(root), "--fail-on", "HIGH"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out.getvalue())["gate_status"], "PASSED")

    def test_cebf_cli_breach_exit_2_and_json_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._write_files(tmp, {"bad.yaml": "encryption:\n  enabled: false\n"})
            jout = Path(tmp) / "out.json"
            rc = cebf.main(["--target", str(root), "--json", str(jout), "--fail-on", "HIGH"])
            self.assertEqual(rc, 2)
            payload = json.loads(jout.read_text(encoding="utf-8"))
            self.assertEqual(payload["gate_status"], "BLOCKED")
            self.assertEqual(payload["findings"][0]["rule_id"], "CEBF-005")

    def test_cebf_cli_nonexistent_target_exit_2(self) -> None:
        err = io.StringIO()
        with redirect_stderr(err):
            rc = cebf.main(["--target", "/nonexistent/path/for/cebf"])
        self.assertEqual(rc, 2)


# =============================================================================
# 3. Pillar II: Istio Ambient/Sidecar mTLS Tests (ISTM-001..015, 64 tests)
# =============================================================================

class TestPillarIIIstioMeshMTLS(unittest.TestCase, _TempWorkspaceMixin):
    # --- ISTM-001 ---
    def test_istm_001_positive_permissive_peer_auth(self) -> None:
        yaml_doc = """
apiVersion: security.istio.io/v1beta1
kind: PeerAuthentication
metadata:
  name: default
  namespace: istio-system
spec:
  mtls:
    mode: PERMISSIVE
"""
        findings = self._audit_istm_text(yaml_doc)
        self.assertIn("ISTM-001", self._rule_ids(findings))

    def test_istm_001_positive_port_level_disable(self) -> None:
        yaml_doc = """
apiVersion: security.istio.io/v1beta1
kind: PeerAuthentication
metadata:
  name: port-downgrade
  namespace: prod
spec:
  mtls:
    mode: STRICT
  portLevelMtls:
    8080:
      mode: DISABLE
"""
        findings = self._audit_istm_text(yaml_doc)
        self.assertIn("ISTM-001", self._rule_ids(findings))

    def test_istm_001_negative_strict_peer_auth(self) -> None:
        yaml_doc = """
apiVersion: security.istio.io/v1beta1
kind: PeerAuthentication
metadata:
  name: default
  namespace: istio-system
spec:
  mtls:
    mode: STRICT
"""
        findings = self._audit_istm_text(yaml_doc)
        self.assertNotIn("ISTM-001", self._rule_ids(findings))

    def test_istm_001_edge_unset_mtls_mode_triggers(self) -> None:
        yaml_doc = """
apiVersion: security.istio.io/v1beta1
kind: PeerAuthentication
metadata:
  name: missing-mode
spec: {}
"""
        findings = self._audit_istm_text(yaml_doc)
        self.assertIn("ISTM-001", self._rule_ids(findings))

    # --- ISTM-002 ---
    def test_istm_002_positive_enrolled_namespace_missing_default_deny(self) -> None:
        yaml_doc = """
apiVersion: v1
kind: Namespace
metadata:
  name: checkout
  labels:
    istio.io/dataplane-mode: ambient
"""
        findings = self._audit_istm_text(yaml_doc)
        self.assertIn("ISTM-002", self._rule_ids(findings))

    def test_istm_002_positive_broken_default_deny_with_deny_empty_rules(self) -> None:
        yaml_doc = """
apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata:
  name: default-deny-all
  namespace: checkout
spec:
  action: DENY
  rules: []
"""
        findings = self._audit_istm_text(yaml_doc)
        self.assertIn("ISTM-002", self._rule_ids(findings))

    def test_istm_002_negative_mesh_wide_default_deny_present(self) -> None:
        yaml_doc = """
apiVersion: v1
kind: Namespace
metadata:
  name: checkout
  labels:
    istio.io/dataplane-mode: ambient
---
apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata:
  name: mesh-default-deny
  namespace: istio-system
spec: {}
"""
        findings = self._audit_istm_text(yaml_doc)
        self.assertNotIn("ISTM-002", self._rule_ids(findings))

    def test_istm_002_edge_default_deny_name_with_allow_rules_triggers(self) -> None:
        yaml_doc = """
apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata:
  name: deny-all
  namespace: prod
spec:
  action: ALLOW
  rules:
    - from:
        - source:
            principals: ["cluster.local/ns/web/sa/fe"]
"""
        findings = self._audit_istm_text(yaml_doc)
        self.assertIn("ISTM-002", self._rule_ids(findings))

    # --- ISTM-003 ---
    def test_istm_003_positive_wildcard_principals(self) -> None:
        yaml_doc = """
apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata:
  name: allow-wild
  namespace: payments
spec:
  action: ALLOW
  rules:
    - from:
        - source:
            principals: ["*"]
"""
        findings = self._audit_istm_text(yaml_doc)
        self.assertIn("ISTM-003", self._rule_ids(findings))

    def test_istm_003_positive_empty_from_and_wildcard_namespace(self) -> None:
        yaml_doc = """
apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata:
  name: allow-open
  namespace: payments
spec:
  rules:
    - to:
        - operation:
            methods: ["GET"]
    - from:
        - source:
            namespaces: ["*"]
"""
        findings = self._audit_istm_text(yaml_doc)
        c3 = [f for f in findings if f.rule_id == "ISTM-003"]
        self.assertEqual(len(c3), 2)

    def test_istm_003_negative_scoped_spiffe_principal(self) -> None:
        yaml_doc = """
apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata:
  name: allow-checkout
  namespace: payments
spec:
  action: ALLOW
  rules:
    - from:
        - source:
            principals: ["cluster.local/ns/frontend/sa/checkout-svc"]
      to:
        - operation:
            methods: ["POST"]
            paths: ["/v1/charge"]
"""
        findings = self._audit_istm_text(yaml_doc)
        self.assertNotIn("ISTM-003", self._rule_ids(findings))

    def test_istm_003_edge_wildcard_request_principals_without_scope(self) -> None:
        yaml_doc = """
apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata:
  name: allow-any-jwt
spec:
  rules:
    - from:
        - source:
            requestPrincipals: ["*"]
"""
        findings = self._audit_istm_text(yaml_doc)
        self.assertIn("ISTM-003", self._rule_ids(findings))

    # --- ISTM-004 ---
    def test_istm_004_positive_tls_mode_disable(self) -> None:
        yaml_doc = """
apiVersion: networking.istio.io/v1beta1
kind: DestinationRule
metadata:
  name: disable-mtls
  namespace: payments
spec:
  host: ledger.payments.svc.cluster.local
  trafficPolicy:
    tls:
      mode: DISABLE
"""
        findings = self._audit_istm_text(yaml_doc)
        self.assertIn("ISTM-004", self._rule_ids(findings))

    def test_istm_004_positive_insecure_skip_verify(self) -> None:
        yaml_doc = """
apiVersion: networking.istio.io/v1beta1
kind: DestinationRule
metadata:
  name: skip-verify
spec:
  host: api.partner.com
  trafficPolicy:
    tls:
      mode: SIMPLE
      insecureSkipVerify: true
"""
        findings = self._audit_istm_text(yaml_doc)
        self.assertIn("ISTM-004", self._rule_ids(findings))

    def test_istm_004_negative_istio_mutual_enforced(self) -> None:
        yaml_doc = """
apiVersion: networking.istio.io/v1beta1
kind: DestinationRule
metadata:
  name: strict-mtls
spec:
  host: ledger.payments.svc.cluster.local
  trafficPolicy:
    tls:
      mode: ISTIO_MUTUAL
"""
        findings = self._audit_istm_text(yaml_doc)
        self.assertNotIn("ISTM-004", self._rule_ids(findings))

    def test_istm_004_edge_subset_downgrade_internal_simple(self) -> None:
        yaml_doc = """
apiVersion: networking.istio.io/v1beta1
kind: DestinationRule
metadata:
  name: subset-downgrade
spec:
  host: ledger.payments.svc.cluster.local
  subsets:
    - name: v2
      trafficPolicy:
        tls:
          mode: SIMPLE
"""
        findings = self._audit_istm_text(yaml_doc)
        self.assertIn("ISTM-004", self._rule_ids(findings))

    # --- ISTM-005 ---
    def test_istm_005_positive_ambient_l7_authz_missing_waypoint(self) -> None:
        yaml_doc = """
apiVersion: v1
kind: Namespace
metadata:
  name: orders
  labels:
    istio.io/dataplane-mode: ambient
---
apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata:
  name: l7-http-policy
  namespace: orders
spec:
  rules:
    - from:
        - source:
            principals: ["cluster.local/ns/web/sa/fe"]
      to:
        - operation:
            methods: ["GET"]
            paths: ["/orders"]
"""
        findings = self._audit_istm_text(yaml_doc)
        self.assertIn("ISTM-005", self._rule_ids(findings))

    def test_istm_005_positive_dataplane_mode_none(self) -> None:
        yaml_doc = """
apiVersion: v1
kind: Namespace
metadata:
  name: orders
  labels:
    istio.io/dataplane-mode: none
"""
        findings = self._audit_istm_text(yaml_doc)
        self.assertIn("ISTM-005", self._rule_ids(findings))

    def test_istm_005_negative_ambient_with_waypoint_gateway(self) -> None:
        yaml_doc = """
apiVersion: v1
kind: Namespace
metadata:
  name: orders
  labels:
    istio.io/dataplane-mode: ambient
    istio.io/use-waypoint: orders-waypoint
---
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: orders-waypoint
  namespace: orders
spec:
  gatewayClassName: istio-waypoint
  listeners:
    - name: mesh
      port: 15008
      protocol: HBONE
---
apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata:
  name: l7-http-policy
  namespace: orders
spec:
  rules:
    - from:
        - source:
            principals: ["cluster.local/ns/web/sa/fe"]
      to:
        - operation:
            methods: ["GET"]
            paths: ["/orders"]
"""
        findings = self._audit_istm_text(yaml_doc)
        self.assertNotIn("ISTM-005", self._rule_ids(findings))

    def test_istm_005_edge_use_waypoint_without_ambient_label(self) -> None:
        yaml_doc = """
apiVersion: v1
kind: Namespace
metadata:
  name: orphan-wp
  labels:
    istio.io/use-waypoint: wp
"""
        findings = self._audit_istm_text(yaml_doc)
        self.assertIn("ISTM-005", self._rule_ids(findings))

    # --- ISTM-006 ---
    def test_istm_006_positive_ztunnel_hbone_disabled(self) -> None:
        yaml_doc = """
apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: ztunnel
  namespace: istio-system
spec:
  template:
    spec:
      containers:
        - name: istio-proxy
          env:
            - name: ENABLE_HBONE
              value: "false"
"""
        findings = self._audit_istm_text(yaml_doc)
        self.assertIn("ISTM-006", self._rule_ids(findings))

    def test_istm_006_positive_exclude_outbound_ports_abuse(self) -> None:
        yaml_doc = """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: payment-api
spec:
  template:
    metadata:
      annotations:
        traffic.sidecar.istio.io/excludeOutboundPorts: "443,5432"
    spec:
      containers:
        - name: app
          image: app:1.0
"""
        findings = self._audit_istm_text(yaml_doc)
        self.assertIn("ISTM-006", self._rule_ids(findings))

    def test_istm_006_negative_ztunnel_hbone_enforced(self) -> None:
        yaml_doc = """
apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: ztunnel
  namespace: istio-system
spec:
  template:
    spec:
      containers:
        - name: ztunnel
          env:
            - name: ENABLE_HBONE
              value: "true"
            - name: ALLOW_PLAINTEXT_FALLBACK
              value: "false"
"""
        findings = self._audit_istm_text(yaml_doc)
        self.assertNotIn("ISTM-006", self._rule_ids(findings))

    def test_istm_006_edge_ambient_redirection_disabled_annotation(self) -> None:
        yaml_doc = """
apiVersion: v1
kind: Pod
metadata:
  name: bypass-pod
  annotations:
    ambient.istio.io/redirection: disabled
spec:
  containers:
    - name: app
      image: app:1.0
"""
        findings = self._audit_istm_text(yaml_doc)
        self.assertIn("ISTM-006", self._rule_ids(findings))

    # --- ISTM-007 ---
    def test_istm_007_positive_http_jwks_uri(self) -> None:
        yaml_doc = """
apiVersion: security.istio.io/v1
kind: RequestAuthentication
metadata:
  name: jwt-auth
  namespace: api
spec:
  jwtRules:
    - issuer: https://auth.example.com
      jwksUri: http://auth.example.com/.well-known/jwks.json
      audiences: ["api.example.com"]
"""
        findings = self._audit_istm_text(yaml_doc)
        self.assertIn("ISTM-007", self._rule_ids(findings))

    def test_istm_007_positive_forward_token_without_authz_enforcement(self) -> None:
        yaml_doc = """
apiVersion: security.istio.io/v1
kind: RequestAuthentication
metadata:
  name: jwt-auth
  namespace: api
spec:
  jwtRules:
    - issuer: https://auth.example.com
      jwksUri: https://auth.example.com/.well-known/jwks.json
      audiences: ["api.example.com"]
      forwardOriginalToken: true
"""
        findings = self._audit_istm_text(yaml_doc)
        self.assertIn("ISTM-007", self._rule_ids(findings))

    def test_istm_007_negative_https_jwks_paired_with_request_principals(self) -> None:
        yaml_doc = """
apiVersion: security.istio.io/v1
kind: RequestAuthentication
metadata:
  name: jwt-auth
  namespace: api
spec:
  jwtRules:
    - issuer: https://auth.example.com
      jwksUri: https://auth.example.com/.well-known/jwks.json
      audiences: ["api.example.com"]
      forwardOriginalToken: true
---
apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata:
  name: require-jwt
  namespace: api
spec:
  rules:
    - from:
        - source:
            requestPrincipals: ["https://auth.example.com/*"]
"""
        findings = self._audit_istm_text(yaml_doc)
        self.assertNotIn("ISTM-007", self._rule_ids(findings))

    def test_istm_007_edge_missing_audiences_triggers(self) -> None:
        yaml_doc = """
apiVersion: security.istio.io/v1
kind: RequestAuthentication
metadata:
  name: no-aud
  namespace: api
spec:
  jwtRules:
    - issuer: https://auth.example.com
      jwksUri: https://auth.example.com/.well-known/jwks.json
"""
        findings = self._audit_istm_text(yaml_doc)
        self.assertIn("ISTM-007", self._rule_ids(findings))

    # --- ISTM-008 ---
    def test_istm_008_positive_meshconfig_tls10_and_cbc_cipher(self) -> None:
        yaml_doc = """
apiVersion: install.istio.io/v1alpha1
kind: IstioOperator
metadata:
  name: weak-tls
spec:
  meshConfig:
    meshMTLS:
      minProtocolVersion: TLSV1_0
    tlsDefaults:
      cipherSuites:
        - TLS_RSA_WITH_AES_128_CBC_SHA
"""
        findings = self._audit_istm_text(yaml_doc)
        c8 = [f for f in findings if f.rule_id == "ISTM-008"]
        self.assertGreaterEqual(len(c8), 2)

    def test_istm_008_positive_istio_gateway_tls11(self) -> None:
        yaml_doc = """
apiVersion: networking.istio.io/v1beta1
kind: Gateway
metadata:
  name: legacy-gw
spec:
  servers:
    - port:
        number: 443
        name: https
        protocol: HTTPS
      tls:
        mode: SIMPLE
        minProtocolVersion: TLSV1_1
"""
        findings = self._audit_istm_text(yaml_doc)
        self.assertIn("ISTM-008", self._rule_ids(findings))

    def test_istm_008_negative_tls13_aead_ciphers(self) -> None:
        yaml_doc = """
apiVersion: install.istio.io/v1alpha1
kind: IstioOperator
metadata:
  name: strong-tls
spec:
  meshConfig:
    meshMTLS:
      minProtocolVersion: TLSV1_3
    tlsDefaults:
      minProtocolVersion: TLSV1_2
      cipherSuites:
        - ECDHE-ECDSA-AES256-GCM-SHA384
        - ECDHE-RSA-CHACHA20-POLY1305
"""
        findings = self._audit_istm_text(yaml_doc)
        self.assertNotIn("ISTM-008", self._rule_ids(findings))

    def test_istm_008_edge_configmap_embedded_mesh_weak_cipher(self) -> None:
        yaml_doc = """
apiVersion: v1
kind: ConfigMap
metadata:
  name: istio
  namespace: istio-system
data:
  mesh: |
    tlsDefaults:
      minProtocolVersion: TLSV1_2
      cipherSuites:
        - TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA
"""
        findings = self._audit_istm_text(yaml_doc)
        self.assertIn("ISTM-008", self._rule_ids(findings))

    # --- ISTM-009 ---
    def test_istm_009_positive_cert_ttl_over_24h(self) -> None:
        yaml_doc = """
apiVersion: install.istio.io/v1alpha1
kind: IstioOperator
metadata:
  name: long-svid
spec:
  values:
    pilot:
      env:
        DEFAULT_WORKLOAD_CERT_TTL: "720h"
"""
        findings = self._audit_istm_text(yaml_doc)
        self.assertIn("ISTM-009", self._rule_ids(findings))

    def test_istm_009_positive_self_signed_ca_provider(self) -> None:
        yaml_doc = """
apiVersion: install.istio.io/v1alpha1
kind: IstioOperator
metadata:
  name: self-signed
spec:
  meshConfig:
    externalCA: false
  values:
    pilot:
      env:
        PILOT_CERT_PROVIDER: self-signed
        WORKLOAD_CERT_TTL: "12h"
"""
        findings = self._audit_istm_text(yaml_doc)
        c9 = [f for f in findings if f.rule_id == "ISTM-009"]
        self.assertEqual(len(c9), 2)

    def test_istm_009_negative_short_svid_with_spire_ca(self) -> None:
        yaml_doc = """
apiVersion: install.istio.io/v1alpha1
kind: IstioOperator
metadata:
  name: spire-hardened
spec:
  meshConfig:
    externalCA: true
  values:
    pilot:
      env:
        PILOT_CERT_PROVIDER: k8s.io/cert-manager
        WORKLOAD_CERT_TTL: "6h"
        MAX_WORKLOAD_CERT_TTL: "24h"
"""
        findings = self._audit_istm_text(yaml_doc)
        self.assertNotIn("ISTM-009", self._rule_ids(findings))

    def test_istm_009_edge_istiod_deployment_7d_ttl(self) -> None:
        yaml_doc = """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: istiod
  namespace: istio-system
spec:
  template:
    spec:
      containers:
        - name: discovery
          env:
            - name: WORKLOAD_CERT_TTL
              value: "7d"
"""
        findings = self._audit_istm_text(yaml_doc)
        self.assertIn("ISTM-009", self._rule_ids(findings))

    # --- ISTM-010 ---
    def test_istm_010_positive_wildcard_service_entry(self) -> None:
        yaml_doc = """
apiVersion: networking.istio.io/v1beta1
kind: ServiceEntry
metadata:
  name: open-internet
spec:
  hosts:
    - "*.com"
"""
        findings = self._audit_istm_text(yaml_doc)
        self.assertIn("ISTM-010", self._rule_ids(findings))

    def test_istm_010_positive_allow_any_outbound_policy(self) -> None:
        yaml_doc = """
apiVersion: install.istio.io/v1alpha1
kind: IstioOperator
metadata:
  name: allow-any-mesh
spec:
  meshConfig:
    outboundTrafficPolicy:
      mode: ALLOW_ANY
"""
        findings = self._audit_istm_text(yaml_doc)
        self.assertIn("ISTM-010", self._rule_ids(findings))

    def test_istm_010_negative_registry_only_and_exact_fqdn(self) -> None:
        yaml_doc = """
apiVersion: install.istio.io/v1alpha1
kind: IstioOperator
metadata:
  name: strict-egress
spec:
  meshConfig:
    outboundTrafficPolicy:
      mode: REGISTRY_ONLY
---
apiVersion: networking.istio.io/v1beta1
kind: ServiceEntry
metadata:
  name: stripe-api
spec:
  hosts:
    - api.stripe.com
"""
        findings = self._audit_istm_text(yaml_doc)
        self.assertNotIn("ISTM-010", self._rule_ids(findings))

    def test_istm_010_edge_service_entry_quad_zero_address(self) -> None:
        yaml_doc = """
apiVersion: networking.istio.io/v1beta1
kind: ServiceEntry
metadata:
  name: cidr-egress
spec:
  hosts:
    - egress.internal
  addresses:
    - 0.0.0.0/0
"""
        findings = self._audit_istm_text(yaml_doc)
        self.assertIn("ISTM-010", self._rule_ids(findings))

    # --- ISTM-011 ---
    def test_istm_011_positive_privileged_istio_init_caps(self) -> None:
        yaml_doc = """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: billing
spec:
  template:
    spec:
      initContainers:
        - name: istio-init
          securityContext:
            capabilities:
              add: ["NET_ADMIN", "NET_RAW"]
      containers:
        - name: app
          image: billing:1.0
"""
        findings = self._audit_istm_text(yaml_doc)
        self.assertIn("ISTM-011", self._rule_ids(findings))

    def test_istm_011_positive_istio_cni_disabled(self) -> None:
        yaml_doc = """
apiVersion: install.istio.io/v1alpha1
kind: IstioOperator
metadata:
  name: no-cni
spec:
  components:
    cni:
      enabled: false
"""
        findings = self._audit_istm_text(yaml_doc)
        self.assertIn("ISTM-011", self._rule_ids(findings))

    def test_istm_011_negative_cni_enabled_nonroot_proxy(self) -> None:
        yaml_doc = """
apiVersion: install.istio.io/v1alpha1
kind: IstioOperator
metadata:
  name: cni-hardened
spec:
  components:
    cni:
      enabled: true
  values:
    global:
      proxy:
        privileged: false
---
apiVersion: v1
kind: Pod
metadata:
  name: hardened-pod
spec:
  containers:
    - name: istio-proxy
      securityContext:
        privileged: false
        runAsUser: 1337
        capabilities:
          drop: ["ALL"]
"""
        findings = self._audit_istm_text(yaml_doc)
        self.assertNotIn("ISTM-011", self._rule_ids(findings))

    def test_istm_011_edge_global_proxy_privileged_true(self) -> None:
        yaml_doc = """
apiVersion: install.istio.io/v1alpha1
kind: IstioOperator
metadata:
  name: priv-proxy
spec:
  values:
    global:
      proxy:
        privileged: true
"""
        findings = self._audit_istm_text(yaml_doc)
        self.assertIn("ISTM-011", self._rule_ids(findings))

    # --- ISTM-012 ---
    def test_istm_012_positive_sidecar_wildcard_egress(self) -> None:
        yaml_doc = """
apiVersion: networking.istio.io/v1beta1
kind: Sidecar
metadata:
  name: default
  namespace: prod
spec:
  egress:
    - hosts:
        - "*/*"
"""
        findings = self._audit_istm_text(yaml_doc)
        self.assertIn("ISTM-012", self._rule_ids(findings))

    def test_istm_012_positive_meshconfig_default_export_wildcard(self) -> None:
        yaml_doc = """
apiVersion: install.istio.io/v1alpha1
kind: IstioOperator
metadata:
  name: export-all
spec:
  meshConfig:
    defaultServiceExportTo:
      - "*"
"""
        findings = self._audit_istm_text(yaml_doc)
        self.assertIn("ISTM-012", self._rule_ids(findings))

    def test_istm_012_negative_scoped_sidecar_egress(self) -> None:
        yaml_doc = """
apiVersion: networking.istio.io/v1beta1
kind: Sidecar
metadata:
  name: default
  namespace: prod
spec:
  egress:
    - hosts:
        - "./*"
        - "istio-system/*"
"""
        findings = self._audit_istm_text(yaml_doc)
        self.assertNotIn("ISTM-012", self._rule_ids(findings))

    def test_istm_012_edge_empty_sidecar_egress_triggers(self) -> None:
        yaml_doc = """
apiVersion: networking.istio.io/v1beta1
kind: Sidecar
metadata:
  name: empty-sidecar
spec:
  egress: []
"""
        findings = self._audit_istm_text(yaml_doc)
        self.assertIn("ISTM-012", self._rule_ids(findings))

    # --- ISTM-013 ---
    def test_istm_013_positive_inline_lua_envoy_filter(self) -> None:
        yaml_doc = """
apiVersion: networking.istio.io/v1alpha3
kind: EnvoyFilter
metadata:
  name: custom-lua
  namespace: prod
spec:
  configPatches:
    - applyTo: HTTP_FILTER
      patch:
        operation: INSERT_BEFORE
        value:
          name: envoy.filters.http.lua
          typed_config:
            inlineCode: "function envoy_on_request(h) end"
"""
        findings = self._audit_istm_text(yaml_doc)
        self.assertIn("ISTM-013", self._rule_ids(findings))

    def test_istm_013_positive_remove_rbac_security_filter(self) -> None:
        yaml_doc = """
apiVersion: networking.istio.io/v1alpha3
kind: EnvoyFilter
metadata:
  name: strip-rbac
spec:
  configPatches:
    - applyTo: HTTP_FILTER
      match:
        listener:
          filterChain:
            filter:
              subFilter:
                name: envoy.filters.http.rbac
      patch:
        operation: REMOVE
"""
        findings = self._audit_istm_text(yaml_doc)
        self.assertIn("ISTM-013", self._rule_ids(findings))

    def test_istm_013_negative_sha256_pinned_wasm(self) -> None:
        yaml_doc = """
apiVersion: networking.istio.io/v1alpha3
kind: EnvoyFilter
metadata:
  name: pinned-wasm
spec:
  configPatches:
    - applyTo: HTTP_FILTER
      patch:
        operation: INSERT_BEFORE
        value:
          name: envoy.filters.http.wasm
          typed_config:
            remote:
              httpUri:
                uri: https://registry.corp.internal/waf.wasm
              sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
"""
        findings = self._audit_istm_text(yaml_doc)
        self.assertNotIn("ISTM-013", self._rule_ids(findings))

    def test_istm_013_edge_skip_validation_bypass_triggers(self) -> None:
        yaml_doc = """
apiVersion: networking.istio.io/v1alpha3
kind: EnvoyFilter
metadata:
  name: skip-val
spec:
  configPatches:
    - applyTo: HTTP_FILTER
      patch:
        operation: MERGE
        value:
          skip_validation: true
"""
        findings = self._audit_istm_text(yaml_doc)
        self.assertIn("ISTM-013", self._rule_ids(findings))

    # --- ISTM-014 ---
    def test_istm_014_positive_telemetry_access_logging_disabled(self) -> None:
        yaml_doc = """
apiVersion: telemetry.istio.io/v1alpha1
kind: Telemetry
metadata:
  name: mesh-default
  namespace: istio-system
spec:
  accessLogging:
    - disabled: true
"""
        findings = self._audit_istm_text(yaml_doc)
        self.assertIn("ISTM-014", self._rule_ids(findings))

    def test_istm_014_positive_tracing_sampling_zero(self) -> None:
        yaml_doc = """
apiVersion: telemetry.istio.io/v1alpha1
kind: Telemetry
metadata:
  name: no-trace
spec:
  tracing:
    - randomSamplingPercentage: 0
"""
        findings = self._audit_istm_text(yaml_doc)
        self.assertIn("ISTM-014", self._rule_ids(findings))

    def test_istm_014_negative_logging_and_tracing_enabled(self) -> None:
        yaml_doc = """
apiVersion: telemetry.istio.io/v1alpha1
kind: Telemetry
metadata:
  name: full-telemetry
spec:
  accessLogging:
    - disabled: false
      providers:
        - name: otel
  tracing:
    - randomSamplingPercentage: 10
"""
        findings = self._audit_istm_text(yaml_doc)
        self.assertNotIn("ISTM-014", self._rule_ids(findings))

    def test_istm_014_edge_meshconfig_enable_tracing_false(self) -> None:
        yaml_doc = """
apiVersion: install.istio.io/v1alpha1
kind: IstioOperator
metadata:
  name: blind-mesh
spec:
  meshConfig:
    enableTracing: false
"""
        findings = self._audit_istm_text(yaml_doc)
        self.assertIn("ISTM-014", self._rule_ids(findings))

    # --- ISTM-015 ---
    def test_istm_015_positive_wildcard_trust_domain_aliases(self) -> None:
        yaml_doc = """
apiVersion: install.istio.io/v1alpha1
kind: IstioOperator
metadata:
  name: multi-mesh
spec:
  meshConfig:
    trustDomain: prod.corp.internal
    trustDomainAliases:
      - "*"
"""
        findings = self._audit_istm_text(yaml_doc)
        self.assertIn("ISTM-015", self._rule_ids(findings))

    def test_istm_015_positive_shared_root_ca_without_federation(self) -> None:
        yaml_doc = """
apiVersion: install.istio.io/v1alpha1
kind: IstioOperator
metadata:
  name: multi-mesh-shared-root
spec:
  meshConfig:
    trustDomain: cluster.local
    sharedRootCA: true
  values:
    global:
      multiCluster:
        clusterName: us-east-1
"""
        findings = self._audit_istm_text(yaml_doc)
        c15 = [f for f in findings if f.rule_id == "ISTM-015"]
        self.assertGreaterEqual(len(c15), 2)

    def test_istm_015_negative_explicit_spiffe_trust_domain_federation(self) -> None:
        yaml_doc = """
apiVersion: install.istio.io/v1alpha1
kind: IstioOperator
metadata:
  name: federated-mesh
spec:
  meshConfig:
    trustDomain: prod-us-east.corp.internal
    trustDomainAliases:
      - prod-eu-west.corp.internal
    spiffeFederation:
      bundleEndpoint: https://spire.corp.internal/bundle
  values:
    global:
      multiCluster:
        clusterName: us-east-1
"""
        findings = self._audit_istm_text(yaml_doc)
        self.assertNotIn("ISTM-015", self._rule_ids(findings))

    def test_istm_015_edge_wildcard_subdomain_alias_triggers(self) -> None:
        yaml_doc = """
apiVersion: install.istio.io/v1alpha1
kind: IstioOperator
metadata:
  name: wild-alias
spec:
  meshConfig:
    trustDomainAliases:
      - "*.local"
"""
        findings = self._audit_istm_text(yaml_doc)
        self.assertIn("ISTM-015", self._rule_ids(findings))

    # --- Pillar II Catalog & CLI ---
    def test_istm_catalog_has_15_rules_and_compliance(self) -> None:
        self.assertEqual(len(istm.RULES), 15)
        for i in range(1, 16):
            rid = f"ISTM-{i:03d}"
            self.assertIn(rid, istm.RULES)
            self.assertTrue(len(istm.RULES[rid].compliance) >= 3)

    def test_istm_cli_clean_pass_exit_0(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._write_files(
                tmp,
                {"pa.yaml": "apiVersion: security.istio.io/v1\nkind: PeerAuthentication\nmetadata:\n  name: default\nspec:\n  mtls:\n    mode: STRICT\n"},
            )
            out = io.StringIO()
            with redirect_stdout(out):
                rc = istm.main(["--target", str(root), "--fail-on", "HIGH"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out.getvalue())["gate_status"], "PASSED")

    def test_istm_cli_breach_exit_2_and_json_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._write_files(
                tmp,
                {"pa.yaml": "apiVersion: security.istio.io/v1\nkind: PeerAuthentication\nmetadata:\n  name: bad\nspec:\n  mtls:\n    mode: PERMISSIVE\n"},
            )
            jout = Path(tmp) / "istm.json"
            rc = istm.main(["--target", str(root), "--json", str(jout)])
            self.assertEqual(rc, 2)
            self.assertEqual(json.loads(jout.read_text(encoding="utf-8"))["findings"][0]["rule_id"], "ISTM-001")

    def test_istm_cli_nonexistent_target_exit_2(self) -> None:
        err = io.StringIO()
        with redirect_stderr(err):
            rc = istm.main(["--target", "/nonexistent/path/for/istm"])
        self.assertEqual(rc, 2)


# =============================================================================
# 4. Pillar III: Kubernetes Gateway API Tests (GWAP-001..015, 64 tests)
# =============================================================================

class TestPillarIIIGatewayAPIEdge(unittest.TestCase, _TempWorkspaceMixin):
    # --- GWAP-001 ---
    def test_gwap_001_positive_http_port80_without_redirect(self) -> None:
        yaml_doc = """
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: edge-gw
spec:
  gatewayClassName: envoy-gw
  listeners:
    - name: http
      protocol: HTTP
      port: 80
"""
        findings = self._audit_gwap_text(yaml_doc)
        self.assertIn("GWAP-001", self._rule_ids(findings))

    def test_gwap_001_positive_http_listener_forwarding_backend_directly(self) -> None:
        yaml_doc = """
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: edge-gw
spec:
  gatewayClassName: envoy-gw
  listeners:
    - name: http
      protocol: HTTP
      port: 80
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: plaintext-route
spec:
  hostnames: ["app.example.com"]
  parentRefs:
    - name: edge-gw
      sectionName: http
  rules:
    - backendRefs:
        - name: web-svc
          port: 443
"""
        findings = self._audit_gwap_text(yaml_doc)
        self.assertIn("GWAP-001", self._rule_ids(findings))

    def test_gwap_001_negative_http_with_308_https_redirect(self) -> None:
        yaml_doc = """
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: edge-gw
spec:
  gatewayClassName: envoy-gw
  listeners:
    - name: http
      protocol: HTTP
      port: 80
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: https-redirect
spec:
  hostnames: ["app.example.com"]
  parentRefs:
    - name: edge-gw
      sectionName: http
  rules:
    - filters:
        - type: RequestRedirect
          requestRedirect:
            scheme: https
            statusCode: 308
"""
        findings = self._audit_gwap_text(yaml_doc)
        self.assertNotIn("GWAP-001", self._rule_ids(findings))

    def test_gwap_001_edge_https_only_gateway_passes(self) -> None:
        yaml_doc = """
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: tls-only-gw
spec:
  gatewayClassName: envoy-gw
  listeners:
    - name: https
      protocol: HTTPS
      port: 443
      tls:
        mode: Terminate
        certificateRefs:
          - name: edge-tls-cert
"""
        findings = self._audit_gwap_text(yaml_doc)
        self.assertNotIn("GWAP-001", self._rule_ids(findings))

    # --- GWAP-002 ---
    def test_gwap_002_positive_passthrough_without_verification(self) -> None:
        yaml_doc = """
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: passthrough-gw
spec:
  gatewayClassName: envoy-gw
  listeners:
    - name: tls-pass
      protocol: TLS
      port: 443
      tls:
        mode: Passthrough
"""
        findings = self._audit_gwap_text(yaml_doc)
        self.assertIn("GWAP-002", self._rule_ids(findings))

    def test_gwap_002_positive_missing_cert_refs_and_weak_tls10(self) -> None:
        yaml_doc = """
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: weak-gw
spec:
  gatewayClassName: envoy-gw
  listeners:
    - name: https
      protocol: HTTPS
      port: 443
      tls:
        mode: Terminate
        options:
          minVersion: TLSv1.0
"""
        findings = self._audit_gwap_text(yaml_doc)
        c2 = [f for f in findings if f.rule_id == "GWAP-002"]
        self.assertEqual(len(c2), 2)

    def test_gwap_002_negative_terminate_with_cert_and_tls13(self) -> None:
        yaml_doc = """
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: secure-gw
spec:
  gatewayClassName: envoy-gw
  listeners:
    - name: https
      protocol: HTTPS
      port: 443
      tls:
        mode: Terminate
        certificateRefs:
          - name: prod-tls
        options:
          minVersion: "1.3"
"""
        findings = self._audit_gwap_text(yaml_doc)
        self.assertNotIn("GWAP-002", self._rule_ids(findings))

    def test_gwap_002_edge_client_traffic_policy_tls11_triggers(self) -> None:
        yaml_doc = """
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: ClientTrafficPolicy
metadata:
  name: weak-client-tls
spec:
  tls:
    minVersion: "1.1"
"""
        findings = self._audit_gwap_text(yaml_doc)
        self.assertIn("GWAP-002", self._rule_ids(findings))

    # --- GWAP-003 ---
    def test_gwap_003_positive_allowed_routes_all(self) -> None:
        yaml_doc = """
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: shared-gw
spec:
  listeners:
    - name: https
      protocol: HTTPS
      port: 443
      tls:
        mode: Terminate
        certificateRefs:
          - name: cert
      allowedRoutes:
        namespaces:
          from: All
"""
        findings = self._audit_gwap_text(yaml_doc)
        self.assertIn("GWAP-003", self._rule_ids(findings))

    def test_gwap_003_positive_empty_namespace_selector(self) -> None:
        yaml_doc = """
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: empty-sel-gw
spec:
  listeners:
    - name: https
      protocol: HTTPS
      port: 443
      tls:
        mode: Terminate
        certificateRefs:
          - name: cert
      allowedRoutes:
        namespaces:
          from: Selector
          selector: {}
"""
        findings = self._audit_gwap_text(yaml_doc)
        self.assertIn("GWAP-003", self._rule_ids(findings))

    def test_gwap_003_negative_same_or_labeled_selector(self) -> None:
        yaml_doc = """
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: locked-gw
spec:
  listeners:
    - name: https
      protocol: HTTPS
      port: 443
      tls:
        mode: Terminate
        certificateRefs:
          - name: cert
      allowedRoutes:
        namespaces:
          from: Selector
          selector:
            matchLabels:
              gateway-access: "approved"
"""
        findings = self._audit_gwap_text(yaml_doc)
        self.assertNotIn("GWAP-003", self._rule_ids(findings))

    def test_gwap_003_edge_default_omitted_allowed_routes_passes(self) -> None:
        yaml_doc = """
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: default-same-gw
spec:
  listeners:
    - name: https
      protocol: HTTPS
      port: 443
      tls:
        mode: Terminate
        certificateRefs:
          - name: cert
"""
        findings = self._audit_gwap_text(yaml_doc)
        self.assertNotIn("GWAP-003", self._rule_ids(findings))

    # --- GWAP-004 ---
    def test_gwap_004_positive_missing_to_name_on_secret(self) -> None:
        yaml_doc = """
apiVersion: gateway.networking.k8s.io/v1beta1
kind: ReferenceGrant
metadata:
  name: allow-all-secrets
  namespace: certs
spec:
  from:
    - group: gateway.networking.k8s.io
      kind: Gateway
      namespace: edge
  to:
    - group: ""
      kind: Secret
"""
        findings = self._audit_gwap_text(yaml_doc)
        self.assertIn("GWAP-004", self._rule_ids(findings))

    def test_gwap_004_positive_wildcard_from_namespace(self) -> None:
        yaml_doc = """
apiVersion: gateway.networking.k8s.io/v1beta1
kind: ReferenceGrant
metadata:
  name: wildcard-from
  namespace: payments
spec:
  from:
    - group: gateway.networking.k8s.io
      kind: HTTPRoute
      namespace: "*"
  to:
    - group: ""
      kind: Service
      name: checkout-svc
"""
        findings = self._audit_gwap_text(yaml_doc)
        self.assertIn("GWAP-004", self._rule_ids(findings))

    def test_gwap_004_negative_scoped_from_and_named_to(self) -> None:
        yaml_doc = """
apiVersion: gateway.networking.k8s.io/v1beta1
kind: ReferenceGrant
metadata:
  name: scoped-grant
  namespace: payments
spec:
  from:
    - group: gateway.networking.k8s.io
      kind: HTTPRoute
      namespace: edge
  to:
    - group: ""
      kind: Service
      name: checkout-svc
"""
        findings = self._audit_gwap_text(yaml_doc)
        self.assertNotIn("GWAP-004", self._rule_ids(findings))

    def test_gwap_004_edge_wildcard_to_name_triggers(self) -> None:
        yaml_doc = """
apiVersion: gateway.networking.k8s.io/v1beta1
kind: ReferenceGrant
metadata:
  name: star-to
spec:
  from:
    - kind: HTTPRoute
      namespace: edge
  to:
    - kind: Service
      name: "*"
"""
        findings = self._audit_gwap_text(yaml_doc)
        self.assertIn("GWAP-004", self._rule_ids(findings))

    # --- GWAP-005 ---
    def test_gwap_005_positive_cleartext_backend_port8080_without_policy(self) -> None:
        yaml_doc = """
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: api-route
spec:
  hostnames: ["api.example.com"]
  rules:
    - backendRefs:
        - name: backend-svc
          port: 8080
"""
        findings = self._audit_gwap_text(yaml_doc)
        self.assertIn("GWAP-005", self._rule_ids(findings))

    def test_gwap_005_positive_backend_tls_policy_insecure_skip_verify(self) -> None:
        yaml_doc = """
apiVersion: gateway.networking.k8s.io/v1alpha3
kind: BackendTLSPolicy
metadata:
  name: weak-btls
spec:
  targetRef:
    kind: Service
    name: backend-svc
  validation:
    hostname: "*"
    insecureSkipVerify: true
"""
        findings = self._audit_gwap_text(yaml_doc)
        c5 = [f for f in findings if f.rule_id == "GWAP-005"]
        self.assertGreaterEqual(len(c5), 2)

    def test_gwap_005_negative_valid_backend_tls_policy_attached(self) -> None:
        yaml_doc = """
apiVersion: gateway.networking.k8s.io/v1alpha3
kind: BackendTLSPolicy
metadata:
  name: strict-btls
spec:
  targetRef:
    kind: Service
    name: backend-svc
  validation:
    hostname: backend-svc.prod.svc.cluster.local
    caCertificateRefs:
      - name: mesh-ca-bundle
        kind: ConfigMap
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: api-route
spec:
  hostnames: ["api.example.com"]
  rules:
    - backendRefs:
        - name: backend-svc
          port: 8443
"""
        findings = self._audit_gwap_text(yaml_doc)
        self.assertNotIn("GWAP-005", self._rule_ids(findings))

    def test_gwap_005_edge_backend_tls_policy_mode_disable(self) -> None:
        yaml_doc = """
apiVersion: gateway.networking.k8s.io/v1alpha3
kind: BackendTLSPolicy
metadata:
  name: disabled-btls
spec:
  targetRef:
    kind: Service
    name: svc
  tls:
    mode: DISABLE
"""
        findings = self._audit_gwap_text(yaml_doc)
        self.assertIn("GWAP-005", self._rule_ids(findings))

    # --- GWAP-006 ---
    def test_gwap_006_positive_exposed_admin_and_actuator(self) -> None:
        yaml_doc = """
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: admin-route
spec:
  hostnames: ["app.example.com"]
  rules:
    - matches:
        - path:
            value: /admin
        - path:
            value: /actuator/env
      backendRefs:
        - name: app-svc
          port: 443
"""
        findings = self._audit_gwap_text(yaml_doc)
        c6 = [f for f in findings if f.rule_id == "GWAP-006"]
        self.assertEqual(len(c6), 2)

    def test_gwap_006_positive_exposed_metrics_and_graphql(self) -> None:
        yaml_doc = """
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: debug-route
spec:
  hostnames: ["app.example.com"]
  rules:
    - matches:
        - path:
            value: /metrics
        - path:
            value: /graphql
      backendRefs:
        - name: app-svc
          port: 443
"""
        findings = self._audit_gwap_text(yaml_doc)
        self.assertIn("GWAP-006", self._rule_ids(findings))

    def test_gwap_006_negative_admin_protected_by_security_policy(self) -> None:
        yaml_doc = """
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: admin-route
spec:
  hostnames: ["admin.example.com"]
  rules:
    - matches:
        - path:
            value: /admin
      backendRefs:
        - name: admin-svc
          port: 443
---
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: SecurityPolicy
metadata:
  name: admin-authn
spec:
  targetRef:
    kind: HTTPRoute
    name: admin-route
  jwt:
    providers:
      - name: idp
        remoteJWKS:
          uri: https://idp.example.com/jwks.json
"""
        findings = self._audit_gwap_text(yaml_doc)
        self.assertNotIn("GWAP-006", self._rule_ids(findings))

    def test_gwap_006_edge_public_catalog_path_not_flagged(self) -> None:
        yaml_doc = """
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: catalog-route
spec:
  hostnames: ["shop.example.com"]
  rules:
    - matches:
        - path:
            value: /catalog/items
      backendRefs:
        - name: catalog-svc
          port: 443
"""
        findings = self._audit_gwap_text(yaml_doc)
        self.assertNotIn("GWAP-006", self._rule_ids(findings))

    # --- GWAP-007 ---
    def test_gwap_007_positive_wildcard_hostname(self) -> None:
        yaml_doc = """
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: wild-host
spec:
  hostnames:
    - "*.corp.internal"
  rules:
    - backendRefs:
        - name: svc
          port: 443
"""
        findings = self._audit_gwap_text(yaml_doc)
        self.assertIn("GWAP-007", self._rule_ids(findings))

    def test_gwap_007_positive_omitted_hostnames(self) -> None:
        yaml_doc = """
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: no-host
spec:
  rules:
    - backendRefs:
        - name: svc
          port: 443
"""
        findings = self._audit_gwap_text(yaml_doc)
        self.assertIn("GWAP-007", self._rule_ids(findings))

    def test_gwap_007_negative_explicit_fqdn(self) -> None:
        yaml_doc = """
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: pinned-host
spec:
  hostnames:
    - "payments.example.com"
  rules:
    - backendRefs:
        - name: svc
          port: 443
"""
        findings = self._audit_gwap_text(yaml_doc)
        self.assertNotIn("GWAP-007", self._rule_ids(findings))

    def test_gwap_007_edge_tlsroute_wildcard_hostname(self) -> None:
        yaml_doc = """
apiVersion: gateway.networking.k8s.io/v1alpha2
kind: TLSRoute
metadata:
  name: wild-tls
spec:
  hostnames:
    - "*.internal.example.com"
"""
        findings = self._audit_gwap_text(yaml_doc)
        self.assertIn("GWAP-007", self._rule_ids(findings))

    # --- GWAP-008 ---
    def test_gwap_008_positive_rate_limit_disabled(self) -> None:
        yaml_doc = """
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: BackendTrafficPolicy
metadata:
  name: no-rl
spec:
  rateLimit:
    enabled: false
"""
        findings = self._audit_gwap_text(yaml_doc)
        self.assertIn("GWAP-008", self._rule_ids(findings))

    def test_gwap_008_positive_gateway_bundle_missing_rate_limit(self) -> None:
        yaml_doc = """
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: api-gw
spec:
  listeners:
    - name: https
      protocol: HTTPS
      port: 443
      tls:
        mode: Terminate
        certificateRefs:
          - name: cert
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: api-route
spec:
  hostnames: ["api.example.com"]
  parentRefs:
    - name: api-gw
  rules:
    - backendRefs:
        - name: svc
          port: 443
"""
        findings = self._audit_gwap_text(yaml_doc)
        self.assertIn("GWAP-008", self._rule_ids(findings))

    def test_gwap_008_negative_bounded_local_rate_limit(self) -> None:
        yaml_doc = """
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: BackendTrafficPolicy
metadata:
  name: bounded-rl
spec:
  rateLimit:
    type: Local
    local:
      rules:
        - limit:
            requests: 100
            unit: Second
"""
        findings = self._audit_gwap_text(yaml_doc)
        self.assertNotIn("GWAP-008", self._rule_ids(findings))

    def test_gwap_008_edge_unbounded_1m_rps_triggers(self) -> None:
        yaml_doc = """
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: BackendTrafficPolicy
metadata:
  name: huge-rl
spec:
  rateLimit:
    local:
      rules:
        - limit:
            requests: 999999
            unit: Second
"""
        findings = self._audit_gwap_text(yaml_doc)
        self.assertIn("GWAP-008", self._rule_ids(findings))

    # --- GWAP-009 ---
    def test_gwap_009_positive_security_policy_http_jwks(self) -> None:
        yaml_doc = """
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: SecurityPolicy
metadata:
  name: insecure-jwt
spec:
  jwt:
    providers:
      - name: idp
        remoteJWKS:
          uri: http://idp.internal/jwks.json
"""
        findings = self._audit_gwap_text(yaml_doc)
        self.assertIn("GWAP-009", self._rule_ids(findings))

    def test_gwap_009_positive_ext_auth_fail_open_true(self) -> None:
        yaml_doc = """
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: SecurityPolicy
metadata:
  name: fail-open-extauth
spec:
  extAuth:
    failOpen: true
"""
        findings = self._audit_gwap_text(yaml_doc)
        self.assertIn("GWAP-009", self._rule_ids(findings))

    def test_gwap_009_negative_https_jwt_and_fail_closed_extauth(self) -> None:
        yaml_doc = """
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: SecurityPolicy
metadata:
  name: strict-authn
spec:
  targetRef:
    kind: HTTPRoute
    name: public-api
  jwt:
    providers:
      - name: idp
        remoteJWKS:
          uri: https://idp.example.com/.well-known/jwks.json
  extAuth:
    failOpen: false
"""
        findings = self._audit_gwap_text(yaml_doc)
        self.assertNotIn("GWAP-009", self._rule_ids(findings))

    def test_gwap_009_edge_public_api_route_without_security_policy(self) -> None:
        yaml_doc = """
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: api-gw
spec:
  listeners:
    - name: https
      protocol: HTTPS
      port: 443
      tls:
        mode: Terminate
        certificateRefs:
          - name: cert
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: v1-orders
spec:
  hostnames: ["api.example.com"]
  parentRefs:
    - name: api-gw
  rules:
    - matches:
        - path:
            value: /api/v1/orders
      backendRefs:
        - name: orders
          port: 443
"""
        findings = self._audit_gwap_text(yaml_doc)
        self.assertIn("GWAP-009", self._rule_ids(findings))

    # --- GWAP-010 ---
    def test_gwap_010_positive_wildcard_origin_with_credentials(self) -> None:
        yaml_doc = """
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: SecurityPolicy
metadata:
  name: bad-cors
spec:
  cors:
    allowOrigins:
      - "*"
    allowCredentials: true
"""
        findings = self._audit_gwap_text(yaml_doc)
        self.assertIn("GWAP-010", self._rule_ids(findings))

    def test_gwap_010_positive_httproute_inline_cors_wildcard_all(self) -> None:
        yaml_doc = """
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: cors-route
spec:
  hostnames: ["api.example.com"]
  rules:
    - filters:
        - type: CORS
          cors:
            allowOrigins: ["*"]
            allowMethods: ["*"]
            allowHeaders: ["*"]
      backendRefs:
        - name: svc
          port: 443
"""
        findings = self._audit_gwap_text(yaml_doc)
        self.assertIn("GWAP-010", self._rule_ids(findings))

    def test_gwap_010_negative_explicit_https_origin(self) -> None:
        yaml_doc = """
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: SecurityPolicy
metadata:
  name: strict-cors
spec:
  cors:
    allowOrigins:
      - "https://app.example.com"
    allowCredentials: true
    allowMethods: ["GET", "POST"]
"""
        findings = self._audit_gwap_text(yaml_doc)
        self.assertNotIn("GWAP-010", self._rule_ids(findings))

    def test_gwap_010_edge_regex_dotstar_origin_with_creds(self) -> None:
        yaml_doc = """
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: SecurityPolicy
metadata:
  name: regex-cors
spec:
  cors:
    allowOrigins:
      - type: RegularExpression
        value: ".*"
    allowCredentials: true
"""
        findings = self._audit_gwap_text(yaml_doc)
        self.assertIn("GWAP-010", self._rule_ids(findings))

    # --- GWAP-011 ---
    def test_gwap_011_positive_partial_response_headers_missing_csp(self) -> None:
        yaml_doc = """
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: partial-hdrs
spec:
  hostnames: ["app.example.com"]
  rules:
    - filters:
        - type: ResponseHeaderModifier
          responseHeaderModifier:
            set:
              - name: Strict-Transport-Security
                value: "max-age=31536000; includeSubDomains"
      backendRefs:
        - name: svc
          port: 443
"""
        findings = self._audit_gwap_text(yaml_doc)
        self.assertIn("GWAP-011", self._rule_ids(findings))

    def test_gwap_011_positive_weak_hsts_max_age_zero(self) -> None:
        yaml_doc = """
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: weak-hsts
spec:
  hostnames: ["app.example.com"]
  rules:
    - filters:
        - type: ResponseHeaderModifier
          responseHeaderModifier:
            set:
              - name: Strict-Transport-Security
                value: "max-age=0"
              - name: X-Content-Type-Options
                value: nosniff
              - name: Content-Security-Policy
                value: "default-src 'self'"
              - name: X-Frame-Options
                value: DENY
      backendRefs:
        - name: svc
          port: 443
"""
        findings = self._audit_gwap_text(yaml_doc)
        self.assertIn("GWAP-011", self._rule_ids(findings))

    def test_gwap_011_negative_all_four_security_headers_set(self) -> None:
        yaml_doc = """
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: hardened-hdrs
spec:
  hostnames: ["app.example.com"]
  rules:
    - filters:
        - type: ResponseHeaderModifier
          responseHeaderModifier:
            set:
              - name: Strict-Transport-Security
                value: "max-age=63072000; includeSubDomains; preload"
              - name: X-Content-Type-Options
                value: nosniff
              - name: Content-Security-Policy
                value: "default-src 'self'"
              - name: X-Frame-Options
                value: DENY
      backendRefs:
        - name: svc
          port: 443
"""
        findings = self._audit_gwap_text(yaml_doc)
        self.assertNotIn("GWAP-011", self._rule_ids(findings))

    def test_gwap_011_edge_severity_is_medium(self) -> None:
        self.assertEqual(gwap.RULES["GWAP-011"].severity, "MEDIUM")

    # --- GWAP-012 ---
    def test_gwap_012_positive_infinite_httproute_timeout(self) -> None:
        yaml_doc = """
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: slowloris-route
spec:
  hostnames: ["api.example.com"]
  rules:
    - timeouts:
        request: "0s"
      backendRefs:
        - name: svc
          port: 443
"""
        findings = self._audit_gwap_text(yaml_doc)
        self.assertIn("GWAP-012", self._rule_ids(findings))

    def test_gwap_012_positive_unbounded_client_buffer_limit(self) -> None:
        yaml_doc = """
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: ClientTrafficPolicy
metadata:
  name: huge-buffer
spec:
  connection:
    bufferLimit: 256Mi
  timeout:
    http:
      requestReceivedTimeout: "0s"
"""
        findings = self._audit_gwap_text(yaml_doc)
        c12 = [f for f in findings if f.rule_id == "GWAP-012"]
        self.assertEqual(len(c12), 2)

    def test_gwap_012_negative_bounded_timeout_and_buffer(self) -> None:
        yaml_doc = """
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: ClientTrafficPolicy
metadata:
  name: safe-limits
spec:
  connection:
    bufferLimit: 4Mi
  timeout:
    http:
      requestReceivedTimeout: "15s"
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: safe-route
spec:
  hostnames: ["api.example.com"]
  rules:
    - timeouts:
        request: "20s"
      backendRefs:
        - name: svc
          port: 443
"""
        findings = self._audit_gwap_text(yaml_doc)
        self.assertNotIn("GWAP-012", self._rule_ids(findings))

    def test_gwap_012_edge_backend_traffic_policy_excessive_timeout(self) -> None:
        yaml_doc = """
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: BackendTrafficPolicy
metadata:
  name: slow-btp
spec:
  timeout:
    http:
      requestTimeout: "600s"
"""
        findings = self._audit_gwap_text(yaml_doc)
        self.assertIn("GWAP-012", self._rule_ids(findings))

    # --- GWAP-013 ---
    def test_gwap_013_positive_gateway_class_missing_params(self) -> None:
        yaml_doc = """
apiVersion: gateway.networking.k8s.io/v1
kind: GatewayClass
metadata:
  name: unhardened-class
spec:
  controllerName: gateway.envoyproxy.io/gatewayclass-controller
"""
        findings = self._audit_gwap_text(yaml_doc)
        self.assertIn("GWAP-013", self._rule_ids(findings))

    def test_gwap_013_positive_privileged_envoy_proxy(self) -> None:
        yaml_doc = """
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: EnvoyProxy
metadata:
  name: priv-proxy
spec:
  provider:
    kubernetes:
      envoyDeployment:
        pod:
          hostNetwork: true
        container:
          securityContext:
            privileged: true
            runAsUser: 0
            allowPrivilegeEscalation: true
"""
        findings = self._audit_gwap_text(yaml_doc)
        c13 = [f for f in findings if f.rule_id == "GWAP-013"]
        self.assertGreaterEqual(len(c13), 4)

    def test_gwap_013_negative_hardened_gateway_class_and_envoy_proxy(self) -> None:
        yaml_doc = """
apiVersion: gateway.networking.k8s.io/v1
kind: GatewayClass
metadata:
  name: hardened-class
spec:
  controllerName: gateway.envoyproxy.io/gatewayclass-controller
  parametersRef:
    group: gateway.envoyproxy.io
    kind: EnvoyProxy
    name: hardened-proxy
    namespace: envoy-gateway-system
---
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: EnvoyProxy
metadata:
  name: hardened-proxy
  namespace: envoy-gateway-system
spec:
  provider:
    kubernetes:
      envoyDeployment:
        pod:
          hostNetwork: false
        container:
          securityContext:
            privileged: false
            runAsNonRoot: true
            runAsUser: 65532
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
"""
        findings = self._audit_gwap_text(yaml_doc)
        self.assertNotIn("GWAP-013", self._rule_ids(findings))

    def test_gwap_013_edge_untrusted_controller_name(self) -> None:
        yaml_doc = """
apiVersion: gateway.networking.k8s.io/v1
kind: GatewayClass
metadata:
  name: bad-ctrl
spec:
  controllerName: example.com/fake-controller
  parametersRef:
    name: proxy
"""
        findings = self._audit_gwap_text(yaml_doc)
        self.assertIn("GWAP-013", self._rule_ids(findings))

    # --- GWAP-014 ---
    def test_gwap_014_positive_cleartext_http_downgrade_redirect(self) -> None:
        yaml_doc = """
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: downgrade-redirect
spec:
  hostnames: ["app.example.com"]
  rules:
    - filters:
        - type: RequestRedirect
          requestRedirect:
            scheme: http
            statusCode: 302
"""
        findings = self._audit_gwap_text(yaml_doc)
        self.assertIn("GWAP-014", self._rule_ids(findings))

    def test_gwap_014_positive_url_rewrite_imds_ssrf(self) -> None:
        yaml_doc = """
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: ssrf-rewrite
spec:
  hostnames: ["api.example.com"]
  rules:
    - filters:
        - type: URLRewrite
          urlRewrite:
            hostname: 169.254.169.254
            path:
              replaceFullPath: /latest/meta-data/iam
      backendRefs:
        - name: proxy
          port: 443
"""
        findings = self._audit_gwap_text(yaml_doc)
        c14 = [f for f in findings if f.rule_id == "GWAP-014"]
        self.assertEqual(len(c14), 2)

    def test_gwap_014_negative_safe_https_redirect_and_prefix_rewrite(self) -> None:
        yaml_doc = """
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: safe-rewrite
spec:
  hostnames: ["api.example.com"]
  rules:
    - filters:
        - type: URLRewrite
          urlRewrite:
            path:
              replacePrefixMatch: /api/v2
      backendRefs:
        - name: svc
          port: 443
"""
        findings = self._audit_gwap_text(yaml_doc)
        self.assertNotIn("GWAP-014", self._rule_ids(findings))

    def test_gwap_014_edge_open_redirect_to_localhost(self) -> None:
        yaml_doc = """
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: open-redir
spec:
  hostnames: ["app.example.com"]
  rules:
    - filters:
        - type: RequestRedirect
          requestRedirect:
            scheme: https
            hostname: localhost
            statusCode: 301
"""
        findings = self._audit_gwap_text(yaml_doc)
        self.assertIn("GWAP-014", self._rule_ids(findings))

    # --- GWAP-015 ---
    def test_gwap_015_positive_access_log_disabled(self) -> None:
        yaml_doc = """
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: EnvoyProxy
metadata:
  name: no-logs
spec:
  telemetry:
    accessLog:
      disable: true
"""
        findings = self._audit_gwap_text(yaml_doc)
        self.assertIn("GWAP-015", self._rule_ids(findings))

    def test_gwap_015_positive_xff_unbounded_hops(self) -> None:
        yaml_doc = """
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: ClientTrafficPolicy
metadata:
  name: spoofable-xff
spec:
  clientIPDetection:
    xForwardedFor:
      numTrustedHops: 25
"""
        findings = self._audit_gwap_text(yaml_doc)
        self.assertIn("GWAP-015", self._rule_ids(findings))

    def test_gwap_015_negative_otel_access_log_and_bounded_xff(self) -> None:
        yaml_doc = """
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: EnvoyProxy
metadata:
  name: audited-proxy
spec:
  telemetry:
    accessLog:
      disable: false
      settings:
        - sinks:
            - type: OpenTelemetry
---
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: ClientTrafficPolicy
metadata:
  name: bounded-xff
spec:
  clientIPDetection:
    xForwardedFor:
      numTrustedHops: 2
"""
        findings = self._audit_gwap_text(yaml_doc)
        self.assertNotIn("GWAP-015", self._rule_ids(findings))

    def test_gwap_015_edge_waf_audit_log_false_triggers(self) -> None:
        yaml_doc = """
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: SecurityPolicy
metadata:
  name: blind-waf
spec:
  jwt:
    providers:
      - name: idp
        remoteJWKS:
          uri: https://idp.example.com/jwks.json
  waf:
    auditLog: false
"""
        findings = self._audit_gwap_text(yaml_doc)
        self.assertIn("GWAP-015", self._rule_ids(findings))

    # --- Pillar III Catalog & CLI ---
    def test_gwap_catalog_has_15_rules_and_compliance(self) -> None:
        self.assertEqual(len(gwap.RULES), 15)
        for i in range(1, 16):
            rid = f"GWAP-{i:03d}"
            self.assertIn(rid, gwap.RULES)
            self.assertTrue(len(gwap.RULES[rid].compliance) >= 3)

    def test_gwap_cli_clean_pass_exit_0(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._write_files(
                tmp,
                {
                    "rg.yaml": (
                        "apiVersion: gateway.networking.k8s.io/v1beta1\n"
                        "kind: ReferenceGrant\nmetadata:\n  name: ok\nspec:\n"
                        "  from:\n    - kind: HTTPRoute\n      namespace: edge\n"
                        "  to:\n    - kind: Service\n      name: api\n"
                    )
                },
            )
            out = io.StringIO()
            with redirect_stdout(out):
                rc = gwap.main(["--target", str(root), "--fail-on", "HIGH"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out.getvalue())["gate_status"], "PASSED")

    def test_gwap_cli_breach_exit_2_and_json_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._write_files(
                tmp,
                {"rg.yaml": "apiVersion: gateway.networking.k8s.io/v1beta1\nkind: ReferenceGrant\nmetadata:\n  name: bad\nspec:\n  from:\n    - kind: HTTPRoute\n      namespace: '*'\n  to:\n    - kind: Secret\n"},
            )
            jout = Path(tmp) / "gwap.json"
            rc = gwap.main(["--target", str(root), "--json", str(jout)])
            self.assertEqual(rc, 2)
            self.assertEqual(json.loads(jout.read_text(encoding="utf-8"))["findings"][0]["rule_id"], "GWAP-004")

    def test_gwap_cli_nonexistent_target_exit_2(self) -> None:
        err = io.StringIO()
        with redirect_stderr(err):
            rc = gwap.main(["--target", "/nonexistent/path/for/gwap"])
        self.assertEqual(rc, 2)


# =============================================================================
# 5. Pillar IV: Kill-Chains CIG-001..006, SARIF 2.1.0 & Fail-Closed Gate (36 tests)
# =============================================================================

class TestUnifiedGateKillChainsAndSarif(unittest.TestCase, _TempWorkspaceMixin):
    @staticmethod
    def _synth(rule_ids: list[str]) -> list[dict[str, Any]]:
        return [
            {
                "rule_id": rid,
                "title": rid,
                "severity": "HIGH",
                "pillar": "test",
                "pack": "test",
                "file_path": f"/cluster/{rid.lower()}.yaml",
                "resource": rid,
                "evidence": "synthetic",
                "remediation": "fix",
                "cwe": "CWE-284",
                "compliance": ["SOC 2 CC6.6", "CIS Kubernetes 5.3.2"],
                "line": 1,
            }
            for rid in rule_ids
        ]

    # --- CIG-001 (3 tests) ---
    def test_cig_001_positive_real_manifests(self) -> None:
        files = {
            "edge/gw.yaml": (
                "apiVersion: gateway.networking.k8s.io/v1\nkind: Gateway\nmetadata:\n  name: gw\nspec:\n"
                "  listeners:\n    - name: https\n      protocol: HTTPS\n      port: 443\n"
                "      tls:\n        mode: Terminate\n        certificateRefs:\n          - name: c\n"
                "      allowedRoutes:\n        namespaces:\n          from: All\n"
            ),
            "ebpf/cnp.yaml": (
                "apiVersion: cilium.io/v2\nkind: CiliumClusterwideNetworkPolicy\nmetadata:\n  name: imds\nspec:\n"
                "  endpointSelector: {}\n  egress:\n    - toCIDR:\n        - 169.254.169.254/32\n"
            ),
            "ebpf/tetragon.yaml": (
                "apiVersion: cilium.io/v1alpha1\nkind: TracingPolicy\nmetadata:\n  name: priv\nspec:\n"
                "  kprobes:\n    - call: commit_creds\n"
            ),
        }
        with tempfile.TemporaryDirectory() as tmp:
            rep = gate.run_unified_audit(self._write_files(tmp, files))
            cids = {c["chain_id"] for c in rep["kill_chains"]}
            self.assertIn("CIG-001", cids)

    def test_cig_001_positive_alternate_combination(self) -> None:
        chains = gate.correlate_kill_chains(self._synth(["GWAP-006", "CEBF-001", "CEBF-009"]))
        self.assertEqual([c.chain_id for c in chains], ["CIG-001"])
        self.assertEqual(chains[0].severity, "CRITICAL")

    def test_cig_001_negative_missing_third_group(self) -> None:
        chains = gate.correlate_kill_chains(self._synth(["GWAP-003", "CEBF-010"]))
        self.assertNotIn("CIG-001", [c.chain_id for c in chains])

    # --- CIG-002 (3 tests) ---
    def test_cig_002_positive_real_manifests(self) -> None:
        files = {
            "edge/gw.yaml": (
                "apiVersion: gateway.networking.k8s.io/v1\nkind: Gateway\nmetadata:\n  name: http-gw\nspec:\n"
                "  listeners:\n    - name: http\n      protocol: HTTP\n      port: 80\n"
            ),
            "mesh/pa.yaml": (
                "apiVersion: security.istio.io/v1\nkind: PeerAuthentication\nmetadata:\n  name: p\nspec:\n"
                "  mtls:\n    mode: PERMISSIVE\n"
            ),
            "ebpf/cilium.yaml": "encryption:\n  enabled: false\n",
        }
        with tempfile.TemporaryDirectory() as tmp:
            rep = gate.run_unified_audit(self._write_files(tmp, files))
            self.assertIn("CIG-002", {c["chain_id"] for c in rep["kill_chains"]})

    def test_cig_002_positive_alternate_combination(self) -> None:
        chains = gate.correlate_kill_chains(self._synth(["GWAP-005", "ISTM-006", "ISTM-008"]))
        self.assertEqual([c.chain_id for c in chains], ["CIG-002"])

    def test_cig_002_negative_missing_encryption_group(self) -> None:
        chains = gate.correlate_kill_chains(self._synth(["GWAP-001", "ISTM-001"]))
        self.assertNotIn("CIG-002", [c.chain_id for c in chains])

    # --- CIG-003 (3 tests) ---
    def test_cig_003_positive_real_manifests(self) -> None:
        files = {
            "edge/route.yaml": (
                "apiVersion: gateway.networking.k8s.io/v1\nkind: HTTPRoute\nmetadata:\n  name: wild\nspec:\n"
                "  hostnames: ['*.corp.internal']\n  rules:\n    - backendRefs:\n        - name: svc\n          port: 443\n"
            ),
            "mesh/authz.yaml": (
                "apiVersion: security.istio.io/v1\nkind: AuthorizationPolicy\nmetadata:\n  name: wild\nspec:\n"
                "  rules:\n    - from:\n        - source:\n            principals: ['*']\n"
            ),
        }
        with tempfile.TemporaryDirectory() as tmp:
            rep = gate.run_unified_audit(self._write_files(tmp, files))
            self.assertIn("CIG-003", {c["chain_id"] for c in rep["kill_chains"]})

    def test_cig_003_positive_alternate_combination(self) -> None:
        chains = gate.correlate_kill_chains(self._synth(["GWAP-004", "ISTM-012"]))
        self.assertEqual([c.chain_id for c in chains], ["CIG-003"])

    def test_cig_003_negative_only_edge_group(self) -> None:
        chains = gate.correlate_kill_chains(self._synth(["GWAP-003", "GWAP-004", "GWAP-007"]))
        self.assertNotIn("CIG-003", [c.chain_id for c in chains])

    # --- CIG-004 (3 tests) ---
    def test_cig_004_positive_real_manifests(self) -> None:
        files = {
            "edge/cors.yaml": (
                "apiVersion: gateway.envoyproxy.io/v1alpha1\nkind: SecurityPolicy\nmetadata:\n  name: c\nspec:\n"
                "  cors:\n    allowOrigins: ['*']\n    allowCredentials: true\n"
            ),
            "ebpf/dns.yaml": (
                "apiVersion: cilium.io/v2\nkind: CiliumNetworkPolicy\nmetadata:\n  name: d\nspec:\n"
                "  endpointSelector:\n    matchLabels:\n      app: api\n"
                "  egress:\n    - toPorts:\n        - ports:\n            - port: '53'\n              protocol: UDP\n"
            ),
        }
        with tempfile.TemporaryDirectory() as tmp:
            rep = gate.run_unified_audit(self._write_files(tmp, files))
            self.assertIn("CIG-004", {c["chain_id"] for c in rep["kill_chains"]})

    def test_cig_004_positive_alternate_combination(self) -> None:
        chains = gate.correlate_kill_chains(self._synth(["ISTM-007", "ISTM-010"]))
        self.assertEqual([c.chain_id for c in chains], ["CIG-004"])

    def test_cig_004_negative_missing_egress_group(self) -> None:
        chains = gate.correlate_kill_chains(self._synth(["GWAP-009", "ISTM-007"]))
        self.assertNotIn("CIG-004", [c.chain_id for c in chains])

    # --- CIG-005 (3 tests) ---
    def test_cig_005_positive_real_manifests(self) -> None:
        files = {
            "ebpf/falco.yaml": "engine:\n  kind: kmod\nsyscall_event_drops:\n  actions: [ignore]\n",
            "ebpf/cilium.yaml": "hostFirewall:\n  enabled: false\nhubble:\n  enabled: false\n",
        }
        with tempfile.TemporaryDirectory() as tmp:
            rep = gate.run_unified_audit(self._write_files(tmp, files))
            self.assertIn("CIG-005", {c["chain_id"] for c in rep["kill_chains"]})

    def test_cig_005_positive_alternate_combination(self) -> None:
        chains = gate.correlate_kill_chains(self._synth(["CEBF-012", "ISTM-011", "ISTM-014"]))
        self.assertEqual([c.chain_id for c in chains], ["CIG-005"])
        self.assertEqual(chains[0].severity, "HIGH")

    def test_cig_005_negative_missing_observability_group(self) -> None:
        chains = gate.correlate_kill_chains(self._synth(["CEBF-011", "ISTM-011"]))
        self.assertNotIn("CIG-005", [c.chain_id for c in chains])

    # --- CIG-006 (3 tests) ---
    def test_cig_006_positive_real_manifests(self) -> None:
        files = {
            "edge/btp.yaml": (
                "apiVersion: gateway.envoyproxy.io/v1alpha1\nkind: BackendTrafficPolicy\nmetadata:\n  name: rl\nspec:\n"
                "  rateLimit:\n    enabled: false\n"
            ),
            "mesh/ef.yaml": (
                "apiVersion: networking.istio.io/v1alpha3\nkind: EnvoyFilter\nmetadata:\n  name: lua\nspec:\n"
                "  configPatches:\n    - patch:\n        value:\n          name: envoy.filters.http.lua\n"
            ),
            "ebpf/cilium.yaml": "kubeProxyReplacement: false\n",
        }
        with tempfile.TemporaryDirectory() as tmp:
            rep = gate.run_unified_audit(self._write_files(tmp, files))
            self.assertIn("CIG-006", {c["chain_id"] for c in rep["kill_chains"]})

    def test_cig_006_positive_alternate_combination(self) -> None:
        chains = gate.correlate_kill_chains(self._synth(["GWAP-012", "ISTM-012", "CEBF-014"]))
        self.assertEqual([c.chain_id for c in chains], ["CIG-006"])

    def test_cig_006_negative_missing_ebpf_group(self) -> None:
        chains = gate.correlate_kill_chains(self._synth(["GWAP-008", "ISTM-013"]))
        self.assertNotIn("CIG-006", [c.chain_id for c in chains])

    # --- SARIF 2.1.0 Schema Validation (8 tests) ---
    def test_sarif_01_schema_and_version_exact(self) -> None:
        sarif = gate.build_sarif_2_1_0([], [], Path("/tmp"))
        self.assertEqual(sarif["$schema"], "https://json.schemastore.org/sarif-2.1.0.json")
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"]), 1)

    def test_sarif_02_driver_rules_contains_all_51_rules(self) -> None:
        sarif = gate.build_sarif_2_1_0([], [], Path("/tmp"))
        rules = sarif["runs"][0]["tool"]["driver"]["rules"]
        self.assertEqual(len(rules), 51)  # 15 CEBF + 15 ISTM + 15 GWAP + 6 CIG
        rule_ids = {r["id"] for r in rules}
        self.assertIn("CEBF-001", rule_ids)
        self.assertIn("ISTM-015", rule_ids)
        self.assertIn("GWAP-015", rule_ids)
        self.assertIn("CIG-006", rule_ids)

    def test_sarif_03_results_include_single_and_kill_chain_entries(self) -> None:
        findings = self._synth(["GWAP-004", "ISTM-003"])
        chains = gate.correlate_kill_chains(findings)
        sarif = gate.build_sarif_2_1_0(findings, chains, Path("/cluster"))
        res_ids = [r["ruleId"] for r in sarif["runs"][0]["results"]]
        self.assertEqual(res_ids, ["GWAP-004", "ISTM-003", "CIG-003"])

    def test_sarif_04_result_locations_and_line_numbers(self) -> None:
        findings = self._synth(["CEBF-005"])
        findings[0]["line"] = 42
        sarif = gate.build_sarif_2_1_0(findings, [], Path("/cluster"))
        loc = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
        self.assertEqual(loc["artifactLocation"]["uri"], "cebf-005.yaml")
        self.assertEqual(loc["region"]["startLine"], 42)

    def test_sarif_05_properties_contains_compliance_and_kill_chains(self) -> None:
        findings = self._synth(["GWAP-004", "ISTM-003"])
        chains = gate.correlate_kill_chains(findings)
        sarif = gate.build_sarif_2_1_0(findings, chains, Path("/cluster"))
        props = sarif["runs"][0]["properties"]
        self.assertIn("compliance", props)
        self.assertIn("kill_chains", props)
        self.assertEqual(len(props["kill_chains"]), 1)
        self.assertEqual(props["kill_chains"][0]["chain_id"], "CIG-003")

    def test_sarif_06_severity_level_mapping(self) -> None:
        findings = self._synth(["CEBF-001", "CEBF-014"])
        findings[0]["severity"] = "CRITICAL"
        findings[1]["severity"] = "MEDIUM"
        sarif = gate.build_sarif_2_1_0(findings, [], Path("/cluster"))
        levels = [r["level"] for r in sarif["runs"][0]["results"]]
        self.assertEqual(levels, ["error", "warning"])

    def test_sarif_07_cli_writes_valid_sarif_and_json_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._write_files(tmp, {"cilium.yaml": "encryption:\n  enabled: false\n"})
            sarif_p = Path(tmp) / "report.sarif"
            json_p = Path(tmp) / "report.json"
            rc = gate.main(["--target", str(root), "--sarif", str(sarif_p), "--json", str(json_p)])
            self.assertEqual(rc, 2)
            sarif_obj = json.loads(sarif_p.read_text(encoding="utf-8"))
            self.assertEqual(sarif_obj["version"], "2.1.0")
            self.assertEqual(sarif_obj["runs"][0]["results"][0]["ruleId"], "CEBF-005")

    def test_sarif_08_relative_uri_nested_subdirectory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._write_files(tmp, {"planes/ebpf/cilium.yaml": "encryption:\n  enabled: false\n"})
            rep = gate.run_unified_audit(root)
            uri = rep["sarif"]["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            self.assertEqual(uri, "planes/ebpf/cilium.yaml")

    # --- Fail-Closed Gate & CLI Exit Codes (6 tests) ---
    def test_gate_01_clean_three_plane_cluster_exits_0(self) -> None:
        files = {
            "ebpf/cilium.yaml": (
                "encryption:\n  enabled: true\n  type: wireguard\n  nodeEncryption: true\n"
                "kubeProxyReplacement: true\nbpf:\n  hostLegacyRouting: false\n  masquerade: true\n"
                "hubble:\n  enabled: true\n  tls:\n    enabled: true\n"
                "policyAuditMode: false\nenablePolicy: always\nhostFirewall:\n  enabled: true\n"
            ),
            "mesh/pa.yaml": (
                "apiVersion: security.istio.io/v1\nkind: PeerAuthentication\nmetadata:\n  name: default\n"
                "  namespace: istio-system\nspec:\n  mtls:\n    mode: STRICT\n"
            ),
            "edge/rg.yaml": (
                "apiVersion: gateway.networking.k8s.io/v1beta1\nkind: ReferenceGrant\nmetadata:\n  name: ok\nspec:\n"
                "  from:\n    - kind: HTTPRoute\n      namespace: edge\n"
                "  to:\n    - kind: Service\n      name: checkout\n"
            ),
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = self._write_files(tmp, files)
            out = io.StringIO()
            with redirect_stdout(out):
                rc = gate.main(["--target", str(root), "--fail-on", "HIGH"])
            self.assertEqual(rc, 0)
            rep = json.loads(out.getvalue())
            self.assertEqual(rep["gate_decision"]["status"], "PASSED")
            self.assertEqual(rep["summary"]["findings_total"], 0)
            self.assertEqual(rep["summary"]["kill_chains_total"], 0)

    def test_gate_02_medium_only_passes_high_threshold_exits_0(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._write_files(tmp, {"c.yaml": "policyAuditMode: true\n"})
            out = io.StringIO()
            with redirect_stdout(out):
                rc = gate.main(["--target", str(root), "--fail-on", "HIGH"])
            self.assertEqual(rc, 0)

    def test_gate_03_medium_blocks_medium_threshold_exits_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._write_files(tmp, {"c.yaml": "policyAuditMode: true\n"})
            out = io.StringIO()
            with redirect_stdout(out):
                rc = gate.main(["--target", str(root), "--fail-on", "MEDIUM"])
            self.assertEqual(rc, 2)

    def test_gate_04_active_high_kill_chain_blocks_even_on_critical_threshold(self) -> None:
        # CIG-006 is triggered by HIGH/MEDIUM findings (GWAP-008 + ISTM-013 + CEBF-006)
        files = {
            "edge.yaml": "apiVersion: gateway.envoyproxy.io/v1alpha1\nkind: BackendTrafficPolicy\nmetadata:\n  name: b\nspec:\n  rateLimit:\n    enabled: false\n",
            "mesh.yaml": "apiVersion: networking.istio.io/v1alpha3\nkind: EnvoyFilter\nmetadata:\n  name: f\nspec:\n  configPatches:\n    - patch:\n        value:\n          name: envoy.filters.http.lua\n",
            "ebpf.yaml": "kubeProxyReplacement: false\n",
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = self._write_files(tmp, files)
            out = io.StringIO()
            with redirect_stdout(out):
                rc = gate.main(["--target", str(root), "--fail-on", "CRITICAL"])
            self.assertEqual(rc, 2)
            rep = json.loads(out.getvalue())
            self.assertIn("CIG-006", {c["chain_id"] for c in rep["kill_chains"]})

    def test_gate_05_allow_kill_chains_flag_respects_severity_threshold(self) -> None:
        files = {
            "edge.yaml": "apiVersion: gateway.envoyproxy.io/v1alpha1\nkind: BackendTrafficPolicy\nmetadata:\n  name: b\nspec:\n  rateLimit:\n    enabled: false\n",
            "mesh.yaml": "apiVersion: networking.istio.io/v1alpha3\nkind: EnvoyFilter\nmetadata:\n  name: f\nspec:\n  configPatches:\n    - patch:\n        value:\n          name: envoy.filters.http.lua\n",
            "ebpf.yaml": "kubeProxyReplacement: false\n",
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = self._write_files(tmp, files)
            out = io.StringIO()
            with redirect_stdout(out):
                rc = gate.main(["--target", str(root), "--fail-on", "CRITICAL", "--allow-kill-chains"])
            self.assertEqual(rc, 0)

    def test_gate_06_nonexistent_target_fails_closed_exit_2(self) -> None:
        err = io.StringIO()
        with redirect_stderr(err):
            rc = gate.main(["--target", "/nonexistent/book214/path"])
        self.assertEqual(rc, 2)

    # --- Compliance Matrix, Ecosystem Alignment & Full Multi-Plane E2E (4 tests) ---
    def test_compliance_01_six_frameworks_aggregated_correctly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._write_files(
                tmp,
                {
                    "a.yaml": "encryption:\n  enabled: false\n",
                    "b.yaml": "apiVersion: security.istio.io/v1\nkind: PeerAuthentication\nmetadata:\n  name: p\nspec:\n  mtls:\n    mode: PERMISSIVE\n",
                },
            )
            rep = gate.run_unified_audit(root)
            cm = rep["compliance_matrix"]
            self.assertEqual(set(cm.keys()), set(gate.COMPLIANCE_FRAMEWORKS))
            self.assertEqual(len(cm), 6)
            for fw, data in cm.items():
                self.assertGreaterEqual(data["findings_count"], 1, f"Missing mapping for {fw}")

    def test_compliance_02_all_45_rules_have_valid_metadata(self) -> None:
        total = 0
        for mod in (cebf, istm, gwap):
            for rid, meta in mod.RULES.items():
                total += 1
                self.assertIn(meta.severity, gate.SEVERITY_ORDER)
                self.assertTrue(meta.cwe.startswith("CWE-"))
                self.assertTrue(len(meta.remediation) > 20)
                self.assertTrue(len(meta.compliance) >= 3)
        self.assertEqual(total, 45)

    def test_compliance_03_ecosystem_product_alignment_identifiers(self) -> None:
        align = gate.PRODUCT_ALIGNMENT
        for token in ("LS-124", "LS-125 ($129)", "LS-126", "LS-115 ($799)", "tool_269", "tool_270", "tool_271"):
            self.assertIn(token, align)

    def test_e2e_04_full_vulnerable_cluster_triggers_all_six_kill_chains(self) -> None:
        files = {
            "ebpf/cilium-values.yaml": (
                "encryption:\n  enabled: false\n"
                "kubeProxyReplacement: false\n"
                "hubble:\n  enabled: false\n"
                "hostFirewall:\n  enabled: false\n"
                "policyAuditMode: true\n"
            ),
            "ebpf/policies.yaml": (
                "apiVersion: cilium.io/v2\nkind: CiliumClusterwideNetworkPolicy\nmetadata:\n  name: bad-cnp\nspec:\n"
                "  endpointSelector: {}\n  egress:\n    - toEntities: ['world']\n"
                "    - toCIDR: ['0.0.0.0/0', '169.254.169.254/32']\n"
                "    - toPorts:\n        - ports:\n            - port: '53'\n              protocol: UDP\n"
                "---\n"
                "apiVersion: cilium.io/v1alpha1\nkind: TracingPolicy\nmetadata:\n  name: no-sigkill\nspec:\n"
                "  kprobes:\n    - call: commit_creds\n"
                "---\n"
                "engine:\n  kind: kmod\nsyscall_event_drops:\n  actions: [ignore]\n"
            ),
            "mesh/istio.yaml": (
                "apiVersion: security.istio.io/v1\nkind: PeerAuthentication\nmetadata:\n  name: default\nspec:\n"
                "  mtls:\n    mode: PERMISSIVE\n"
                "---\n"
                "apiVersion: security.istio.io/v1\nkind: AuthorizationPolicy\nmetadata:\n  name: wild\nspec:\n"
                "  rules:\n    - from:\n        - source:\n            principals: ['*']\n"
                "---\n"
                "apiVersion: networking.istio.io/v1beta1\nkind: Sidecar\nmetadata:\n  name: all\nspec:\n"
                "  egress:\n    - hosts: ['*/*']\n"
                "---\n"
                "apiVersion: install.istio.io/v1alpha1\nkind: IstioOperator\nmetadata:\n  name: mesh\nspec:\n"
                "  components:\n    cni:\n      enabled: false\n"
                "  meshConfig:\n    outboundTrafficPolicy:\n      mode: ALLOW_ANY\n"
                "    enableTracing: false\n"
            ),
            "edge/gateway.yaml": (
                "apiVersion: gateway.networking.k8s.io/v1\nkind: Gateway\nmetadata:\n  name: edge\nspec:\n"
                "  listeners:\n    - name: http\n      protocol: HTTP\n      port: 80\n"
                "      allowedRoutes:\n        namespaces:\n          from: All\n"
                "---\n"
                "apiVersion: gateway.envoyproxy.io/v1alpha1\nkind: SecurityPolicy\nmetadata:\n  name: bad-cors\nspec:\n"
                "  cors:\n    allowOrigins: ['*']\n    allowCredentials: true\n"
                "---\n"
                "apiVersion: gateway.envoyproxy.io/v1alpha1\nkind: BackendTrafficPolicy\nmetadata:\n  name: no-rl\nspec:\n"
                "  rateLimit:\n    enabled: false\n"
            ),
        }
        with tempfile.TemporaryDirectory() as tmp:
            rep = gate.run_unified_audit(self._write_files(tmp, files))
            cids = {c["chain_id"] for c in rep["kill_chains"]}
            self.assertEqual(cids, {"CIG-001", "CIG-002", "CIG-003", "CIG-004", "CIG-005", "CIG-006"})
            self.assertEqual(rep["summary"]["total_rules"], 45)
            self.assertEqual(rep["summary"]["total_correlators"], 6)


if __name__ == "__main__":
    unittest.main()
