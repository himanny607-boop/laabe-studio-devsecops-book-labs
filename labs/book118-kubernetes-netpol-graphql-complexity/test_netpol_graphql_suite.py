#!/usr/bin/env python3
"""Comprehensive 76-Test Zero-Dependency Verification Suite.

Covers:
  - Pure-Python Multi-Document Kubernetes YAML Subset Parser (7 tests)
  - All 20 Kubernetes NetworkPolicy Rules NETPOL-001..NETPOL-020 (22 tests)
  - NetworkPolicySimulator & AND-vs-OR / CoreDNS / IMDS Proofs (10 tests)
  - Pure-Python GraphQL Lexer & Recursive-Descent AST Parser (8 tests)
  - All 20 GraphQL Complexity & Security Rules GQL-001..GQL-020 (21 tests)
  - Cross-Layer BIND-001, SARIF 2.1.0 Schema & Deterministic CLI Exit Codes (8 tests)
"""

from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from graphql_complexity_auditor import (
    ComplexityConfig,
    GraphQLComplexityAuditor,
    GraphQLSyntaxError,
    detect_fragment_cycles,
    parse_graphql,
    tokenize_graphql,
)
from k8s_netpol_auditor import (
    K8sNetworkPolicyAuditor,
    NamespaceSpec,
    NetworkPolicySimulator,
    PodSpec,
    YAMLParseError,
    parse_yaml_documents,
)
from netpol_graphql_ci_gate import (
    main as cli_main,
    run_unified_audit,
    to_sarif_210,
)

# ---------------------------------------------------------------------------
# Reusable Hardened Baseline Fixtures
# ---------------------------------------------------------------------------

CLEAN_NETPOL_BASELINE = """
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-all
  namespace: payments
spec:
  podSelector: {}
  policyTypes:
    - Ingress
    - Egress
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-coredns
  namespace: payments
spec:
  podSelector: {}
  policyTypes:
    - Egress
  egress:
    - to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: kube-system
          podSelector:
            matchLabels:
              k8s-app: kube-dns
      ports:
        - protocol: UDP
          port: 53
        - protocol: TCP
          port: 53
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-gateway-https
  namespace: payments
spec:
  podSelector:
    matchLabels:
      app: payment-api
  policyTypes:
    - Ingress
    - Egress
  ingress:
    - from:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: edge
          podSelector:
            matchLabels:
              app.kubernetes.io/component: graphql-gateway
      ports:
        - protocol: TCP
          port: 8443
  egress:
    - to:
        - ipBlock:
            cidr: 0.0.0.0/0
            except:
              - 10.0.0.0/8
              - 172.16.0.0/12
              - 192.168.0.0/16
              - 169.254.0.0/16
      ports:
        - protocol: TCP
          port: 443
"""

CLEAN_GRAPHQL_QUERY = """
# Production persisted operation
query GetCustomerOrders($customerId: ID!, $pageSize: Int = 20) {
  customer(id: $customerId) {
    id
    email
    orders(first: $pageSize) {
      ...OrderSummary
    }
  }
}

fragment OrderSummary on Order {
  id
  status
  totalCents
}
"""


# ---------------------------------------------------------------------------
# 1. YAML Subset Parser Tests (7 Tests)
# ---------------------------------------------------------------------------

class TestYAMLSubsetParser(unittest.TestCase):
    def test_01_multi_document_and_comments(self) -> None:
        raw = """
        # Leading comment
        apiVersion: v1
        kind: Namespace # inline comment
        metadata:
          name: finance
        ---
        apiVersion: networking.k8s.io/v1
        kind: NetworkPolicy
        metadata:
          name: deny-all
          namespace: finance
        ...
        """
        docs = parse_yaml_documents(raw)
        self.assertEqual(len(docs), 2)
        self.assertEqual(docs[0][1]["kind"], "Namespace")
        self.assertEqual(docs[1][1]["metadata"]["name"], "deny-all")

    def test_02_flow_collections_and_empty_containers(self) -> None:
        raw = """
        spec:
          podSelector: {}
          policyTypes: [Ingress, Egress]
          labels: {app: "api-v1", tier: 'backend', replicas: 3, active: true, empty: []}
        """
        docs = parse_yaml_documents(raw)
        spec = docs[0][1]["spec"]
        self.assertEqual(spec["podSelector"], {})
        self.assertEqual(spec["policyTypes"], ["Ingress", "Egress"])
        self.assertEqual(spec["labels"]["replicas"], 3)
        self.assertIs(spec["labels"]["active"], True)
        self.assertEqual(spec["labels"]["empty"], [])

    def test_03_nested_sequence_and_sibling_keys_and_semantics(self) -> None:
        raw = """
        from:
          - namespaceSelector:
              matchLabels:
                env: prod
            podSelector:
              matchLabels:
                role: web
        """
        docs = parse_yaml_documents(raw)
        peers = docs[0][1]["from"]
        self.assertEqual(len(peers), 1)
        self.assertIn("namespaceSelector", peers[0])
        self.assertIn("podSelector", peers[0])

    def test_04_split_sequence_items_or_semantics(self) -> None:
        raw = """
        from:
          - namespaceSelector:
              matchLabels:
                env: prod
          - podSelector:
              matchLabels:
                role: web
        """
        docs = parse_yaml_documents(raw)
        peers = docs[0][1]["from"]
        self.assertEqual(len(peers), 2)
        self.assertNotIn("podSelector", peers[0])
        self.assertNotIn("namespaceSelector", peers[1])

    def test_05_scalars_null_booleans_floats_quotes(self) -> None:
        raw = """
        a: null
        b: ~
        c: false
        d: 3.14
        e: "hash # inside double quotes"
        f: 'single ''escaped'' quote'
        """
        data = parse_yaml_documents(raw)[0][1]
        self.assertIsNone(data["a"])
        self.assertIsNone(data["b"])
        self.assertIs(data["c"], False)
        self.assertAlmostEqual(data["d"], 3.14)
        self.assertEqual(data["e"], "hash # inside double quotes")
        self.assertEqual(data["f"], "single 'escaped' quote")

    def test_06_tabs_raise_yaml_parse_error(self) -> None:
        with self.assertRaises(YAMLParseError):
            parse_yaml_documents("spec:\n\tpodSelector: {}")

    def test_07_unclosed_flow_raises_yaml_parse_error(self) -> None:
        with self.assertRaises(YAMLParseError):
            parse_yaml_documents("policyTypes: [Ingress, Egress")


# ---------------------------------------------------------------------------
# 2. All 20 Kubernetes NetworkPolicy Rules (22 Tests)
# ---------------------------------------------------------------------------

class TestNetworkPolicyRules(unittest.TestCase):
    def setUp(self) -> None:
        self.auditor = K8sNetworkPolicyAuditor()

    def _rule_ids(self, yaml_text: str) -> set[str]:
        return {f.rule_id for f in self.auditor.audit_yaml(yaml_text)}

    def test_08_clean_baseline_zero_findings(self) -> None:
        findings = self.auditor.audit_yaml(CLEAN_NETPOL_BASELINE)
        self.assertEqual(findings, [])

    def test_09_netpol_001_missing_default_deny_ingress(self) -> None:
        yaml_text = """
        apiVersion: networking.k8s.io/v1
        kind: NetworkPolicy
        metadata:
          name: deny-egress-only
          namespace: billing
        spec:
          podSelector: {}
          policyTypes: [Egress]
        """
        ids = self._rule_ids(yaml_text)
        self.assertIn("NETPOL-001", ids)
        self.assertNotIn("NETPOL-002", ids)

    def test_10_netpol_002_missing_default_deny_egress(self) -> None:
        yaml_text = """
        apiVersion: networking.k8s.io/v1
        kind: NetworkPolicy
        metadata:
          name: deny-ingress-only
          namespace: billing
        spec:
          podSelector: {}
          policyTypes: [Ingress]
        """
        ids = self._rule_ids(yaml_text)
        self.assertIn("NETPOL-002", ids)
        self.assertNotIn("NETPOL-001", ids)

    def test_11_netpol_003_and_vs_or_trap_detected(self) -> None:
        yaml_text = """
        apiVersion: networking.k8s.io/v1
        kind: NetworkPolicy
        metadata:
          name: bad-or-selector
          namespace: prod
        spec:
          podSelector:
            matchLabels: {app: ledger}
          policyTypes: [Ingress]
          ingress:
            - from:
                - namespaceSelector:
                    matchLabels: {kubernetes.io/metadata.name: frontend}
                - podSelector:
                    matchLabels: {app: api}
              ports:
                - protocol: TCP
                  port: 8080
        """
        self.assertIn("NETPOL-003", self._rule_ids(yaml_text))

    def test_12_netpol_003_combined_and_selector_clean(self) -> None:
        yaml_text = """
        apiVersion: networking.k8s.io/v1
        kind: NetworkPolicy
        metadata:
          name: good-and-selector
          namespace: prod
        spec:
          podSelector:
            matchLabels: {app: ledger}
          policyTypes: [Ingress]
          ingress:
            - from:
                - namespaceSelector:
                    matchLabels: {kubernetes.io/metadata.name: frontend}
                  podSelector:
                    matchLabels: {app: api}
              ports:
                - protocol: TCP
                  port: 8080
        """
        self.assertNotIn("NETPOL-003", self._rule_ids(yaml_text))

    def test_13_netpol_004_egress_deny_missing_coredns(self) -> None:
        yaml_text = """
        apiVersion: networking.k8s.io/v1
        kind: NetworkPolicy
        metadata:
          name: deny-all
          namespace: isolated
        spec:
          podSelector: {}
          policyTypes: [Ingress, Egress]
        """
        self.assertIn("NETPOL-004", self._rule_ids(yaml_text))

    def test_14_netpol_005_overly_broad_dns_egress(self) -> None:
        yaml_text = """
        apiVersion: networking.k8s.io/v1
        kind: NetworkPolicy
        metadata:
          name: broad-dns
          namespace: prod
        spec:
          podSelector: {}
          policyTypes: [Egress]
          egress:
            - to:
                - namespaceSelector:
                    matchLabels: {kubernetes.io/metadata.name: kube-system}
              ports:
                - protocol: UDP
                  port: 53
        """
        self.assertIn("NETPOL-005", self._rule_ids(yaml_text))

    def test_15_netpol_006_imds_169_254_169_254_exposed(self) -> None:
        yaml_text = """
        apiVersion: networking.k8s.io/v1
        kind: NetworkPolicy
        metadata:
          name: leak-imds
          namespace: prod
        spec:
          podSelector: {matchLabels: {app: worker}}
          policyTypes: [Egress]
          egress:
            - to:
                - ipBlock:
                    cidr: 0.0.0.0/0
                    except:
                      - 10.0.0.0/8
              ports:
                - protocol: TCP
                  port: 80
        """
        ids = self._rule_ids(yaml_text)
        self.assertIn("NETPOL-006", ids)
        self.assertIn("NETPOL-007", ids)

    def test_16_netpol_007_imds_excluded_but_link_local_not_excluded(self) -> None:
        yaml_text = """
        apiVersion: networking.k8s.io/v1
        kind: NetworkPolicy
        metadata:
          name: partial-imds-only
          namespace: prod
        spec:
          podSelector: {matchLabels: {app: worker}}
          policyTypes: [Egress]
          egress:
            - to:
                - ipBlock:
                    cidr: 0.0.0.0/0
                    except:
                      - 169.254.169.254/32
              ports:
                - protocol: TCP
                  port: 443
        """
        ids = self._rule_ids(yaml_text)
        self.assertNotIn("NETPOL-006", ids)
        self.assertIn("NETPOL-007", ids)

    def test_17_netpol_008_wildcard_cidr_without_except(self) -> None:
        yaml_text = """
        apiVersion: networking.k8s.io/v1
        kind: NetworkPolicy
        metadata:
          name: open-world
          namespace: prod
        spec:
          podSelector: {matchLabels: {app: edge}}
          policyTypes: [Ingress]
          ingress:
            - from:
                - ipBlock:
                    cidr: 0.0.0.0/0
              ports:
                - protocol: TCP
                  port: 443
        """
        self.assertIn("NETPOL-008", self._rule_ids(yaml_text))

    def test_18_netpol_009_empty_peer_object(self) -> None:
        yaml_text = """
        apiVersion: networking.k8s.io/v1
        kind: NetworkPolicy
        metadata:
          name: empty-peer
          namespace: prod
        spec:
          podSelector: {matchLabels: {app: api}}
          policyTypes: [Ingress]
          ingress:
            - from:
                - {}
              ports:
                - protocol: TCP
                  port: 8080
        """
        self.assertIn("NETPOL-009", self._rule_ids(yaml_text))

    def test_19_netpol_010_omitted_from_to_in_allow_rule(self) -> None:
        yaml_text = """
        apiVersion: networking.k8s.io/v1
        kind: NetworkPolicy
        metadata:
          name: no-from-key
          namespace: prod
        spec:
          podSelector: {matchLabels: {app: api}}
          policyTypes: [Ingress]
          ingress:
            - ports:
                - protocol: TCP
                  port: 8080
        """
        self.assertIn("NETPOL-010", self._rule_ids(yaml_text))

    def test_20_netpol_011_missing_policy_types(self) -> None:
        yaml_text = """
        apiVersion: networking.k8s.io/v1
        kind: NetworkPolicy
        metadata:
          name: implicit-types
          namespace: prod
        spec:
          podSelector: {}
        """
        self.assertIn("NETPOL-011", self._rule_ids(yaml_text))

    def test_21_netpol_012_missing_ports_restriction(self) -> None:
        yaml_text = """
        apiVersion: networking.k8s.io/v1
        kind: NetworkPolicy
        metadata:
          name: all-ports
          namespace: prod
        spec:
          podSelector: {matchLabels: {app: api}}
          policyTypes: [Ingress]
          ingress:
            - from:
                - podSelector: {matchLabels: {app: web}}
        """
        self.assertIn("NETPOL-012", self._rule_ids(yaml_text))

    def test_22_netpol_013_sensitive_management_ports(self) -> None:
        yaml_text = """
        apiVersion: networking.k8s.io/v1
        kind: NetworkPolicy
        metadata:
          name: expose-etcd-ssh
          namespace: prod
        spec:
          podSelector: {matchLabels: {app: admin}}
          policyTypes: [Ingress]
          ingress:
            - from:
                - podSelector: {matchLabels: {app: bastion}}
              ports:
                - protocol: TCP
                  port: 2379
        """
        self.assertIn("NETPOL-013", self._rule_ids(yaml_text))

    def test_23_netpol_014_wildcard_namespace_selector(self) -> None:
        yaml_text = """
        apiVersion: networking.k8s.io/v1
        kind: NetworkPolicy
        metadata:
          name: any-ns
          namespace: prod
        spec:
          podSelector: {matchLabels: {app: metrics}}
          policyTypes: [Ingress]
          ingress:
            - from:
                - namespaceSelector: {}
              ports:
                - protocol: TCP
                  port: 9090
        """
        self.assertIn("NETPOL-014", self._rule_ids(yaml_text))

    def test_24_netpol_015_missing_metadata_namespace(self) -> None:
        yaml_text = """
        apiVersion: networking.k8s.io/v1
        kind: NetworkPolicy
        metadata:
          name: no-namespace
        spec:
          podSelector: {}
          policyTypes: [Ingress]
        """
        self.assertIn("NETPOL-015", self._rule_ids(yaml_text))

    def test_25_netpol_016_invalid_cidr_and_except_not_subnet(self) -> None:
        yaml_text = """
        apiVersion: networking.k8s.io/v1
        kind: NetworkPolicy
        metadata:
          name: bad-cidr
          namespace: prod
        spec:
          podSelector: {matchLabels: {app: api}}
          policyTypes: [Egress]
          egress:
            - to:
                - ipBlock:
                    cidr: 10.20.0.0/16
                    except:
                      - 192.168.1.0/24
              ports:
                - protocol: TCP
                  port: 443
        """
        self.assertIn("NETPOL-016", self._rule_ids(yaml_text))

    def test_26_netpol_017_orphaned_policy_zero_matching_pods(self) -> None:
        yaml_text = CLEAN_NETPOL_BASELINE + """
---
apiVersion: v1
kind: Pod
metadata:
  name: payment-worker
  namespace: payments
  labels:
    app: payment-api-typo
spec:
  containers:
    - name: api
      image: app:1.0
"""
        self.assertIn("NETPOL-017", self._rule_ids(yaml_text))

    def test_27_netpol_018_unprotected_workload_pod(self) -> None:
        yaml_text = """
        apiVersion: v1
        kind: Pod
        metadata:
          name: lonely-pod
          namespace: sandbox
          labels:
            app: lonely
        spec:
          containers:
            - name: app
              image: busybox
        """
        self.assertIn("NETPOL-018", self._rule_ids(yaml_text))

    def test_28_netpol_019_hostnetwork_and_hostport_bypass(self) -> None:
        yaml_text = CLEAN_NETPOL_BASELINE + """
---
apiVersion: v1
kind: Pod
metadata:
  name: privileged-agent
  namespace: payments
  labels:
    app: payment-api
spec:
  hostNetwork: true
  containers:
    - name: agent
      image: agent:1.0
      ports:
        - containerPort: 9100
          hostPort: 9100
"""
        self.assertIn("NETPOL-019", self._rule_ids(yaml_text))

    def test_29_netpol_020_excessive_endport_and_missing_protocol(self) -> None:
        yaml_text = """
        apiVersion: networking.k8s.io/v1
        kind: NetworkPolicy
        metadata:
          name: wide-range
          namespace: prod
        spec:
          podSelector: {matchLabels: {app: api}}
          policyTypes: [Ingress]
          ingress:
            - from:
                - podSelector: {matchLabels: {app: web}}
              ports:
                - port: 8000
                  endPort: 9000
        """
        findings = [f for f in self.auditor.audit_yaml(yaml_text) if f.rule_id == "NETPOL-020"]
        self.assertGreaterEqual(len(findings), 2)


# ---------------------------------------------------------------------------
# 3. NetworkPolicySimulator & Formal Proof Tests (10 Tests)
# ---------------------------------------------------------------------------

class TestNetworkPolicySimulator(unittest.TestCase):
    def _build_and_or_fixture(self, split_or: bool) -> NetworkPolicySimulator:
        if split_or:
            from_block = """
                - namespaceSelector:
                    matchLabels:
                      kubernetes.io/metadata.name: frontend
                - podSelector:
                    matchLabels:
                      app: trusted-client
            """
        else:
            from_block = """
                - namespaceSelector:
                    matchLabels:
                      kubernetes.io/metadata.name: frontend
                  podSelector:
                    matchLabels:
                      app: trusted-client
            """
        yaml_text = f"""
        apiVersion: v1
        kind: Namespace
        metadata:
          name: frontend
        ---
        apiVersion: v1
        kind: Namespace
        metadata:
          name: backend
        ---
        apiVersion: v1
        kind: Pod
        metadata:
          name: trusted
          namespace: frontend
          labels: {{app: trusted-client}}
        ---
        apiVersion: v1
        kind: Pod
        metadata:
          name: rogue-in-frontend
          namespace: frontend
          labels: {{app: attacker}}
        ---
        apiVersion: v1
        kind: Pod
        metadata:
          name: rogue-in-backend
          namespace: backend
          labels: {{app: trusted-client}}
        ---
        apiVersion: v1
        kind: Pod
        metadata:
          name: vault
          namespace: backend
          labels: {{app: vault}}
        ---
        apiVersion: networking.k8s.io/v1
        kind: NetworkPolicy
        metadata:
          name: vault-ingress
          namespace: backend
        spec:
          podSelector: {{matchLabels: {{app: vault}}}}
          policyTypes: [Ingress]
          ingress:
            - from:
{from_block}
              ports:
                - protocol: TCP
                  port: 8200
        """
        return NetworkPolicySimulator.from_yaml(yaml_text)

    def test_30_and_selector_blocks_rogue_peers_allows_exact_match(self) -> None:
        sim = self._build_and_or_fixture(split_or=False)
        self.assertTrue(sim.simulate_pod_to_pod(("frontend", "trusted"), ("backend", "vault"), 8200).allowed)
        self.assertFalse(sim.simulate_pod_to_pod(("frontend", "rogue-in-frontend"), ("backend", "vault"), 8200).allowed)
        self.assertFalse(sim.simulate_pod_to_pod(("backend", "rogue-in-backend"), ("backend", "vault"), 8200).allowed)

    def test_31_or_selector_trap_leaks_both_rogue_peers(self) -> None:
        sim = self._build_and_or_fixture(split_or=True)
        # Disastrous OR union allows BOTH rogue pods!
        self.assertTrue(sim.simulate_pod_to_pod(("frontend", "rogue-in-frontend"), ("backend", "vault"), 8200).allowed)
        self.assertTrue(sim.simulate_pod_to_pod(("backend", "rogue-in-backend"), ("backend", "vault"), 8200).allowed)

    def test_32_default_fail_open_when_no_policy_selects_pod(self) -> None:
        sim = NetworkPolicySimulator(
            namespaces=[NamespaceSpec("a"), NamespaceSpec("b")],
            pods=[PodSpec("p1", "a", {"app": "x"}), PodSpec("p2", "b", {"app": "y"})],
            policies=[],
        )
        res = sim.simulate_pod_to_pod(("a", "p1"), ("b", "p2"), 5432)
        self.assertTrue(res.allowed)
        self.assertFalse(res.egress_isolated)
        self.assertFalse(res.ingress_isolated)

    def test_33_default_deny_blocks_everything_until_additive_allow(self) -> None:
        yaml_text = CLEAN_NETPOL_BASELINE + """
---
apiVersion: v1
kind: Pod
metadata:
  name: api-0
  namespace: payments
  labels: {app: payment-api}
---
apiVersion: v1
kind: Pod
metadata:
  name: coredns-0
  namespace: kube-system
  labels: {k8s-app: kube-dns}
---
apiVersion: v1
kind: Pod
metadata:
  name: rogue-0
  namespace: kube-system
  labels: {k8s-app: other}
"""
        sim = NetworkPolicySimulator.from_yaml(yaml_text)
        # CoreDNS UDP 53 allowed
        self.assertTrue(sim.simulate_pod_to_pod(("payments", "api-0"), ("kube-system", "coredns-0"), 53, "UDP").allowed)
        # CoreDNS TCP 53 allowed
        self.assertTrue(sim.simulate_pod_to_pod(("payments", "api-0"), ("kube-system", "coredns-0"), 53, "TCP").allowed)
        # Rogue pod in kube-system port 53 denied
        self.assertFalse(sim.simulate_pod_to_pod(("payments", "api-0"), ("kube-system", "rogue-0"), 53, "UDP").allowed)
        # Wrong port to CoreDNS denied
        self.assertFalse(sim.simulate_pod_to_pod(("payments", "api-0"), ("kube-system", "coredns-0"), 8080, "TCP").allowed)

    def test_34_imds_blocked_while_public_https_allowed(self) -> None:
        yaml_text = CLEAN_NETPOL_BASELINE + """
---
apiVersion: v1
kind: Pod
metadata:
  name: api-0
  namespace: payments
  labels: {app: payment-api}
"""
        sim = NetworkPolicySimulator.from_yaml(yaml_text)
        # External HTTPS allowed
        self.assertTrue(sim.simulate_pod_to_ip(("payments", "api-0"), "1.1.1.1", 443, "TCP").allowed)
        # Cloud IMDS blocked by except 169.254.0.0/16
        self.assertFalse(sim.simulate_pod_to_ip(("payments", "api-0"), "169.254.169.254", 443, "TCP").allowed)
        self.assertFalse(sim.simulate_pod_to_ip(("payments", "api-0"), "169.254.169.254", 80, "TCP").allowed)
        # Private RFC1918 blocked by except 10.0.0.0/8
        self.assertFalse(sim.simulate_pod_to_ip(("payments", "api-0"), "10.0.1.5", 443, "TCP").allowed)

    def test_35_dual_side_egress_and_ingress_must_both_allow(self) -> None:
        yaml_text = """
        apiVersion: v1
        kind: Pod
        metadata: {name: src, namespace: ns1, labels: {app: src}}
        ---
        apiVersion: v1
        kind: Pod
        metadata: {name: dst, namespace: ns2, labels: {app: dst}}
        ---
        apiVersion: networking.k8s.io/v1
        kind: NetworkPolicy
        metadata: {name: deny-src-egress, namespace: ns1}
        spec:
          podSelector: {}
          policyTypes: [Egress]
        ---
        apiVersion: networking.k8s.io/v1
        kind: NetworkPolicy
        metadata: {name: allow-dst-ingress, namespace: ns2}
        spec:
          podSelector: {matchLabels: {app: dst}}
          policyTypes: [Ingress]
          ingress:
            - from:
                - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: ns1}}
                  podSelector: {matchLabels: {app: src}}
              ports: [{protocol: TCP, port: 8080}]
        """
        sim = NetworkPolicySimulator.from_yaml(yaml_text)
        res = sim.simulate_pod_to_pod(("ns1", "src"), ("ns2", "dst"), 8080)
        self.assertFalse(res.allowed)
        self.assertFalse(res.egress_allowed)
        self.assertTrue(res.ingress_allowed)

    def test_36_match_expressions_in_notin_exists_doesnotexist(self) -> None:
        yaml_text = """
        apiVersion: v1
        kind: Pod
        metadata: {name: p-ok, namespace: app, labels: {tier: web, region: us-east}}
        ---
        apiVersion: v1
        kind: Pod
        metadata: {name: p-bad, namespace: app, labels: {tier: web, region: eu-west, legacy: "true"}}
        ---
        apiVersion: v1
        kind: Pod
        metadata: {name: db, namespace: app, labels: {tier: db}}
        ---
        apiVersion: networking.k8s.io/v1
        kind: NetworkPolicy
        metadata: {name: db-allow, namespace: app}
        spec:
          podSelector: {matchLabels: {tier: db}}
          policyTypes: [Ingress]
          ingress:
            - from:
                - podSelector:
                    matchExpressions:
                      - key: tier
                        operator: In
                        values: [web, api]
                      - key: region
                        operator: Exists
                      - key: legacy
                        operator: DoesNotExist
              ports: [{protocol: TCP, port: 5432}]
        """
        sim = NetworkPolicySimulator.from_yaml(yaml_text)
        self.assertTrue(sim.simulate_pod_to_pod(("app", "p-ok"), ("app", "db"), 5432).allowed)
        self.assertFalse(sim.simulate_pod_to_pod(("app", "p-bad"), ("app", "db"), 5432).allowed)

    def test_37_endport_range_simulation(self) -> None:
        yaml_text = """
        apiVersion: v1
        kind: Pod
        metadata: {name: client, namespace: app, labels: {role: client}}
        ---
        apiVersion: v1
        kind: Pod
        metadata: {name: srv, namespace: app, labels: {role: srv}}
        ---
        apiVersion: networking.k8s.io/v1
        kind: NetworkPolicy
        metadata: {name: srv-range, namespace: app}
        spec:
          podSelector: {matchLabels: {role: srv}}
          policyTypes: [Ingress]
          ingress:
            - from: [{podSelector: {matchLabels: {role: client}}}]
              ports: [{protocol: TCP, port: 8000, endPort: 8010}]
        """
        sim = NetworkPolicySimulator.from_yaml(yaml_text)
        self.assertTrue(sim.simulate_pod_to_pod(("app", "client"), ("app", "srv"), 8005).allowed)
        self.assertFalse(sim.simulate_pod_to_pod(("app", "client"), ("app", "srv"), 8011).allowed)

    def test_38_named_port_simulation(self) -> None:
        yaml_text = """
        apiVersion: v1
        kind: Pod
        metadata: {name: client, namespace: app, labels: {role: client}}
        ---
        apiVersion: v1
        kind: Pod
        metadata: {name: api, namespace: app, labels: {role: api}}
        spec:
          containers:
            - name: api
              ports:
                - name: graphql-http
                  containerPort: 4000
                  protocol: TCP
        ---
        apiVersion: networking.k8s.io/v1
        kind: NetworkPolicy
        metadata: {name: api-named, namespace: app}
        spec:
          podSelector: {matchLabels: {role: api}}
          policyTypes: [Ingress]
          ingress:
            - from: [{podSelector: {matchLabels: {role: client}}}]
              ports: [{protocol: TCP, port: graphql-http}]
        """
        sim = NetworkPolicySimulator.from_yaml(yaml_text)
        self.assertTrue(sim.simulate_pod_to_pod(("app", "client"), ("app", "api"), 4000, "TCP").allowed)
        self.assertFalse(sim.simulate_pod_to_pod(("app", "client"), ("app", "api"), 4001, "TCP").allowed)

    def test_39_unknown_pod_raises_key_error(self) -> None:
        sim = NetworkPolicySimulator([], [], [])
        with self.assertRaises(KeyError):
            sim.simulate_pod_to_ip(("ns", "missing"), "1.1.1.1", 443)


# ---------------------------------------------------------------------------
# 4. GraphQL Lexer & Recursive-Descent AST Parser Tests (8 Tests)
# ---------------------------------------------------------------------------

class TestGraphQLParser(unittest.TestCase):
    def test_40_lexer_comments_commas_block_strings_numbers(self) -> None:
        src = '''
        # Comment line
        query Search($q: String = """multi
        line \\"""escaped\\""" text""", $score: Float = -1.25e2) {
          search(query: $q, minScore: $score, tags: ["a", "b"], active: true, extra: null) {
            id, title
          }
        }
        '''
        tokens = tokenize_graphql(src)
        self.assertEqual(tokens[-1].kind, "EOF")
        doc = parse_graphql(src)
        self.assertEqual(len(doc.operations), 1)
        op = doc.operations[0]
        self.assertEqual(op.name, "Search")
        self.assertEqual(len(op.variables), 2)
        self.assertAlmostEqual(op.variables[1].default_value.value, -125.0)

    def test_41_shorthand_query_parses_as_anonymous_query(self) -> None:
        doc = parse_graphql("{ viewer { id email } }")
        self.assertEqual(len(doc.operations), 1)
        self.assertEqual(doc.operations[0].operation_type, "query")
        self.assertIsNone(doc.operations[0].name)

    def test_42_aliases_arguments_directives_inline_and_named_fragments(self) -> None:
        src = """
        query Mixed($flag: Boolean = true) {
          primary: node(id: "1") @include(if: $flag) {
            ... on User {
              ...UserCore
            }
          }
        }
        fragment UserCore on User { id name }
        """
        doc = parse_graphql(src)
        field = doc.operations[0].selection_set.selections[0]
        self.assertEqual(field.alias, "primary")
        self.assertEqual(field.name, "node")
        self.assertEqual(field.directives[0].name, "include")
        self.assertIn("UserCore", doc.fragments)

    def test_43_mutation_and_subscription_parsing(self) -> None:
        src = """
        mutation CreateOrder($input: OrderInput!) {
          createOrder(input: $input) { id }
        }
        subscription OnOrder($orgId: ID!) {
          orderUpdated(orgId: $orgId) { id status }
        }
        """
        doc = parse_graphql(src)
        self.assertEqual([op.operation_type for op in doc.operations], ["mutation", "subscription"])

    def test_44_object_and_list_argument_values(self) -> None:
        src = 'query Filter { items(filter: {status: OPEN, ids: [1, 2, 3]}, first: 5) { id } }'
        doc = parse_graphql(src)
        f = doc.operations[0].selection_set.selections[0]
        self.assertEqual(f.arguments[0].value.kind, "OBJECT")
        self.assertEqual(f.arguments[0].value.value["status"].kind, "ENUM")
        self.assertEqual(len(f.arguments[0].value.value["ids"].value), 3)

    def test_45_unterminated_string_raises_syntax_error(self) -> None:
        with self.assertRaises(GraphQLSyntaxError):
            parse_graphql('query Bad { user(id: "unterminated) { id } }')

    def test_46_unclosed_brace_raises_syntax_error(self) -> None:
        with self.assertRaises(GraphQLSyntaxError):
            parse_graphql("query Bad { user { id }")

    def test_47_recursion_guard_blocks_hostile_deep_nesting(self) -> None:
        deep = "query Deep " + "{ a " * 150 + "{ id }" + " }" * 150
        with self.assertRaises(GraphQLSyntaxError):
            parse_graphql(deep, max_parser_depth=64)


# ---------------------------------------------------------------------------
# 5. All 20 GraphQL Security & Complexity Rules (21 Tests)
# ---------------------------------------------------------------------------

class TestGraphQLComplexityRules(unittest.TestCase):
    def setUp(self) -> None:
        self.auditor = GraphQLComplexityAuditor()

    def _rule_ids(self, src: str, cfg: ComplexityConfig | None = None) -> set[str]:
        aud = GraphQLComplexityAuditor(config=cfg) if cfg else self.auditor
        findings, _ = aud.audit_query(src)
        return {f.rule_id for f in findings}

    def test_48_clean_persisted_query_zero_findings(self) -> None:
        findings, metrics = self.auditor.audit_query(CLEAN_GRAPHQL_QUERY)
        self.assertEqual(findings, [])
        self.assertEqual(len(metrics), 1)
        self.assertEqual(metrics[0].effective_depth, 3)

    def test_49_gql_001_post_fragment_depth_exceeds_limit(self) -> None:
        src = """
        query DeepViaFragment {
          a { b { c { d { ...Tail } } } }
        }
        fragment Tail on Node { e { f { g { h } } } }
        """
        findings, metrics = self.auditor.audit_query(src)
        self.assertEqual(metrics[0].effective_depth, 8)
        self.assertIn("GQL-001", {f.rule_id for f in findings})

    def test_50_gql_002_exponential_list_multiplier_explosion(self) -> None:
        src = """
        query ExponentialExplosion {
          users(first: 100) {
            posts(first: 100) {
              comments(first: 100) {
                id
              }
            }
          }
        }
        """
        findings, metrics = self.auditor.audit_query(src)
        # comments: 2 + 100*1 = 102; posts: 3 + 100*102 = 10,203; users: 4 + 100*10,203 = 1,020,304
        self.assertEqual(metrics[0].weighted_complexity, 1020304)
        self.assertIn("GQL-002", {f.rule_id for f in findings})

    def test_51_gql_003_three_color_dfs_circular_fragment_cycle(self) -> None:
        src = """
        query Cyclic {
          user { ...FragA }
        }
        fragment FragA on User { id ...FragB }
        fragment FragB on User { name ...FragA }
        """
        doc = parse_graphql(src)
        cycles = detect_fragment_cycles(doc)
        self.assertEqual(len(cycles), 1)
        self.assertEqual(cycles[0], ["FragA", "FragB", "FragA"])
        self.assertIn("GQL-003", self._rule_ids(src))

    def test_52_gql_003_self_recursive_fragment(self) -> None:
        src = """
        query SelfCycle { node { ...Self } }
        fragment Self on Node { id ...Self }
        """
        self.assertIn("GQL-003", self._rule_ids(src))

    def test_53_gql_004_alias_amplification_same_field_repeated(self) -> None:
        aliases = "\n".join(f"a{i}: profile(id: {i}) {{ id }}" for i in range(1, 9))
        src = f"query AliasBlast {{\n{aliases}\n}}"
        findings, metrics = self.auditor.audit_query(src)
        self.assertEqual(metrics[0].max_same_field_aliases, 8)
        self.assertIn("GQL-004", {f.rule_id for f in findings})

    def test_54_gql_005_introspection_schema_and_type_blocked(self) -> None:
        src = "query Introspect { __schema { types { name } } }"
        self.assertIn("GQL-005", self._rule_ids(src))

    def test_55_gql_006_excessive_typename_probing(self) -> None:
        fields = " ".join(f"f{i} {{ __typename }}" for i in range(12))
        src = f"query TypeProbe {{ {fields} }}"
        self.assertIn("GQL-006", self._rule_ids(src))

    def test_56_gql_007_multi_operation_batching(self) -> None:
        src = "query Op1 { health } query Op2 { version }"
        self.assertIn("GQL-007", self._rule_ids(src))

    def test_57_gql_008_anonymous_operation_rejected(self) -> None:
        src = "{ viewer { id } }"
        self.assertIn("GQL-008", self._rule_ids(src))

    def test_58_gql_009_directive_overloading_and_duplicate_skip(self) -> None:
        src = """
        query DirFlood($a: Boolean = true) {
          viewer @skip(if: $a) @skip(if: $a) @include(if: $a) @custom1 {
            id
          }
        }
        """
        self.assertIn("GQL-009", self._rule_ids(src))

    def test_59_gql_010_unbounded_list_missing_pagination(self) -> None:
        src = "query UnboundedUsers { users { id email } }"
        self.assertIn("GQL-010", self._rule_ids(src))

    def test_60_gql_011_excessive_or_nonpositive_pagination_limit(self) -> None:
        src1 = "query HugePage { users(first: 500) { id } }"
        src2 = "query ZeroPage { users(limit: 0) { id } }"
        self.assertIn("GQL-011", self._rule_ids(src1))
        self.assertIn("GQL-011", self._rule_ids(src2))

    def test_61_gql_012_selection_breadth_explosion(self) -> None:
        wide = " ".join(f"col{i}" for i in range(30))
        src = f"query Wide {{ record {{ {wide} }} }}"
        self.assertIn("GQL-012", self._rule_ids(src))

    def test_62_gql_013_undefined_fragment_spread(self) -> None:
        src = "query MissingFrag { viewer { ...DoesNotExist } }"
        self.assertIn("GQL-013", self._rule_ids(src))

    def test_63_gql_014_unused_orphaned_fragment(self) -> None:
        src = """
        query Active { viewer { id } }
        fragment DeadFrag on User { email }
        """
        self.assertIn("GQL-014", self._rule_ids(src))

    def test_64_gql_015_mutation_aliasing_and_batching(self) -> None:
        src = """
        mutation BruteForceOtp {
          t1: verifyOtp(code: "0001") { ok }
          t2: verifyOtp(code: "0002") { ok }
        }
        """
        self.assertIn("GQL-015", self._rule_ids(src))

    def test_65_gql_016_unfiltered_or_deep_subscription(self) -> None:
        src = "subscription GlobalFeed { allEvents { a { b { c { d } } } } }"
        findings = [f for f in self.auditor.audit_query(src)[0] if f.rule_id == "GQL-016"]
        self.assertGreaterEqual(len(findings), 2)

    def test_66_gql_017_oversized_token_or_byte_flood(self) -> None:
        cfg = ComplexityConfig(max_tokens=20, max_query_bytes=120)
        src = "query BigDoc { a b c d e f g h i j k l m n o p q r s t u v w }"
        self.assertIn("GQL-017", self._rule_ids(src, cfg=cfg))

    def test_67_gql_018_sensitive_field_and_hardcoded_secret(self) -> None:
        src = 'query Leak($apiKey: String = "sk_live_12345") { viewer { id passwordHash } }'
        findings = [f for f in self.auditor.audit_query(src)[0] if f.rule_id == "GQL-018"]
        self.assertEqual(len(findings), 2)

    def test_68_gql_019_and_gql_020_inline_nesting_and_unguarded_stream(self) -> None:
        src = """
        query ObfuscatedStream {
          viewer {
            ... on Node {
              ... on Actor {
                ... on User {
                  orders(first: 5) @stream {
                    id
                  }
                }
              }
            }
          }
        }
        """
        ids = self._rule_ids(src)
        self.assertIn("GQL-019", ids)
        self.assertIn("GQL-020", ids)


# ---------------------------------------------------------------------------
# 6. Cross-Layer BIND-001, SARIF 2.1.0 & CLI Exit Code Tests (8 Tests)
# ---------------------------------------------------------------------------

class TestUnifiedGateAndSarif(unittest.TestCase):
    def _clean_gateway_yaml(self) -> str:
        return """
apiVersion: v1
kind: Pod
metadata:
  name: public-graphql-gw
  namespace: edge
  labels:
    app.kubernetes.io/component: graphql-gateway
spec:
  containers:
    - name: gateway
      image: graphql-gw:2.1
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-edge
  namespace: edge
spec:
  podSelector: {}
  policyTypes:
    - Ingress
    - Egress
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-edge-coredns
  namespace: edge
spec:
  podSelector: {}
  policyTypes:
    - Egress
  egress:
    - to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: kube-system
          podSelector:
            matchLabels:
              k8s-app: kube-dns
      ports:
        - protocol: UDP
          port: 53
        - protocol: TCP
          port: 53
"""

    def test_69_bind_001_passes_for_fully_hardened_gateway(self) -> None:
        findings, _ = run_unified_audit(
            yaml_sources=[("edge.yaml", self._clean_gateway_yaml())],
            gql_sources=[("orders.graphql", CLEAN_GRAPHQL_QUERY)],
        )
        self.assertEqual(findings, [])

    def test_70_bind_001_fails_when_gateway_missing_graphql_audit_catalog(self) -> None:
        findings, _ = run_unified_audit(
            yaml_sources=[("edge.yaml", self._clean_gateway_yaml())],
            gql_sources=[],
        )
        self.assertIn("BIND-001", {f.rule_id for f in findings})

    def test_71_bind_001_fails_when_gateway_exposes_dos_graphql_query(self) -> None:
        bad_gql = "query Boom { users(first: 100) { posts(first: 100) { comments(first: 100) { id } } } }"
        findings, _ = run_unified_audit(
            yaml_sources=[("edge.yaml", self._clean_gateway_yaml())],
            gql_sources=[("boom.graphql", bad_gql)],
        )
        ids = {f.rule_id for f in findings}
        self.assertIn("GQL-002", ids)
        self.assertIn("BIND-001", ids)

    def test_72_bind_001_fails_when_gateway_namespace_lacks_default_deny(self) -> None:
        bare_gw = """
        apiVersion: v1
        kind: Pod
        metadata:
          name: public-graphql-gw
          namespace: edge
          labels:
            app.kubernetes.io/component: graphql-gateway
        spec:
          containers:
            - name: gw
              image: gw:1.0
        """
        findings, _ = run_unified_audit(
            yaml_sources=[("bare.yaml", bare_gw)],
            gql_sources=[("orders.graphql", CLEAN_GRAPHQL_QUERY)],
        )
        self.assertIn("BIND-001", {f.rule_id for f in findings})

    def test_73_sarif_210_schema_structure_and_fingerprints(self) -> None:
        findings, _ = run_unified_audit(
            yaml_sources=[],
            gql_sources=[("bad.graphql", "query Bad { __schema { types { name } } }")],
        )
        sarif = to_sarif_210(findings)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertIn("sarif-2.1.0", sarif["$schema"])
        run = sarif["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "NetPolGuard-GraphQLShield-Gate")
        self.assertEqual(len(run["tool"]["driver"]["rules"]), 1)
        self.assertEqual(run["results"][0]["ruleId"], "GQL-005")
        self.assertEqual(run["results"][0]["level"], "error")
        self.assertIn("primaryLocationLineHash", run["results"][0]["partialFingerprints"])

    def test_74_cli_exit_code_0_on_clean_inputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            k8s_path = Path(tmp) / "edge.yaml"
            gql_path = Path(tmp) / "orders.graphql"
            sarif_path = Path(tmp) / "report.sarif.json"
            k8s_path.write_text(self._clean_gateway_yaml(), encoding="utf-8")
            gql_path.write_text(CLEAN_GRAPHQL_QUERY, encoding="utf-8")
            buf_out, buf_err = io.StringIO(), io.StringIO()
            with redirect_stdout(buf_out), redirect_stderr(buf_err):
                code = cli_main(["--k8s", str(k8s_path), "--graphql", str(gql_path), "--sarif-out", str(sarif_path)])
            self.assertEqual(code, 0)
            sarif_data = json.loads(sarif_path.read_text(encoding="utf-8"))
            self.assertEqual(sarif_data["results"] if "results" in sarif_data else sarif_data["runs"][0]["results"], [])

    def test_75_cli_exit_code_1_on_policy_violations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            gql_path = Path(tmp) / "dos.graphql"
            gql_path.write_text("query Dos { users(first: 100) { posts(first: 100) { id } } }", encoding="utf-8")
            buf_out, buf_err = io.StringIO(), io.StringIO()
            with redirect_stdout(buf_out), redirect_stderr(buf_err):
                code = cli_main(["--graphql", str(gql_path), "--json"])
            self.assertEqual(code, 1)
            payload = json.loads(buf_out.getvalue())
            self.assertEqual(payload["version"], "2.1.0")
            self.assertGreaterEqual(len(payload["runs"][0]["results"]), 1)

    def test_76_cli_exit_code_2_on_malformed_or_missing_input(self) -> None:
        buf_out, buf_err = io.StringIO(), io.StringIO()
        with redirect_stdout(buf_out), redirect_stderr(buf_err):
            code_missing = cli_main(["--k8s", "/nonexistent/path/manifest.yaml"])
        self.assertEqual(code_missing, 2)

        with tempfile.TemporaryDirectory() as tmp:
            bad_gql = Path(tmp) / "broken.graphql"
            bad_gql.write_text("query Broken { unclosed {", encoding="utf-8")
            buf_out2, buf_err2 = io.StringIO(), io.StringIO()
            with redirect_stdout(buf_out2), redirect_stderr(buf_err2):
                code_malformed = cli_main(["--graphql", str(bad_gql)])
            self.assertEqual(code_malformed, 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
