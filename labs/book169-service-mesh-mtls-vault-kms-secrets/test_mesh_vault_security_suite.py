#!/usr/bin/env python3
"""Comprehensive Zero-Dependency Unit & Integration Test Suite (155+ Tests).

Covers:
  - SMMTLS-001..020 positive, negative, and variant cases
  - VKMS-001..020 positive, negative, and variant cases
  - SMVK-X01..X05 cross-layer attack chain correlation
  - Edge cases, malformed/empty inputs, comment stripping, multi-doc YAML line offsets
  - OASIS SARIF 2.1.0 schema integrity & deterministic fingerprints
  - Markdown report & CLI end-to-end execution (exit codes 0, 1, 2)

Run with:
  PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_mesh_vault_security_suite.py
"""

from __future__ import annotations

import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from mesh_vault_gate_cli import (
    ALL_RULES,
    CROSS_LAYER_RULES,
    SARIF_SCHEMA,
    audit_bundle_texts,
    audit_targets,
    build_markdown_report,
    build_sarif_report,
    correlate_cross_layer_findings,
    discover_audit_files,
    main as cli_main,
    should_fail_gate,
)
from service_mesh_mtls_auditor import (
    MESH_RULES,
    _parse_duration_to_hours,
    audit_mesh_content,
    audit_mesh_file,
    audit_mesh_paths,
)
from vault_kms_secrets_auditor import (
    VAULT_KMS_RULES,
    audit_vault_kms_content,
    audit_vault_kms_file,
    audit_vault_kms_paths,
)


def _rule_ids(findings) -> set[str]:
    return {f.rule_id for f in findings}


class TestRuleRegistryMetadata(unittest.TestCase):
    """Verify 45-rule catalog integrity and metadata completeness."""

    def test_total_rule_count_is_45(self) -> None:
        self.assertEqual(len(MESH_RULES), 20)
        self.assertEqual(len(VAULT_KMS_RULES), 20)
        self.assertEqual(len(CROSS_LAYER_RULES), 5)
        self.assertEqual(len(ALL_RULES), 45)

    def test_mesh_rule_ids_contiguous(self) -> None:
        expected = {f"SMMTLS-{i:03d}" for i in range(1, 21)}
        self.assertEqual(set(MESH_RULES.keys()), expected)

    def test_vault_kms_rule_ids_contiguous(self) -> None:
        expected = {f"VKMS-{i:03d}" for i in range(1, 21)}
        self.assertEqual(set(VAULT_KMS_RULES.keys()), expected)

    def test_cross_layer_rule_ids_contiguous(self) -> None:
        expected = {f"SMVK-X0{i}" for i in range(1, 6)}
        self.assertEqual(set(CROSS_LAYER_RULES.keys()), expected)

    def test_all_rules_have_valid_fields(self) -> None:
        valid_severities = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}
        for rid, rule in ALL_RULES.items():
            self.assertEqual(rid, rule.rule_id)
            self.assertIn(rule.severity, valid_severities)
            self.assertTrue(rule.title.strip())
            self.assertTrue(rule.description.strip())
            self.assertTrue(rule.remediation.strip())


class TestServiceMeshMTLSAuditor(unittest.TestCase):
    """Positive, negative, and variant tests for SMMTLS-001 through SMMTLS-020."""

    # SMMTLS-001
    def test_smmtls_001_permissive_triggers(self) -> None:
        yaml_text = """
apiVersion: security.istio.io/v1beta1
kind: PeerAuthentication
metadata:
  name: default
spec:
  mtls:
    mode: PERMISSIVE
"""
        self.assertIn("SMMTLS-001", _rule_ids(audit_mesh_content(yaml_text)))

    def test_smmtls_001_disable_port_level_triggers(self) -> None:
        yaml_text = """
kind: PeerAuthentication
spec:
  mtls:
    mode: STRICT
  portLevelMtls:
    8080:
      mode: DISABLE
"""
        self.assertIn("SMMTLS-001", _rule_ids(audit_mesh_content(yaml_text)))

    def test_smmtls_001_strict_passes(self) -> None:
        yaml_text = """
apiVersion: security.istio.io/v1beta1
kind: PeerAuthentication
metadata:
  name: default
spec:
  mtls:
    mode: STRICT
"""
        self.assertNotIn("SMMTLS-001", _rule_ids(audit_mesh_content(yaml_text)))

    # SMMTLS-002
    def test_smmtls_002_destination_rule_disable_triggers(self) -> None:
        yaml_text = """
kind: DestinationRule
spec:
  host: ledger.core.svc.cluster.local
  trafficPolicy:
    tls:
      mode: DISABLE
"""
        self.assertIn("SMMTLS-002", _rule_ids(audit_mesh_content(yaml_text)))

    def test_smmtls_002_destination_rule_simple_triggers(self) -> None:
        yaml_text = """
kind: DestinationRule
spec:
  host: payments.internal
  trafficPolicy:
    tls:
      mode: SIMPLE
"""
        self.assertIn("SMMTLS-002", _rule_ids(audit_mesh_content(yaml_text)))

    def test_smmtls_002_istio_mutual_passes(self) -> None:
        yaml_text = """
kind: DestinationRule
spec:
  host: ledger.core.svc.cluster.local
  trafficPolicy:
    tls:
      mode: ISTIO_MUTUAL
"""
        self.assertNotIn("SMMTLS-002", _rule_ids(audit_mesh_content(yaml_text)))

    # SMMTLS-003
    def test_smmtls_003_insecure_skip_verify_triggers(self) -> None:
        yaml_text = """
kind: DestinationRule
spec:
  trafficPolicy:
    tls:
      mode: ISTIO_MUTUAL
      insecureSkipVerify: true
"""
        self.assertIn("SMMTLS-003", _rule_ids(audit_mesh_content(yaml_text)))

    def test_smmtls_003_mutual_without_ca_triggers(self) -> None:
        yaml_text = """
kind: DestinationRule
spec:
  trafficPolicy:
    tls:
      mode: MUTUAL
      clientCertificate: /etc/certs/cert.pem
"""
        self.assertIn("SMMTLS-003", _rule_ids(audit_mesh_content(yaml_text)))

    def test_smmtls_003_mutual_with_ca_passes(self) -> None:
        yaml_text = """
kind: DestinationRule
spec:
  trafficPolicy:
    tls:
      mode: MUTUAL
      caCertificates: /etc/certs/root-ca.pem
      insecureSkipVerify: false
"""
        self.assertNotIn("SMMTLS-003", _rule_ids(audit_mesh_content(yaml_text)))

    # SMMTLS-004
    def test_smmtls_004_wildcard_principals_inline_triggers(self) -> None:
        yaml_text = """
kind: AuthorizationPolicy
spec:
  action: ALLOW
  rules:
    - from:
        - source:
            principals: ["*"]
"""
        self.assertIn("SMMTLS-004", _rule_ids(audit_mesh_content(yaml_text)))

    def test_smmtls_004_wildcard_namespaces_multiline_triggers(self) -> None:
        yaml_text = """
kind: AuthorizationPolicy
spec:
  rules:
    - from:
        - source:
            namespaces:
              - "*"
"""
        self.assertIn("SMMTLS-004", _rule_ids(audit_mesh_content(yaml_text)))

    def test_smmtls_004_empty_allow_rule_triggers(self) -> None:
        yaml_text = """
kind: AuthorizationPolicy
spec:
  action: ALLOW
  rules:
    - {}
"""
        self.assertIn("SMMTLS-004", _rule_ids(audit_mesh_content(yaml_text)))

    def test_smmtls_004_pinned_principal_passes(self) -> None:
        yaml_text = """
kind: AuthorizationPolicy
spec:
  action: ALLOW
  rules:
    - from:
        - source:
            principals: ["prod.mesh/ns/payments/sa/checkout-api"]
"""
        self.assertNotIn("SMMTLS-004", _rule_ids(audit_mesh_content(yaml_text)))

    # SMMTLS-005
    def test_smmtls_005_wildcard_methods_triggers(self) -> None:
        yaml_text = """
kind: AuthorizationPolicy
spec:
  rules:
    - to:
        - operation:
            methods: ["*"]
"""
        self.assertIn("SMMTLS-005", _rule_ids(audit_mesh_content(yaml_text)))

    def test_smmtls_005_wildcard_paths_multiline_triggers(self) -> None:
        yaml_text = """
kind: AuthorizationPolicy
spec:
  rules:
    - to:
        - operation:
            paths:
              - "/*"
"""
        self.assertIn("SMMTLS-005", _rule_ids(audit_mesh_content(yaml_text)))

    def test_smmtls_005_explicit_method_and_path_passes(self) -> None:
        yaml_text = """
kind: AuthorizationPolicy
spec:
  rules:
    - to:
        - operation:
            methods: ["GET", "POST"]
            paths: ["/v1/ledger/entries"]
"""
        self.assertNotIn("SMMTLS-005", _rule_ids(audit_mesh_content(yaml_text)))

    # SMMTLS-006
    def test_smmtls_006_tlsv1_0_triggers(self) -> None:
        yaml_text = "tls:\n  minProtocolVersion: TLSV1_0\n"
        self.assertIn("SMMTLS-006", _rule_ids(audit_mesh_content(yaml_text)))

    def test_smmtls_006_envoy_tlsv1_1_triggers(self) -> None:
        yaml_text = "tls_minimum_protocol_version: TLSv1_1\n"
        self.assertIn("SMMTLS-006", _rule_ids(audit_mesh_content(yaml_text)))

    def test_smmtls_006_tlsv1_3_passes(self) -> None:
        yaml_text = "tls:\n  minProtocolVersion: TLSV1_3\n"
        self.assertNotIn("SMMTLS-006", _rule_ids(audit_mesh_content(yaml_text)))

    # SMMTLS-007
    def test_smmtls_007_weak_rc4_cipher_triggers(self) -> None:
        yaml_text = "cipherSuites:\n  - ECDHE-RSA-RC4-SHA\n"
        self.assertIn("SMMTLS-007", _rule_ids(audit_mesh_content(yaml_text)))

    def test_smmtls_007_legacy_cbc_sha_triggers(self) -> None:
        yaml_text = "cipherSuites:\n  - TLS_RSA_WITH_AES_256_CBC_SHA\n"
        self.assertIn("SMMTLS-007", _rule_ids(audit_mesh_content(yaml_text)))

    def test_smmtls_007_modern_aead_cipher_passes(self) -> None:
        yaml_text = "cipherSuites:\n  - ECDHE-ECDSA-AES256-GCM-SHA384\n  - TLS_AES_256_GCM_SHA384\n"
        self.assertNotIn("SMMTLS-007", _rule_ids(audit_mesh_content(yaml_text)))

    # SMMTLS-008
    def test_smmtls_008_default_cluster_local_triggers(self) -> None:
        yaml_text = "meshConfig:\n  trustDomain: cluster.local\n"
        self.assertIn("SMMTLS-008", _rule_ids(audit_mesh_content(yaml_text)))

    def test_smmtls_008_wildcard_alias_triggers(self) -> None:
        yaml_text = 'meshConfig:\n  trustDomain: prod.acme.mesh\n  trustDomainAliases: ["*"]\n'
        self.assertIn("SMMTLS-008", _rule_ids(audit_mesh_content(yaml_text)))

    def test_smmtls_008_scoped_trust_domain_passes(self) -> None:
        yaml_text = "meshConfig:\n  trustDomain: prod-us-east.acme.mesh\n"
        self.assertNotIn("SMMTLS-008", _rule_ids(audit_mesh_content(yaml_text)))

    # SMMTLS-009
    def test_smmtls_009_excessive_svid_ttl_triggers(self) -> None:
        conf = 'server {\n  default_x509_svid_ttl = "72h"\n}\n'
        self.assertIn("SMMTLS-009", _rule_ids(audit_mesh_content(conf)))

    def test_smmtls_009_excessive_workload_cert_ttl_seconds_triggers(self) -> None:
        conf = "WORKLOAD_CERT_TTL: 172800s\n"
        self.assertIn("SMMTLS-009", _rule_ids(audit_mesh_content(conf)))

    def test_smmtls_009_short_svid_ttl_passes(self) -> None:
        conf = 'server {\n  default_x509_svid_ttl = "4h"\n}\n'
        self.assertNotIn("SMMTLS-009", _rule_ids(audit_mesh_content(conf)))

    # SMMTLS-010
    def test_smmtls_010_insecure_bootstrap_triggers(self) -> None:
        conf = "agent {\n  insecure_bootstrap = true\n}\n"
        self.assertIn("SMMTLS-010", _rule_ids(audit_mesh_content(conf)))

    def test_smmtls_010_wildcard_federation_triggers(self) -> None:
        conf = 'federation {\n  federates_with "*" {}\n}\n'
        self.assertIn("SMMTLS-010", _rule_ids(audit_mesh_content(conf)))

    def test_smmtls_010_verified_bootstrap_passes(self) -> None:
        conf = 'agent {\n  insecure_bootstrap = false\n  trust_bundle_path = "/run/spire/bundle.crt"\n}\n'
        self.assertNotIn("SMMTLS-010", _rule_ids(audit_mesh_content(conf)))

    # SMMTLS-011
    def test_smmtls_011_allow_any_triggers(self) -> None:
        yaml_text = "meshConfig:\n  outboundTrafficPolicy:\n    mode: ALLOW_ANY\n"
        self.assertIn("SMMTLS-011", _rule_ids(audit_mesh_content(yaml_text)))

    def test_smmtls_011_sidecar_wildcard_egress_triggers(self) -> None:
        yaml_text = """
kind: Sidecar
spec:
  egress:
    - hosts:
        - "*/*"
"""
        self.assertIn("SMMTLS-011", _rule_ids(audit_mesh_content(yaml_text)))

    def test_smmtls_011_registry_only_scoped_sidecar_passes(self) -> None:
        yaml_text = """
meshConfig:
  outboundTrafficPolicy:
    mode: REGISTRY_ONLY
---
kind: Sidecar
spec:
  egress:
    - hosts:
        - "./*"
        - "istio-system/*"
"""
        self.assertNotIn("SMMTLS-011", _rule_ids(audit_mesh_content(yaml_text)))

    # SMMTLS-012
    def test_smmtls_012_wildcard_service_entry_triggers(self) -> None:
        yaml_text = """
kind: ServiceEntry
spec:
  hosts:
    - "*.external-api.com"
  location: MESH_EXTERNAL
"""
        self.assertIn("SMMTLS-012", _rule_ids(audit_mesh_content(yaml_text)))

    def test_smmtls_012_plaintext_external_http_triggers(self) -> None:
        yaml_text = """
kind: ServiceEntry
spec:
  hosts:
    - "partner.example.com"
  location: MESH_EXTERNAL
  ports:
    - number: 80
      protocol: HTTP
"""
        self.assertIn("SMMTLS-012", _rule_ids(audit_mesh_content(yaml_text)))

    def test_smmtls_012_pinned_https_service_entry_passes(self) -> None:
        yaml_text = """
kind: ServiceEntry
spec:
  hosts:
    - "api.stripe.com"
  location: MESH_EXTERNAL
  ports:
    - number: 443
      protocol: TLS
"""
        self.assertNotIn("SMMTLS-012", _rule_ids(audit_mesh_content(yaml_text)))

    # SMMTLS-013
    def test_smmtls_013_gateway_http_no_redirect_triggers(self) -> None:
        yaml_text = """
kind: Gateway
spec:
  servers:
    - port:
        number: 80
        protocol: HTTP
      hosts: ["app.example.com"]
"""
        self.assertIn("SMMTLS-013", _rule_ids(audit_mesh_content(yaml_text)))

    def test_smmtls_013_gateway_http_with_https_redirect_passes(self) -> None:
        yaml_text = """
kind: Gateway
spec:
  servers:
    - port:
        number: 80
        protocol: HTTP
      tls:
        httpsRedirect: true
"""
        self.assertNotIn("SMMTLS-013", _rule_ids(audit_mesh_content(yaml_text)))

    # SMMTLS-014
    def test_smmtls_014_envoy_admin_0000_triggers(self) -> None:
        yaml_text = "admin:\n  address:\n    socket_address:\n      address: 0.0.0.0\n      port_value: 15000\n"
        self.assertIn("SMMTLS-014", _rule_ids(audit_mesh_content(yaml_text)))

    def test_smmtls_014_ext_authz_fail_open_triggers(self) -> None:
        yaml_text = "kind: EnvoyFilter\nspec:\n  configPatches:\n    - patch:\n        value:\n          failure_mode_allow: true\n"
        self.assertIn("SMMTLS-014", _rule_ids(audit_mesh_content(yaml_text)))

    def test_smmtls_014_loopback_admin_fail_closed_passes(self) -> None:
        yaml_text = "admin:\n  address:\n    socket_address:\n      address: 127.0.0.1\n      port_value: 15000\nfailure_mode_allow: false\n"
        self.assertNotIn("SMMTLS-014", _rule_ids(audit_mesh_content(yaml_text)))

    # SMMTLS-015
    def test_smmtls_015_linkerd_disable_identity_triggers(self) -> None:
        yaml_text = "proxy:\n  disableIdentity: true\n"
        self.assertIn("SMMTLS-015", _rule_ids(audit_mesh_content(yaml_text)))

    def test_smmtls_015_linkerd_unauthenticated_authz_triggers(self) -> None:
        yaml_text = "kind: ServerAuthorization\nspec:\n  client:\n    unauthenticated: {}\n"
        self.assertIn("SMMTLS-015", _rule_ids(audit_mesh_content(yaml_text)))

    def test_smmtls_015_linkerd_authenticated_passes(self) -> None:
        yaml_text = "kind: ServerAuthorization\nspec:\n  client:\n    meshTLS:\n      identities: [\"checkout.payments.serviceaccount.identity.linkerd.cluster.local\"]\n"
        self.assertNotIn("SMMTLS-015", _rule_ids(audit_mesh_content(yaml_text)))

    # SMMTLS-016
    def test_smmtls_016_cilium_encryption_disabled_triggers(self) -> None:
        yaml_text = "# Cilium helm values\ncilium:\n  encryption:\n    enabled: false\n"
        self.assertIn("SMMTLS-016", _rule_ids(audit_mesh_content(yaml_text)))

    def test_smmtls_016_cilium_auth_disabled_triggers(self) -> None:
        yaml_text = "kind: CiliumNetworkPolicy\nspec:\n  authentication:\n    mode: disabled\n"
        self.assertIn("SMMTLS-016", _rule_ids(audit_mesh_content(yaml_text)))

    def test_smmtls_016_cilium_wireguard_spire_passes(self) -> None:
        yaml_text = "cilium:\n  encryption:\n    enabled: true\n    type: wireguard\n  authentication:\n    mode: required\n"
        self.assertNotIn("SMMTLS-016", _rule_ids(audit_mesh_content(yaml_text)))

    # SMMTLS-017
    def test_smmtls_017_selfsigned_issuer_triggers(self) -> None:
        yaml_text = "kind: ClusterIssuer\nmetadata:\n  name: mesh-selfsigned\nspec:\n  selfSigned: {}\n"
        self.assertIn("SMMTLS-017", _rule_ids(audit_mesh_content(yaml_text)))

    def test_smmtls_017_vault_issuer_passes(self) -> None:
        yaml_text = "kind: ClusterIssuer\nmetadata:\n  name: vault-pki\nspec:\n  vault:\n    path: pki_int/sign/mesh\n"
        self.assertNotIn("SMMTLS-017", _rule_ids(audit_mesh_content(yaml_text)))

    # SMMTLS-018
    def test_smmtls_018_rsa_1024_triggers(self) -> None:
        yaml_text = "kind: Certificate\nspec:\n  privateKey:\n    algorithm: RSA\n    size: 1024\n"
        self.assertIn("SMMTLS-018", _rule_ids(audit_mesh_content(yaml_text)))

    def test_smmtls_018_ecdsa_256_passes(self) -> None:
        yaml_text = "kind: Certificate\nspec:\n  privateKey:\n    algorithm: ECDSA\n    size: 256\n"
        self.assertNotIn("SMMTLS-018", _rule_ids(audit_mesh_content(yaml_text)))

    # SMMTLS-019
    def test_smmtls_019_rotation_never_triggers(self) -> None:
        yaml_text = "kind: Certificate\nspec:\n  privateKey:\n    rotationPolicy: Never\n"
        self.assertIn("SMMTLS-019", _rule_ids(audit_mesh_content(yaml_text)))

    def test_smmtls_019_long_leaf_duration_triggers(self) -> None:
        yaml_text = "kind: Certificate\nspec:\n  duration: 8760h\n  privateKey:\n    rotationPolicy: Always\n"
        self.assertIn("SMMTLS-019", _rule_ids(audit_mesh_content(yaml_text)))

    def test_smmtls_019_short_duration_always_rotate_passes(self) -> None:
        yaml_text = "kind: Certificate\nspec:\n  duration: 720h\n  renewBefore: 240h\n  privateKey:\n    rotationPolicy: Always\n"
        self.assertNotIn("SMMTLS-019", _rule_ids(audit_mesh_content(yaml_text)))

    # SMMTLS-020
    def test_smmtls_020_sidecar_inject_false_triggers(self) -> None:
        yaml_text = 'kind: Deployment\nspec:\n  template:\n    metadata:\n      annotations:\n        sidecar.istio.io/inject: "false"\n'
        self.assertIn("SMMTLS-020", _rule_ids(audit_mesh_content(yaml_text)))

    def test_smmtls_020_hold_proxy_false_triggers(self) -> None:
        yaml_text = "proxyConfig:\n  holdApplicationUntilProxyStarts: false\n"
        self.assertIn("SMMTLS-020", _rule_ids(audit_mesh_content(yaml_text)))

    def test_smmtls_020_inject_true_hold_true_passes(self) -> None:
        yaml_text = 'annotations:\n  sidecar.istio.io/inject: "true"\n  proxy.istio.io/config: |-\n    holdApplicationUntilProxyStarts: true\n'
        self.assertNotIn("SMMTLS-020", _rule_ids(audit_mesh_content(yaml_text)))


class TestVaultKMSSecretsAuditor(unittest.TestCase):
    """Positive, negative, and variant tests for VKMS-001 through VKMS-020."""

    # VKMS-001
    def test_vkms_001_wildcard_star_path_triggers(self) -> None:
        hcl = 'path "*" {\n  capabilities = ["read", "list"]\n}\n'
        self.assertIn("VKMS-001", _rule_ids(audit_vault_kms_content(hcl)))

    def test_vkms_001_sys_wildcard_path_triggers(self) -> None:
        hcl = 'path "sys/*" {\n  capabilities = ["create", "update"]\n}\n'
        self.assertIn("VKMS-001", _rule_ids(audit_vault_kms_content(hcl)))

    def test_vkms_001_scoped_app_path_passes(self) -> None:
        hcl = 'path "kv/data/prod/payments/checkout" {\n  capabilities = ["read"]\n}\n'
        self.assertNotIn("VKMS-001", _rule_ids(audit_vault_kms_content(hcl)))

    # VKMS-002
    def test_vkms_002_sudo_capability_triggers(self) -> None:
        hcl = 'path "auth/kubernetes/config" {\n  capabilities = ["create", "update", "sudo"]\n}\n'
        self.assertIn("VKMS-002", _rule_ids(audit_vault_kms_content(hcl)))

    def test_vkms_002_no_sudo_passes(self) -> None:
        hcl = 'path "kv/data/prod/billing/*" {\n  capabilities = ["read", "list"]\n}\n'
        self.assertNotIn("VKMS-002", _rule_ids(audit_vault_kms_content(hcl)))

    # VKMS-003
    def test_vkms_003_hardcoded_hvs_token_triggers(self) -> None:
        hcl = 'provider "vault" {\n  token = "' + 'hvs.' + 'CAESIJ9ExampleToken1234567890"\n}\n'
        self.assertIn("VKMS-003", _rule_ids(audit_vault_kms_content(hcl)))

    def test_vkms_003_root_policy_assignment_triggers(self) -> None:
        hcl = 'resource "vault_kubernetes_auth_backend_role" "bad" {\n  token_policies = ["root"]\n}\n'
        self.assertIn("VKMS-003", _rule_ids(audit_vault_kms_content(hcl)))

    def test_vkms_003_scoped_policy_passes(self) -> None:
        hcl = 'resource "vault_kubernetes_auth_backend_role" "good" {\n  token_policies = ["checkout-read"]\n}\n'
        self.assertNotIn("VKMS-003", _rule_ids(audit_vault_kms_content(hcl)))

    # VKMS-004
    def test_vkms_004_unlimited_secret_id_uses_triggers(self) -> None:
        hcl = 'resource "vault_approle_auth_backend_role" "app" {\n  secret_id_num_uses = 0\n}\n'
        self.assertIn("VKMS-004", _rule_ids(audit_vault_kms_content(hcl)))

    def test_vkms_004_wildcard_cidr_triggers(self) -> None:
        hcl = 'resource "vault_approle_auth_backend_role" "app" {\n  secret_id_bound_cidrs = ["0.0.0.0/0"]\n}\n'
        self.assertIn("VKMS-004", _rule_ids(audit_vault_kms_content(hcl)))

    def test_vkms_004_hardened_approle_passes(self) -> None:
        hcl = """
resource "vault_approle_auth_backend_role" "app" {
  bind_secret_id        = true
  secret_id_num_uses    = 1
  secret_id_bound_cidrs = ["10.24.0.0/16"]
}
"""
        self.assertNotIn("VKMS-004", _rule_ids(audit_vault_kms_content(hcl)))

    # VKMS-005
    def test_vkms_005_wildcard_k8s_sa_triggers(self) -> None:
        hcl = 'bound_service_account_names = ["*"]\nbound_service_account_namespaces = ["payments"]\n'
        self.assertIn("VKMS-005", _rule_ids(audit_vault_kms_content(hcl)))

    def test_vkms_005_wildcard_k8s_ns_triggers(self) -> None:
        hcl = 'bound_service_account_names = ["checkout"]\nbound_service_account_namespaces = ["*"]\n'
        self.assertIn("VKMS-005", _rule_ids(audit_vault_kms_content(hcl)))

    def test_vkms_005_pinned_k8s_auth_passes(self) -> None:
        hcl = 'bound_service_account_names = ["checkout-api"]\nbound_service_account_namespaces = ["payments-prod"]\n'
        self.assertNotIn("VKMS-005", _rule_ids(audit_vault_kms_content(hcl)))

    # VKMS-006
    def test_vkms_006_jwt_role_missing_audiences_triggers(self) -> None:
        hcl = """
resource "vault_jwt_auth_backend_role" "spiffe" {
  backend   = "jwt"
  role_name = "checkout"
  user_claim = "sub"
}
"""
        self.assertIn("VKMS-006", _rule_ids(audit_vault_kms_content(hcl)))

    def test_vkms_006_jwt_role_wildcard_subject_triggers(self) -> None:
        hcl = 'bound_audiences = ["vault.prod"]\nbound_subject = "*"\n'
        self.assertIn("VKMS-006", _rule_ids(audit_vault_kms_content(hcl)))

    def test_vkms_006_jwt_role_pinned_passes(self) -> None:
        hcl = """
resource "vault_jwt_auth_backend_role" "spiffe" {
  backend         = "jwt"
  role_name       = "checkout"
  bound_audiences = ["https://vault.prod.acme.internal"]
  bound_subject   = "spiffe://prod.acme.mesh/ns/payments/sa/checkout"
}
"""
        self.assertNotIn("VKMS-006", _rule_ids(audit_vault_kms_content(hcl)))

    # VKMS-007
    def test_vkms_007_excessive_token_max_ttl_triggers(self) -> None:
        hcl = 'token_ttl = "1h"\ntoken_max_ttl = "720h"\n'
        self.assertIn("VKMS-007", _rule_ids(audit_vault_kms_content(hcl)))

    def test_vkms_007_excessive_lease_seconds_triggers(self) -> None:
        hcl = "max_lease_ttl = 172800\n"
        self.assertIn("VKMS-007", _rule_ids(audit_vault_kms_content(hcl)))

    def test_vkms_007_short_ttl_passes(self) -> None:
        hcl = 'token_ttl = "30m"\ntoken_max_ttl = "12h"\n'
        self.assertNotIn("VKMS-007", _rule_ids(audit_vault_kms_content(hcl)))

    # VKMS-008
    def test_vkms_008_transit_exportable_triggers(self) -> None:
        hcl = 'resource "vault_transit_secret_backend_key" "pii" {\n  exportable = true\n}\n'
        self.assertIn("VKMS-008", _rule_ids(audit_vault_kms_content(hcl)))

    def test_vkms_008_transit_plaintext_backup_triggers(self) -> None:
        hcl = 'resource "vault_transit_secret_backend_key" "pii" {\n  allow_plaintext_backup = true\n}\n'
        self.assertIn("VKMS-008", _rule_ids(audit_vault_kms_content(hcl)))

    def test_vkms_008_transit_non_exportable_passes(self) -> None:
        hcl = """
resource "vault_transit_secret_backend_key" "pii" {
  type                   = "aes256-gcm96"
  exportable             = false
  allow_plaintext_backup = false
}
"""
        self.assertNotIn("VKMS-008", _rule_ids(audit_vault_kms_content(hcl)))

    # VKMS-009
    def test_vkms_009_transit_aes128_triggers(self) -> None:
        hcl = 'resource "vault_transit_secret_backend_key" "legacy" {\n  type = "aes128-gcm96"\n}\n'
        self.assertIn("VKMS-009", _rule_ids(audit_vault_kms_content(hcl)))

    def test_vkms_009_transit_zero_auto_rotate_triggers(self) -> None:
        hcl = 'resource "vault_transit_secret_backend_key" "k" {\n  auto_rotate_period = 0\n}\n'
        self.assertIn("VKMS-009", _rule_ids(audit_vault_kms_content(hcl)))

    def test_vkms_009_transit_aes256_rotated_passes(self) -> None:
        hcl = 'type = "aes256-gcm96"\nauto_rotate_period = 2592000\n'
        self.assertNotIn("VKMS-009", _rule_ids(audit_vault_kms_content(hcl)))

    # VKMS-010
    def test_vkms_010_tls_disable_1_triggers(self) -> None:
        hcl = 'listener "tcp" {\n  address = "0.0.0.0:8200"\n  tls_disable = 1\n}\n'
        self.assertIn("VKMS-010", _rule_ids(audit_vault_kms_content(hcl)))

    def test_vkms_010_audit_disabled_triggers(self) -> None:
        hcl = "audit_enabled = false\n"
        self.assertIn("VKMS-010", _rule_ids(audit_vault_kms_content(hcl)))

    def test_vkms_010_tls_enabled_passes(self) -> None:
        hcl = 'listener "tcp" {\n  tls_disable = false\n  tls_min_version = "tls13"\n}\n'
        self.assertNotIn("VKMS-010", _rule_ids(audit_vault_kms_content(hcl)))

    # VKMS-011
    def test_vkms_011_aws_kms_rotation_false_triggers(self) -> None:
        tf = 'resource "aws_kms_key" "unseal" {\n  enable_key_rotation = false\n  deletion_window_in_days = 30\n}\n'
        self.assertIn("VKMS-011", _rule_ids(audit_vault_kms_content(tf)))

    def test_vkms_011_aws_kms_rotation_omitted_triggers(self) -> None:
        tf = 'resource "aws_kms_key" "unseal" {\n  description = "vault unseal"\n  deletion_window_in_days = 30\n}\n'
        self.assertIn("VKMS-011", _rule_ids(audit_vault_kms_content(tf)))

    def test_vkms_011_aws_kms_rotation_true_passes(self) -> None:
        tf = 'resource "aws_kms_key" "unseal" {\n  enable_key_rotation = true\n  deletion_window_in_days = 30\n}\n'
        self.assertNotIn("VKMS-011", _rule_ids(audit_vault_kms_content(tf)))

    # VKMS-012
    def test_vkms_012_kms_policy_wildcard_principal_triggers(self) -> None:
        policy = '{"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "kms:*", "Resource": "*"}]}'
        self.assertIn("VKMS-012", _rule_ids(audit_vault_kms_content(policy)))

    def test_vkms_012_kms_policy_aws_star_triggers(self) -> None:
        policy = '{"Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "kms:Decrypt"}]}'
        self.assertIn("VKMS-012", _rule_ids(audit_vault_kms_content(policy)))

    def test_vkms_012_kms_policy_pinned_arn_passes(self) -> None:
        policy = '{"Statement": [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::123456789012:role/vault-unseal"}, "Action": "kms:Decrypt"}]}'
        self.assertNotIn("VKMS-012", _rule_ids(audit_vault_kms_content(policy)))

    # VKMS-013
    def test_vkms_013_short_deletion_window_triggers(self) -> None:
        tf = 'resource "aws_kms_key" "k" {\n  enable_key_rotation = true\n  deletion_window_in_days = 7\n}\n'
        self.assertIn("VKMS-013", _rule_ids(audit_vault_kms_content(tf)))

    def test_vkms_013_30d_deletion_window_passes(self) -> None:
        tf = 'resource "aws_kms_key" "k" {\n  enable_key_rotation = true\n  deletion_window_in_days = 30\n}\n'
        self.assertNotIn("VKMS-013", _rule_ids(audit_vault_kms_content(tf)))

    # VKMS-014
    def test_vkms_014_gcp_kms_missing_rotation_triggers(self) -> None:
        tf = 'resource "google_kms_crypto_key" "unseal" {\n  name = "vault-key"\n  version_template {\n    protection_level = "HSM"\n  }\n}\n'
        self.assertIn("VKMS-014", _rule_ids(audit_vault_kms_content(tf)))

    def test_vkms_014_gcp_kms_software_protection_triggers(self) -> None:
        tf = 'resource "google_kms_crypto_key" "unseal" {\n  rotation_period = "7776000s"\n  version_template {\n    protection_level = "SOFTWARE"\n  }\n}\n'
        self.assertIn("VKMS-014", _rule_ids(audit_vault_kms_content(tf)))

    def test_vkms_014_gcp_kms_public_iam_triggers(self) -> None:
        tf = 'resource "google_kms_crypto_key_iam_member" "bad" {\n  member = "allUsers"\n}\n'
        self.assertIn("VKMS-014", _rule_ids(audit_vault_kms_content(tf)))

    def test_vkms_014_gcp_kms_hsm_90d_passes(self) -> None:
        tf = 'resource "google_kms_crypto_key" "unseal" {\n  rotation_period = "7776000s"\n  version_template {\n    protection_level = "HSM"\n  }\n}\n'
        self.assertNotIn("VKMS-014", _rule_ids(audit_vault_kms_content(tf)))

    # VKMS-015
    def test_vkms_015_azure_kv_no_purge_protection_triggers(self) -> None:
        tf = 'resource "azurerm_key_vault" "kv" {\n  purge_protection_enabled = false\n}\n'
        self.assertIn("VKMS-015", _rule_ids(audit_vault_kms_content(tf)))

    def test_vkms_015_azure_kv_short_soft_delete_triggers(self) -> None:
        tf = 'resource "azurerm_key_vault" "kv" {\n  purge_protection_enabled = true\n  soft_delete_retention_days = 7\n}\n'
        self.assertIn("VKMS-015", _rule_ids(audit_vault_kms_content(tf)))

    def test_vkms_015_azure_kv_hardened_passes(self) -> None:
        tf = """
resource "azurerm_key_vault" "kv" {
  purge_protection_enabled   = true
  enable_rbac_authorization  = true
  soft_delete_retention_days = 90
  network_acls {
    default_action = "Deny"
  }
}
"""
        self.assertNotIn("VKMS-015", _rule_ids(audit_vault_kms_content(tf)))

    # VKMS-016
    def test_vkms_016_seal_static_aws_keys_triggers(self) -> None:
        hcl = 'seal "awskms" {\n  region = "us-east-1"\n  access_key = "STATICKEYVALUE"\n  secret_key = "STATICSECRETVAL"\n}\n'
        self.assertIn("VKMS-016", _rule_ids(audit_vault_kms_content(hcl)))

    def test_vkms_016_seal_irsa_no_static_keys_passes(self) -> None:
        hcl = 'seal "awskms" {\n  region     = "us-east-1"\n  kms_key_id = "arn:aws:kms:us-east-1:123456789012:key/abc"\n}\n'
        self.assertNotIn("VKMS-016", _rule_ids(audit_vault_kms_content(hcl)))

    # VKMS-017
    def test_vkms_017_secretstore_static_token_triggers(self) -> None:
        yaml_text = "kind: SecretStore\nspec:\n  provider:\n    vault:\n      auth:\n        tokenSecretRef:\n          name: static-vault-tok\n"
        self.assertIn("VKMS-017", _rule_ids(audit_vault_kms_content(yaml_text)))

    def test_vkms_017_secretstore_k8s_auth_passes(self) -> None:
        yaml_text = "kind: SecretStore\nspec:\n  provider:\n    vault:\n      auth:\n        kubernetes:\n          mountPath: kubernetes\n          role: checkout\n"
        self.assertNotIn("VKMS-017", _rule_ids(audit_vault_kms_content(yaml_text)))

    # VKMS-018
    def test_vkms_018_externalsecret_zero_refresh_triggers(self) -> None:
        yaml_text = 'kind: ExternalSecret\nspec:\n  refreshInterval: "0"\n'
        self.assertIn("VKMS-018", _rule_ids(audit_vault_kms_content(yaml_text)))

    def test_vkms_018_externalsecret_plaintext_fallback_triggers(self) -> None:
        yaml_text = "kind: ExternalSecret\nspec:\n  refreshInterval: 15m\n  fallbackPlaintext: true\n"
        self.assertIn("VKMS-018", _rule_ids(audit_vault_kms_content(yaml_text)))

    def test_vkms_018_externalsecret_15m_refresh_passes(self) -> None:
        yaml_text = "kind: ExternalSecret\nspec:\n  refreshInterval: 15m\n  target:\n    name: app-creds\n"
        self.assertNotIn("VKMS-018", _rule_ids(audit_vault_kms_content(yaml_text)))

    # VKMS-019
    def test_vkms_019_aws_access_key_triggers(self) -> None:
        text = 'aws_access_key_id = "' + 'AKIA' + 'IOSFODNN7EXAMPLE"\n'
        self.assertIn("VKMS-019", _rule_ids(audit_vault_kms_content(text)))

    def test_vkms_019_pem_private_key_triggers(self) -> None:
        text = "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA...\n"
        self.assertIn("VKMS-019", _rule_ids(audit_vault_kms_content(text)))

    def test_vkms_019_hardcoded_db_password_triggers(self) -> None:
        text = 'db_password: "SuperSecretProdPassword123!"\n'
        self.assertIn("VKMS-019", _rule_ids(audit_vault_kms_content(text)))

    def test_vkms_019_vault_reference_passes(self) -> None:
        text = 'db_password: "ref+vault://kv/prod/db#password"\n'
        self.assertNotIn("VKMS-019", _rule_ids(audit_vault_kms_content(text)))

    # VKMS-020
    def test_vkms_020_etcd_identity_first_triggers(self) -> None:
        yaml_text = """
apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources: [secrets]
    providers:
      - identity: {}
      - kms:
          apiVersion: v2
          name: aws-kms
"""
        self.assertIn("VKMS-020", _rule_ids(audit_vault_kms_content(yaml_text)))

    def test_vkms_020_etcd_aescbc_triggers(self) -> None:
        yaml_text = """
kind: EncryptionConfiguration
resources:
  - resources: [secrets]
    providers:
      - aescbc:
          keys: []
      - identity: {}
"""
        self.assertIn("VKMS-020", _rule_ids(audit_vault_kms_content(yaml_text)))

    def test_vkms_020_etcd_kms_v2_first_passes(self) -> None:
        yaml_text = """
kind: EncryptionConfiguration
resources:
  - resources: [secrets]
    providers:
      - kms:
          apiVersion: v2
          name: vault-kms-v2
      - identity: {}
"""
        self.assertNotIn("VKMS-020", _rule_ids(audit_vault_kms_content(yaml_text)))


class TestCrossLayerAttackChains(unittest.TestCase):
    """Verify deterministic correlation for SMVK-X01 through SMVK-X05."""

    def test_smvk_x01_triggers_on_mesh_downgrade_plus_wildcard_k8s_auth(self) -> None:
        findings = audit_bundle_texts(
            [
                ("mesh.yaml", "kind: PeerAuthentication\nspec:\n  mtls:\n    mode: PERMISSIVE\n"),
                ("vault.tf", 'bound_service_account_names = ["*"]\n'),
            ]
        )
        self.assertIn("SMVK-X01", _rule_ids(findings))

    def test_smvk_x01_does_not_trigger_mesh_only(self) -> None:
        findings = audit_bundle_texts(
            [("mesh.yaml", "kind: PeerAuthentication\nspec:\n  mtls:\n    mode: PERMISSIVE\n")]
        )
        self.assertNotIn("SMVK-X01", _rule_ids(findings))

    def test_smvk_x01_does_not_trigger_vault_only(self) -> None:
        findings = audit_bundle_texts([("vault.tf", 'bound_service_account_names = ["*"]\n')])
        self.assertNotIn("SMVK-X01", _rule_ids(findings))

    def test_smvk_x02_triggers_on_allow_any_plus_hardcoded_secret(self) -> None:
        findings = audit_bundle_texts(
            [
                ("mesh.yaml", "outboundTrafficPolicy:\n  mode: ALLOW_ANY\n"),
                ("app.yaml", 'db_password: "ProdHardcodedValue99"\n'),
            ]
        )
        self.assertIn("SMVK-X02", _rule_ids(findings))

    def test_smvk_x02_does_not_trigger_single_side(self) -> None:
        findings = audit_bundle_texts([("mesh.yaml", "outboundTrafficPolicy:\n  mode: ALLOW_ANY\n")])
        self.assertNotIn("SMVK-X02", _rule_ids(findings))

    def test_smvk_x03_triggers_on_selfsigned_ca_plus_wildcard_kms_policy(self) -> None:
        findings = audit_bundle_texts(
            [
                ("issuer.yaml", "kind: ClusterIssuer\nspec:\n  selfSigned: {}\n"),
                ("kms.json", '{"Principal": "*", "Action": "kms:*"}'),
            ]
        )
        self.assertIn("SMVK-X03", _rule_ids(findings))

    def test_smvk_x03_triggers_on_svid_ttl_plus_exportable_transit(self) -> None:
        findings = audit_bundle_texts(
            [
                ("spire.conf", 'default_x509_svid_ttl = "168h"\n'),
                ("transit.tf", "exportable = true\n"),
            ]
        )
        self.assertIn("SMVK-X03", _rule_ids(findings))

    def test_smvk_x03_does_not_trigger_without_kms_issue(self) -> None:
        findings = audit_bundle_texts([("issuer.yaml", "kind: ClusterIssuer\nspec:\n  selfSigned: {}\n")])
        self.assertNotIn("SMVK-X03", _rule_ids(findings))

    def test_smvk_x04_triggers_on_wildcard_authz_plus_vault_sudo(self) -> None:
        findings = audit_bundle_texts(
            [
                ("authz.yaml", 'kind: AuthorizationPolicy\nspec:\n  rules:\n    - from:\n        - source:\n            principals: ["*"]\n'),
                ("policy.hcl", 'path "sys/auth" {\n  capabilities = ["sudo", "update"]\n}\n'),
            ]
        )
        self.assertIn("SMVK-X04", _rule_ids(findings))

    def test_smvk_x04_triggers_on_wildcard_methods_plus_root_policy(self) -> None:
        findings = audit_bundle_texts(
            [
                ("authz.yaml", 'kind: AuthorizationPolicy\nspec:\n  rules:\n    - to:\n        - operation:\n            methods: ["*"]\n'),
                ("role.tf", 'token_policies = ["root"]\n'),
            ]
        )
        self.assertIn("SMVK-X04", _rule_ids(findings))

    def test_smvk_x04_does_not_trigger_vault_only(self) -> None:
        findings = audit_bundle_texts([("policy.hcl", 'path "*" {\n  capabilities = ["sudo"]\n}\n')])
        self.assertNotIn("SMVK-X04", _rule_ids(findings))

    def test_smvk_x05_triggers_on_tlsv1_0_plus_vault_tls_disable(self) -> None:
        findings = audit_bundle_texts(
            [
                ("gw.yaml", "minProtocolVersion: TLSV1_0\n"),
                ("vault.hcl", "tls_disable = 1\n"),
            ]
        )
        self.assertIn("SMVK-X05", _rule_ids(findings))

    def test_smvk_x05_triggers_on_weak_cipher_plus_long_vault_ttl(self) -> None:
        findings = audit_bundle_texts(
            [
                ("envoy.yaml", "cipherSuites:\n  - ECDHE-RSA-RC4-SHA\n"),
                ("vault.tf", 'token_max_ttl = "720h"\n'),
            ]
        )
        self.assertIn("SMVK-X05", _rule_ids(findings))

    def test_smvk_x05_does_not_trigger_mesh_only(self) -> None:
        findings = audit_bundle_texts([("gw.yaml", "minProtocolVersion: TLSV1_0\n")])
        self.assertNotIn("SMVK-X05", _rule_ids(findings))

    def test_all_five_chains_trigger_in_compound_insecure_bundle(self) -> None:
        findings = audit_bundle_texts(
            [
                (
                    "mesh.yaml",
                    """
kind: PeerAuthentication
spec:
  mtls:
    mode: PERMISSIVE
---
kind: AuthorizationPolicy
spec:
  rules:
    - from:
        - source:
            principals: ["*"]
---
meshConfig:
  outboundTrafficPolicy:
    mode: ALLOW_ANY
  trustDomain: cluster.local
  defaultConfig:
    minProtocolVersion: TLSV1_0
""",
                ),
                (
                    "vault_kms.hcl",
                    """
path "*" {
  capabilities = ["sudo"]
}
bound_service_account_names = ["*"]
db_password = "HardcodedSecretValue99"
enable_key_rotation = false
tls_disable = 1
""",
                ),
            ]
        )
        ids = _rule_ids(findings)
        for chain in ("SMVK-X01", "SMVK-X02", "SMVK-X03", "SMVK-X04", "SMVK-X05"):
            self.assertIn(chain, ids)

    def test_correlate_empty_findings_returns_empty(self) -> None:
        self.assertEqual(correlate_cross_layer_findings([]), [])


class TestEdgeCasesAndParsing(unittest.TestCase):
    """Boundary inputs, malformed YAML/HCL, comments, durations, and determinism."""

    def test_empty_and_whitespace_inputs_return_empty(self) -> None:
        self.assertEqual(audit_mesh_content(""), [])
        self.assertEqual(audit_mesh_content("   \n\t\n  "), [])
        self.assertEqual(audit_vault_kms_content(""), [])
        self.assertEqual(audit_vault_kms_content("\n\n"), [])

    def test_commented_out_violations_are_ignored(self) -> None:
        yaml_text = """
kind: PeerAuthentication
spec:
  mtls:
    # mode: PERMISSIVE
    mode: STRICT
"""
        self.assertEqual(audit_mesh_content(yaml_text), [])

    def test_commented_out_vault_sudo_ignored(self) -> None:
        hcl = '# capabilities = ["sudo"]\npath "kv/data/prod/app" {\n  capabilities = ["read"]\n}\n'
        self.assertEqual(audit_vault_kms_content(hcl), [])

    def test_malformed_binary_like_garbage_does_not_crash(self) -> None:
        garbage = "\x00\x01\xff{{{{[[[[\n::::---\n\"unclosed string"
        self.assertIsInstance(audit_mesh_content(garbage), list)
        self.assertIsInstance(audit_vault_kms_content(garbage), list)

    def test_multidoc_yaml_preserves_exact_line_numbers(self) -> None:
        yaml_text = (
            "kind: ConfigMap\n"
            "metadata:\n"
            "  name: safe\n"
            "---\n"
            "kind: PeerAuthentication\n"
            "spec:\n"
            "  mtls:\n"
            "    mode: PERMISSIVE\n"
        )
        findings = audit_mesh_content(yaml_text)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].line, 8)

    def test_duration_parser_hours_days_minutes_seconds(self) -> None:
        self.assertAlmostEqual(_parse_duration_to_hours("24h") or 0.0, 24.0)
        self.assertAlmostEqual(_parse_duration_to_hours("7d") or 0.0, 168.0)
        self.assertAlmostEqual(_parse_duration_to_hours("1440m") or 0.0, 24.0)
        self.assertAlmostEqual(_parse_duration_to_hours("86400s") or 0.0, 24.0)
        self.assertAlmostEqual(_parse_duration_to_hours("3600") or 0.0, 1.0)
        self.assertIsNone(_parse_duration_to_hours("invalid"))

    def test_duration_boundary_exactly_24h_passes_svid_and_vault_ttl(self) -> None:
        self.assertNotIn("SMMTLS-009", _rule_ids(audit_mesh_content('default_x509_svid_ttl = "24h"\n')))
        self.assertNotIn("VKMS-007", _rule_ids(audit_vault_kms_content('token_max_ttl = "24h"\n')))

    def test_duration_boundary_25h_triggers_svid_and_vault_ttl(self) -> None:
        self.assertIn("SMMTLS-009", _rule_ids(audit_mesh_content('default_x509_svid_ttl = "25h"\n')))
        self.assertIn("VKMS-007", _rule_ids(audit_vault_kms_content('token_max_ttl = "25h"\n')))

    def test_aws_deletion_window_boundary_14_passes_13_fails(self) -> None:
        tf_ok = 'resource "aws_kms_key" "k" {\n  enable_key_rotation = true\n  deletion_window_in_days = 14\n}\n'
        tf_bad = 'resource "aws_kms_key" "k" {\n  enable_key_rotation = true\n  deletion_window_in_days = 13\n}\n'
        self.assertNotIn("VKMS-013", _rule_ids(audit_vault_kms_content(tf_ok)))
        self.assertIn("VKMS-013", _rule_ids(audit_vault_kms_content(tf_bad)))

    def test_cert_duration_boundary_2160h_passes_2161h_fails(self) -> None:
        ok = "kind: Certificate\nspec:\n  duration: 2160h\n"
        bad = "kind: Certificate\nspec:\n  duration: 2161h\n"
        self.assertNotIn("SMMTLS-019", _rule_ids(audit_mesh_content(ok)))
        self.assertIn("SMMTLS-019", _rule_ids(audit_mesh_content(bad)))

    def test_ca_certificate_exempt_from_90d_leaf_limit(self) -> None:
        ca_cert = "kind: Certificate\nspec:\n  isCA: true\n  duration: 8760h\n"
        self.assertNotIn("SMMTLS-019", _rule_ids(audit_mesh_content(ca_cert)))

    def test_deterministic_sorting_critical_before_medium(self) -> None:
        yaml_text = """
kind: Certificate
spec:
  privateKey:
    rotationPolicy: Never
---
kind: PeerAuthentication
spec:
  mtls:
    mode: DISABLE
"""
        findings = audit_mesh_content(yaml_text)
        self.assertEqual(findings[0].severity, "CRITICAL")
        self.assertEqual(findings[1].severity, "MEDIUM")

    def test_finding_to_dict_serializable(self) -> None:
        findings = audit_mesh_content("kind: PeerAuthentication\nspec:\n  mtls:\n    mode: DISABLE\n")
        payload = json.dumps([f.to_dict() for f in findings])
        parsed = json.loads(payload)
        self.assertEqual(parsed[0]["rule_id"], "SMMTLS-001")

    def test_hardened_production_stack_zero_findings(self) -> None:
        findings = audit_bundle_texts(
            [
                (
                    "prod_mesh.yaml",
                    """
apiVersion: security.istio.io/v1beta1
kind: PeerAuthentication
metadata:
  name: default
spec:
  mtls:
    mode: STRICT
---
kind: DestinationRule
spec:
  trafficPolicy:
    tls:
      mode: ISTIO_MUTUAL
---
kind: AuthorizationPolicy
spec:
  action: ALLOW
  rules:
    - from:
        - source:
            principals: ["prod.acme.mesh/ns/payments/sa/checkout"]
      to:
        - operation:
            methods: ["POST"]
            paths: ["/v1/charge"]
---
meshConfig:
  trustDomain: prod.acme.mesh
  outboundTrafficPolicy:
    mode: REGISTRY_ONLY
""",
                ),
                (
                    "prod_vault_kms.hcl",
                    """
path "kv/data/prod/payments/checkout" {
  capabilities = ["read"]
}
listener "tcp" {
  tls_disable = false
  tls_min_version = "tls13"
}
resource "aws_kms_key" "unseal" {
  enable_key_rotation     = true
  deletion_window_in_days = 30
}
""",
                ),
            ]
        )
        self.assertEqual(findings, [])


class TestSARIFAndMarkdownReporting(unittest.TestCase):
    """OASIS SARIF 2.1.0 schema compliance and Markdown report validation."""

    def setUp(self) -> None:
        self.sample_findings = audit_bundle_texts(
            [
                ("deploy/mesh.yaml", "kind: PeerAuthentication\nspec:\n  mtls:\n    mode: PERMISSIVE\n"),
                ("deploy/vault.tf", 'bound_service_account_names = ["*"]\n'),
            ]
        )

    def test_sarif_top_level_schema_and_version(self) -> None:
        sarif = build_sarif_report(self.sample_findings)
        self.assertEqual(sarif["$schema"], SARIF_SCHEMA)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"]), 1)

    def test_sarif_driver_rules_match_results(self) -> None:
        sarif = build_sarif_report(self.sample_findings)
        run = sarif["runs"][0]
        driver_rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
        result_rule_ids = {res["ruleId"] for res in run["results"]}
        self.assertEqual(driver_rule_ids, result_rule_ids)
        self.assertIn("SMVK-X01", result_rule_ids)

    def test_sarif_result_locations_and_fingerprints_valid(self) -> None:
        sarif = build_sarif_report(self.sample_findings)
        for res in sarif["runs"][0]["results"]:
            loc = res["locations"][0]["physicalLocation"]
            self.assertTrue(loc["artifactLocation"]["uri"])
            self.assertGreaterEqual(loc["region"]["startLine"], 1)
            fp = res["partialFingerprints"]["primaryLocationLineHash"]
            self.assertEqual(len(fp), 32)

    def test_sarif_security_severity_property_numeric(self) -> None:
        sarif = build_sarif_report(self.sample_findings)
        for rule in sarif["runs"][0]["tool"]["driver"]["rules"]:
            score = float(rule["properties"]["security-severity"])
            self.assertGreater(score, 0.0)
            self.assertLessEqual(score, 10.0)

    def test_sarif_empty_findings_valid_document(self) -> None:
        sarif = build_sarif_report([])
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["runs"][0]["results"], [])
        self.assertEqual(sarif["runs"][0]["tool"]["driver"]["rules"], [])

    def test_sarif_fingerprint_deterministic_across_runs(self) -> None:
        sarif1 = build_sarif_report(self.sample_findings)
        sarif2 = build_sarif_report(self.sample_findings)
        self.assertEqual(sarif1, sarif2)

    def test_markdown_report_contains_severity_and_chains(self) -> None:
        md = build_markdown_report(self.sample_findings, files_scanned=2)
        self.assertIn("# Service Mesh mTLS & Vault/KMS Security Audit Report", md)
        self.assertIn("## Cross-Layer Attack Chains", md)
        self.assertIn("SMVK-X01", md)
        self.assertIn("| CRITICAL |", md)

    def test_markdown_report_clean_message_when_zero_findings(self) -> None:
        md = build_markdown_report([], files_scanned=3)
        self.assertIn("passed with zero findings", md)


class TestCLIIntegrationAndFileDiscovery(unittest.TestCase):
    """End-to-end filesystem discovery, CLI flags, artifacts, and exit codes."""

    def test_should_fail_gate_thresholds(self) -> None:
        crit = audit_mesh_content("kind: PeerAuthentication\nspec:\n  mtls:\n    mode: DISABLE\n")
        med = audit_mesh_content("kind: Certificate\nspec:\n  privateKey:\n    rotationPolicy: Never\n")
        self.assertTrue(should_fail_gate(crit, "critical"))
        self.assertFalse(should_fail_gate(med, "high"))
        self.assertTrue(should_fail_gate(med, "medium"))
        self.assertFalse(should_fail_gate(crit, "none"))

    def test_cli_list_rules_outputs_45_lines(self) -> None:
        buf = io.StringIO()
        with patch("sys.stdout", buf):
            rc = cli_main(["--list-rules"])
        self.assertEqual(rc, 0)
        lines = [ln for ln in buf.getvalue().splitlines() if ln.strip()]
        self.assertEqual(len(lines), 45)

    def test_cli_missing_target_returns_exit_2(self) -> None:
        err = io.StringIO()
        with patch("sys.stderr", err):
            rc = cli_main(["/nonexistent/path/to/nothing.yaml"])
        self.assertEqual(rc, 2)

    def test_cli_no_args_returns_exit_2(self) -> None:
        err = io.StringIO()
        with patch("sys.stderr", err):
            rc = cli_main([])
        self.assertEqual(rc, 2)

    def test_cli_e2e_insecure_directory_blocks_and_writes_reports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "mesh.yaml").write_text(
                "kind: PeerAuthentication\nspec:\n  mtls:\n    mode: PERMISSIVE\n",
                encoding="utf-8",
            )
            (root / "vault.hcl").write_text(
                'path "*" {\n  capabilities = ["sudo"]\n}\nbound_service_account_names = ["*"]\n',
                encoding="utf-8",
            )
            sarif_out = root / "out" / "audit.sarif"
            md_out = root / "out" / "audit.md"
            json_out = root / "out" / "audit.json"
            buf = io.StringIO()
            with patch("sys.stdout", buf):
                rc = cli_main(
                    [
                        str(root),
                        "--fail-on",
                        "high",
                        "--sarif-out",
                        str(sarif_out),
                        "--md-out",
                        str(md_out),
                        "--json-out",
                        str(json_out),
                    ]
                )
            self.assertEqual(rc, 1)
            self.assertTrue(sarif_out.exists())
            self.assertTrue(md_out.exists())
            self.assertTrue(json_out.exists())
            sarif_data = json.loads(sarif_out.read_text(encoding="utf-8"))
            self.assertEqual(sarif_data["version"], "2.1.0")
            self.assertGreaterEqual(len(sarif_data["runs"][0]["results"]), 4)

    def test_cli_e2e_clean_directory_returns_exit_0(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "clean.yaml").write_text(
                "kind: PeerAuthentication\nspec:\n  mtls:\n    mode: STRICT\n",
                encoding="utf-8",
            )
            buf = io.StringIO()
            with patch("sys.stdout", buf):
                rc = cli_main([str(root), "--fail-on", "low"])
            self.assertEqual(rc, 0)
            self.assertIn("Findings: 0", buf.getvalue())

    def test_cli_fail_on_none_returns_0_even_with_critical(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "bad.yaml"
            f.write_text("kind: PeerAuthentication\nspec:\n  mtls:\n    mode: DISABLE\n", encoding="utf-8")
            buf = io.StringIO()
            with patch("sys.stdout", buf):
                rc = cli_main([str(f), "--fail-on", "none"])
            self.assertEqual(rc, 0)

    def test_cli_format_sarif_stdout_valid_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "bad.hcl"
            f.write_text('path "*" {\n  capabilities = ["read"]\n}\n', encoding="utf-8")
            buf = io.StringIO()
            with patch("sys.stdout", buf):
                rc = cli_main([str(f), "--format", "sarif", "--fail-on", "none"])
            self.assertEqual(rc, 0)
            parsed = json.loads(buf.getvalue())
            self.assertEqual(parsed["version"], "2.1.0")

    def test_cli_format_json_stdout_valid_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "bad.hcl"
            f.write_text('tls_disable = 1\n', encoding="utf-8")
            buf = io.StringIO()
            with patch("sys.stdout", buf):
                rc = cli_main([str(f), "--format", "json", "--fail-on", "none"])
            self.assertEqual(rc, 0)
            parsed = json.loads(buf.getvalue())
            self.assertEqual(parsed[0]["rule_id"], "VKMS-010")

    def test_cli_format_markdown_stdout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "bad.yaml"
            f.write_text("kind: Gateway\nspec:\n  servers:\n    - port:\n        protocol: HTTP\n", encoding="utf-8")
            buf = io.StringIO()
            with patch("sys.stdout", buf):
                rc = cli_main([str(f), "--format", "markdown", "--fail-on", "none"])
            self.assertEqual(rc, 0)
            self.assertIn("SMMTLS-013", buf.getvalue())

    def test_cli_no_mesh_and_no_vault_and_no_correlate_flags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "both.yaml").write_text(
                "kind: PeerAuthentication\nspec:\n  mtls:\n    mode: PERMISSIVE\n---\nbound_service_account_names = [\"*\"]\n",
                encoding="utf-8",
            )
            _, only_vault = audit_targets([root], enable_mesh=False, enable_vault=True)
            self.assertEqual(_rule_ids(only_vault), {"VKMS-005"})
            _, only_mesh = audit_targets([root], enable_mesh=True, enable_vault=False)
            self.assertEqual(_rule_ids(only_mesh), {"SMMTLS-001"})
            _, no_corr = audit_targets([root], enable_correlate=False)
            self.assertEqual(_rule_ids(no_corr), {"SMMTLS-001", "VKMS-005"})

    def test_file_discovery_ignores_git_and_pycache_and_unsupported_ext(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".git").mkdir()
            (root / ".git" / "config.yaml").write_text("mode: DISABLE\n", encoding="utf-8")
            (root / "__pycache__").mkdir()
            (root / "__pycache__" / "x.yaml").write_text("mode: DISABLE\n", encoding="utf-8")
            (root / "notes.png").write_text("binary", encoding="utf-8")
            (root / "valid.yaml").write_text("kind: PeerAuthentication\n", encoding="utf-8")
            (root / "vault.hcl").write_text("tls_disable = false\n", encoding="utf-8")
            found = discover_audit_files([root])
            names = {p.name for p in found}
            self.assertEqual(names, {"valid.yaml", "vault.hcl"})

    def test_direct_file_helpers_audit_mesh_and_vault(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            m = Path(tmp) / "m.yaml"
            v = Path(tmp) / "v.hcl"
            m.write_text("kind: PeerAuthentication\nspec:\n  mtls:\n    mode: DISABLE\n", encoding="utf-8")
            v.write_text('path "*" {\n  capabilities = ["read"]\n}\n', encoding="utf-8")
            self.assertIn("SMMTLS-001", _rule_ids(audit_mesh_file(m)))
            self.assertIn("SMMTLS-001", _rule_ids(audit_mesh_paths([m])))
            self.assertIn("VKMS-001", _rule_ids(audit_vault_kms_file(v)))
            self.assertIn("VKMS-001", _rule_ids(audit_vault_kms_paths([v])))


class TestAdditionalVariantCoverage(unittest.TestCase):
    """Additional granular regression cases across both planes to exceed 150 total tests."""

    def test_smmtls_001_lowercase_mode_permissive(self) -> None:
        self.assertIn("SMMTLS-001", _rule_ids(audit_mesh_content("kind: PeerAuthentication\nspec:\n  mtls:\n    mode: permissive\n")))

    def test_smmtls_002_quoted_disable(self) -> None:
        self.assertIn("SMMTLS-002", _rule_ids(audit_mesh_content('kind: DestinationRule\nspec:\n  trafficPolicy:\n    tls:\n      mode: "DISABLE"\n')))

    def test_smmtls_003_quoted_insecure_skip(self) -> None:
        self.assertIn("SMMTLS-003", _rule_ids(audit_mesh_content('insecureSkipVerify: "true"\n')))

    def test_smmtls_004_deny_empty_rule_does_not_trigger(self) -> None:
        yaml_text = "kind: AuthorizationPolicy\nspec:\n  action: DENY\n  rules:\n    - {}\n"
        self.assertNotIn("SMMTLS-004", _rule_ids(audit_mesh_content(yaml_text)))

    def test_smmtls_005_inline_star_path_triggers(self) -> None:
        yaml_text = 'kind: AuthorizationPolicy\nspec:\n  rules:\n    - to:\n        - operation:\n            paths: ["*"]\n'
        self.assertIn("SMMTLS-005", _rule_ids(audit_mesh_content(yaml_text)))

    def test_smmtls_006_sslv3_triggers(self) -> None:
        self.assertIn("SMMTLS-006", _rule_ids(audit_mesh_content("min_version: SSLv3\n")))

    def test_smmtls_007_3des_triggers(self) -> None:
        self.assertIn("SMMTLS-007", _rule_ids(audit_mesh_content("cipherSuites: [DES-CBC3-SHA, 3DES]\n")))

    def test_smmtls_008_spire_hcl_cluster_local_triggers(self) -> None:
        self.assertIn("SMMTLS-008", _rule_ids(audit_mesh_content('server {\n  trust_domain = "cluster.local"\n}\n')))

    def test_smmtls_009_ca_ttl_over_720h_triggers(self) -> None:
        self.assertIn("SMMTLS-009", _rule_ids(audit_mesh_content('server {\n  ca_ttl = "8760h"\n}\n')))

    def test_smmtls_009_ca_ttl_720h_passes(self) -> None:
        self.assertNotIn("SMMTLS-009", _rule_ids(audit_mesh_content('server {\n  ca_ttl = "720h"\n}\n')))

    def test_smmtls_010_skip_bundle_verification_triggers(self) -> None:
        self.assertIn("SMMTLS-010", _rule_ids(audit_mesh_content("skip_bundle_verification: true\n")))

    def test_smmtls_011_sidecar_same_namespace_passes(self) -> None:
        self.assertNotIn("SMMTLS-011", _rule_ids(audit_mesh_content("kind: Sidecar\nspec:\n  egress:\n    - hosts:\n        - \"./*\"\n")))

    def test_smmtls_012_mesh_internal_http_passes(self) -> None:
        yaml_text = "kind: ServiceEntry\nspec:\n  hosts:\n    - internal.corp\n  location: MESH_INTERNAL\n  ports:\n    - number: 80\n      protocol: HTTP\n"
        self.assertNotIn("SMMTLS-012", _rule_ids(audit_mesh_content(yaml_text)))

    def test_smmtls_013_gateway_https_443_passes(self) -> None:
        yaml_text = "kind: Gateway\nspec:\n  servers:\n    - port:\n        number: 443\n        protocol: HTTPS\n      tls:\n        mode: SIMPLE\n"
        self.assertNotIn("SMMTLS-013", _rule_ids(audit_mesh_content(yaml_text)))

    def test_smmtls_014_fail_open_camel_case_triggers(self) -> None:
        self.assertIn("SMMTLS-014", _rule_ids(audit_mesh_content("extAuthz:\n  failOpen: true\n")))

    def test_smmtls_015_linkerd_disable_tap_false_triggers(self) -> None:
        self.assertIn("SMMTLS-015", _rule_ids(audit_mesh_content("proxy:\n  disableTap: false\n")))

    def test_smmtls_016_cilium_inline_encryption_disabled_triggers(self) -> None:
        self.assertIn("SMMTLS-016", _rule_ids(audit_mesh_content("cilium:\n  encryption: { enabled: false }\n")))

    def test_smmtls_017_namespace_issuer_selfsigned_triggers(self) -> None:
        self.assertIn("SMMTLS-017", _rule_ids(audit_mesh_content("kind: Issuer\nspec:\n  selfSigned: {}\n")))

    def test_smmtls_018_ecdsa_192_triggers(self) -> None:
        self.assertIn("SMMTLS-018", _rule_ids(audit_mesh_content("kind: Certificate\nspec:\n  privateKey:\n    algorithm: ECDSA\n    size: 192\n")))

    def test_smmtls_018_rsa_3072_passes(self) -> None:
        self.assertNotIn("SMMTLS-018", _rule_ids(audit_mesh_content("kind: Certificate\nspec:\n  privateKey:\n    algorithm: RSA\n    size: 3072\n")))

    def test_smmtls_020_linkerd_inject_disabled_triggers(self) -> None:
        self.assertIn("SMMTLS-020", _rule_ids(audit_mesh_content("annotations:\n  linkerd.io/inject: disabled\n")))

    def test_vkms_001_secret_data_wildcard_triggers(self) -> None:
        self.assertIn("VKMS-001", _rule_ids(audit_vault_kms_content('path "secret/data/*" {\n  capabilities = ["read"]\n}\n')))

    def test_vkms_003_vault_token_env_triggers(self) -> None:
        self.assertIn("VKMS-003", _rule_ids(audit_vault_kms_content('VAULT_TOKEN="s.ExampleLegacyToken12345"\n')))

    def test_vkms_004_bind_secret_id_false_triggers(self) -> None:
        self.assertIn("VKMS-004", _rule_ids(audit_vault_kms_content("bind_secret_id = false\n")))

    def test_vkms_006_empty_bound_audiences_triggers(self) -> None:
        self.assertIn("VKMS-006", _rule_ids(audit_vault_kms_content("bound_audiences = []\n")))

    def test_vkms_007_secret_id_ttl_30d_triggers(self) -> None:
        self.assertIn("VKMS-007", _rule_ids(audit_vault_kms_content('secret_id_ttl = "30d"\n')))

    def test_vkms_010_tls_disable_true_triggers(self) -> None:
        self.assertIn("VKMS-010", _rule_ids(audit_vault_kms_content("tls_disable = true\n")))

    def test_vkms_012_kms_policy_with_condition_passes(self) -> None:
        policy = '{"Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "kms:Decrypt", "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-123456"}}}]}'
        self.assertNotIn("VKMS-012", _rule_ids(audit_vault_kms_content(policy)))

    def test_vkms_014_gcp_kms_over_90d_rotation_triggers(self) -> None:
        tf = 'resource "google_kms_crypto_key" "k" {\n  rotation_period = "31536000s"\n  version_template {\n    protection_level = "HSM"\n  }\n}\n'
        self.assertIn("VKMS-014", _rule_ids(audit_vault_kms_content(tf)))

    def test_vkms_015_azure_kv_public_network_allow_triggers(self) -> None:
        tf = 'resource "azurerm_key_vault" "kv" {\n  purge_protection_enabled = true\n  network_acls {\n    default_action = "Allow"\n  }\n}\n'
        self.assertIn("VKMS-015", _rule_ids(audit_vault_kms_content(tf)))

    def test_vkms_015_azure_kv_rbac_false_triggers(self) -> None:
        tf = 'resource "azurerm_key_vault" "kv" {\n  purge_protection_enabled = true\n  enable_rbac_authorization = false\n}\n'
        self.assertIn("VKMS-015", _rule_ids(audit_vault_kms_content(tf)))

    def test_vkms_016_gcp_seal_static_credentials_triggers(self) -> None:
        hcl = 'seal "gcpckms" {\n  credentials = "/etc/vault/static-sa.json"\n}\n'
        self.assertIn("VKMS-016", _rule_ids(audit_vault_kms_content(hcl)))

    def test_vkms_017_clustersecretstore_skip_tls_triggers(self) -> None:
        yaml_text = "kind: ClusterSecretStore\nspec:\n  provider:\n    vault:\n      skipTLSVerify: true\n"
        self.assertIn("VKMS-017", _rule_ids(audit_vault_kms_content(yaml_text)))

    def test_vkms_018_externalsecret_target_configmap_triggers(self) -> None:
        yaml_text = "kind: ExternalSecret\nspec:\n  refreshInterval: 10m\n  targetKind: ConfigMap\n"
        self.assertIn("VKMS-018", _rule_ids(audit_vault_kms_content(yaml_text)))

    def test_vkms_019_ec_private_key_triggers(self) -> None:
        self.assertIn("VKMS-019", _rule_ids(audit_vault_kms_content("-----BEGIN " + "EC PRIVATE KEY-----\nabc\n")))

    def test_vkms_019_template_variable_does_not_trigger(self) -> None:
        self.assertNotIn("VKMS-019", _rule_ids(audit_vault_kms_content('db_password = "${var.db_password}"\n')))


if __name__ == "__main__":
    unittest.main()
