#!/usr/bin/env python3
"""
Book162_EN — Zero-Trust Cloud-Native Enterprise Security Test Suite
===================================================================
Comprehensive pure-stdlib unittest suite (135+ tests) verifying:
  * All 20 ZTID-001..ZTID-020 Identity & Workload Attestation rules
  * All 20 ZTNET-001..ZTNET-020 Network & Service Mesh rules
  * All 5 ZTE-X01..ZTE-X05 Cross-Pillar Compound Risk Correlation rules
  * NIST SP 800-207, SOC 2 Type II, ISO/IEC 27001:2022 & CIS Cloud-Native mappings
  * Five-Pillar Enterprise Zero-Trust Maturity Scoring (0-100)
  * East-West Lateral Movement BFS Graph Analysis
  * OASIS SARIF 2.1.0 schema, Executive Markdown/JSON reports & SHA-256 digest
  * CLI fail-closed exit codes, standalone CLIs, and malformed input resilience

Run cleanly with zero .pyc files:
  PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s code_samples -v
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

CODE_DIR = Path(__file__).resolve().parent
if str(CODE_DIR) not in sys.path:
    sys.path.insert(0, str(CODE_DIR))

import enterprise_compliance_sarif_gate_cli as gate_cli
import zt_identity_workload_auditor as ztid
import zt_network_mesh_auditor as ztnet


def _hardened_identity_doc() -> dict:
    return {
        "name": "payments-core-prod",
        "pdp": {
            "enabled": True,
            "mode": "enforce",
            "default_decision": "deny",
            "fail_open": False,
            "pdp_audit_logging": True,
            "audit_retention_days": 730,
        },
        "spire": {
            "trust_domain": "prod.acme-bank.internal",
            "spiffe_id": "spiffe://prod.acme-bank.internal/ns/payments/sa/ledger-svc",
            "default_x509_svid_ttl": "1h",
            "default_jwt_svid_ttl": "5m",
            "node_attestor": "k8s_psat_tpm2",
            "hardware_attestation": True,
            "key_rotation_enabled": True,
            "ca_rotation_days": 30,
            "digest_attestation": True,
            "selectors": [
                "k8s:ns:payments",
                "k8s:sa:ledger-svc",
                "k8s:pod-image-digest:sha256:abcdef1234567890",
            ],
        },
        "oidc": {
            "audience": "https://sts.acme-bank.internal/payments",
            "token_ttl_seconds": 900,
            "subject_claim": "repo:acme-bank/payments-ledger:ref:refs/heads/main",
            "key_rotation_enabled": True,
            "signing_key_rotation_days": 30,
        },
        "credentials": {
            "static_credentials_enabled": False,
            "long_lived_keys_allowed": False,
        },
        "iam": {
            "abac_enforced": True,
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": ["kms:Decrypt"],
                    "Resource": ["arn:aws:kms:us-east-1:111122223333:key/1234abcd"],
                    "Condition": {
                        "StringEquals": {
                            "aws:PrincipalTag/env": "${aws:ResourceTag/env}",
                            "aws:PrincipalTag/tenant": "${aws:ResourceTag/tenant}",
                        }
                    },
                }
            ],
            "trust_policy": {
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": ["sts:AssumeRole"],
                        "Principal": {"AWS": "arn:aws:iam::444455556666:role/prod-broker"},
                        "Condition": {
                            "StringEquals": {
                                "aws:PrincipalOrgID": "o-acme123456",
                                "sts:ExternalId": "ext-99887766",
                            }
                        },
                    }
                ]
            },
        },
        "break_glass": {
            "mfa_required": True,
            "mfa_type": "fido2",
            "standing_admin": False,
            "session_ttl_seconds": 1800,
            "jit_approval_required": True,
            "dual_control_approval": True,
        },
        "session_policy": {
            "continuous_verification": True,
            "device_posture_required": True,
            "reauth_interval_seconds": 900,
        },
        "non_human_identities": {
            "shared_service_account": False,
            "max_unused_days": 7,
            "identities_per_workload": 1.0,
        },
        "hardware_attestation_policy": {
            "hardware_backed": True,
            "tpm_required": True,
        },
    }


def _hardened_network_doc() -> dict:
    return {
        "name": "payments-mesh-prod",
        "network_policies": {
            "default_deny_ingress": True,
            "default_deny_egress": True,
            "ebpf_enforcement": True,
            "l7_policy_enforced": True,
            "imds_egress_blocked": True,
            "imds_http_tokens": "required",
        },
        "service_mesh": {
            "mtls_mode": "STRICT",
            "minProtocolVersion": "TLSV1_3",
            "cipherSuites": [
                "TLS_AES_256_GCM_SHA384",
                "TLS_CHACHA20_POLY1305_SHA256",
            ],
            "outboundTrafficPolicy": {"mode": "REGISTRY_ONLY"},
            "egress_gateway_enforced": True,
            "dns_exfiltration_control": True,
            "fqdn_allowlist_enforced": True,
            "cleartext_internal_traffic": False,
            "mesh_access_logs": True,
            "flow_logs_enabled": True,
            "allow_all_east_west": False,
        },
        "topology": {
            "edges": [
                ["edge-gateway", "policy-pep-broker"],
                ["policy-pep-broker", "payments-api"],
                ["payments-api", "authz-broker"],
                ["authz-broker", "payments-db"],
            ]
        },
        "edge_gateway": {
            "minProtocolVersion": "TLSV1_3",
            "cipherSuites": ["TLS_AES_256_GCM_SHA384"],
            "shadow_ingress_detected": False,
            "admin_port_unauthenticated": False,
            "jwt_claim_binding": True,
            "request_auth_enforced": True,
            "waf_enabled": True,
            "rate_limit_enabled": True,
            "redirect_http_to_https": True,
        },
        "federation": {
            "shared_static_root_ca": False,
            "trust_bundle_auto_refresh": True,
            "insecure_skip_verify": False,
            "trust_bundle_endpoint": "https://spire-bundle.prod.acme-bank.internal:8443/bundle",
        },
        "data_plane": {
            "kms_private_endpoint": True,
            "storage_public_network_access": False,
            "confidential_compute_required": True,
        },
    }


def _rule_ids(findings) -> set[str]:
    return {f.rule_id for f in findings}


# ===========================================================================
# SECTION 1: ZTID-001 through ZTID-020 Unit Tests
# ===========================================================================
class TestZTIdentityWorkloadAuditor(unittest.TestCase):
    def test_ztid_catalog_has_exact_20_rules(self):
        expected = {f"ZTID-{i:03d}" for i in range(1, 21)}
        self.assertEqual(set(ztid.IDENTITY_RULE_CATALOG.keys()), expected)

    def test_hardened_identity_baseline_zero_findings(self):
        findings = ztid.audit_identity_document(_hardened_identity_doc())
        self.assertEqual(findings, [])

    def test_ztid_001_pdp_fail_open_triggers(self):
        doc = {"pdp": {"enabled": True, "mode": "audit_only", "fail_open": True}}
        self.assertIn("ZTID-001", _rule_ids(ztid.audit_identity_document(doc)))

    def test_ztid_001_pdp_default_allow_triggers(self):
        doc = {"pdp": {"enabled": True, "mode": "enforce", "default_decision": "allow"}}
        self.assertIn("ZTID-001", _rule_ids(ztid.audit_identity_document(doc)))

    def test_ztid_002_wildcard_spiffe_id_triggers(self):
        doc = {"spire": {"trust_domain": "prod.acme.io", "spiffe_id": "spiffe://prod.acme.io/ns/*"}}
        self.assertIn("ZTID-002", _rule_ids(ztid.audit_identity_document(doc)))

    def test_ztid_002_placeholder_trust_domain_triggers(self):
        doc = {"spire": {"trust_domain": "example.org"}}
        self.assertIn("ZTID-002", _rule_ids(ztid.audit_identity_document(doc)))

    def test_ztid_003_excessive_x509_svid_ttl_triggers(self):
        doc = {"spire": {"trust_domain": "prod.acme.io", "default_x509_svid_ttl": "24h"}}
        self.assertIn("ZTID-003", _rule_ids(ztid.audit_identity_document(doc)))

    def test_ztid_003_boundary_3600s_passes(self):
        doc = {"spire": {"trust_domain": "prod.acme.io", "svid_ttl_seconds": 3600}}
        self.assertNotIn("ZTID-003", _rule_ids(ztid.audit_identity_document(doc)))

    def test_ztid_004_excessive_jwt_svid_ttl_triggers(self):
        doc = {"spire": {"trust_domain": "prod.acme.io", "default_jwt_svid_ttl": "30m"}}
        self.assertIn("ZTID-004", _rule_ids(ztid.audit_identity_document(doc)))

    def test_ztid_004_boundary_300s_passes(self):
        doc = {"spire": {"trust_domain": "prod.acme.io", "jwt_svid_ttl_seconds": 300}}
        self.assertNotIn("ZTID-004", _rule_ids(ztid.audit_identity_document(doc)))

    def test_ztid_005_legacy_k8s_sa_token_secret_triggers(self):
        doc = {"kind": "Secret", "metadata": {"name": "old-tok"}, "type": "kubernetes.io/service-account-token"}
        self.assertIn("ZTID-005", _rule_ids(ztid.audit_identity_document(doc)))

    def test_ztid_005_pod_automount_without_projected_triggers(self):
        doc = {
            "kind": "Pod",
            "metadata": {"name": "api-pod"},
            "spec": {"serviceAccountName": "api-sa", "automountServiceAccountToken": True},
        }
        self.assertIn("ZTID-005", _rule_ids(ztid.audit_identity_document(doc)))

    def test_ztid_006_projected_oidc_missing_audience_and_long_ttl_triggers(self):
        doc = {
            "kind": "Pod",
            "metadata": {"name": "worker"},
            "spec": {
                "serviceAccountName": "worker-sa",
                "automountServiceAccountToken": False,
                "volumes": [
                    {
                        "name": "oidc-vol",
                        "projected": {
                            "sources": [{"serviceAccountToken": {"audience": "*", "expirationSeconds": 7200}}]
                        },
                    }
                ],
            },
        }
        self.assertIn("ZTID-006", _rule_ids(ztid.audit_identity_document(doc)))

    def test_ztid_006_hardened_projected_token_passes(self):
        doc = {
            "kind": "Pod",
            "metadata": {"name": "worker"},
            "spec": {
                "serviceAccountName": "worker-sa",
                "automountServiceAccountToken": False,
                "volumes": [
                    {
                        "name": "oidc-vol",
                        "projected": {
                            "sources": [
                                {
                                    "serviceAccountToken": {
                                        "audience": "https://sts.acme.internal",
                                        "expirationSeconds": 1800,
                                    }
                                }
                            ]
                        },
                    }
                ],
            },
        }
        self.assertEqual(ztid.audit_identity_document(doc), [])

    def test_ztid_007_static_credentials_flag_triggers(self):
        doc = {"credentials": {"static_credentials_enabled": True}}
        self.assertIn("ZTID-007", _rule_ids(ztid.audit_identity_document(doc)))

    def test_ztid_007_hardcoded_akia_in_credentials_triggers(self):
        doc = {"credentials": {"aws_key": "AKIA" + "1234567890ABCDEF"}}
        self.assertIn("ZTID-007", _rule_ids(ztid.audit_identity_document(doc)))

    def test_ztid_008_iam_wildcard_action_triggers(self):
        doc = {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
        self.assertIn("ZTID-008", _rule_ids(ztid.audit_identity_document(doc)))

    def test_ztid_008_k8s_clusterrole_wildcard_verbs_triggers(self):
        doc = {
            "kind": "ClusterRole",
            "metadata": {"name": "super-role"},
            "rules": [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["*"]}],
        }
        self.assertIn("ZTID-008", _rule_ids(ztid.audit_identity_document(doc)))

    def test_ztid_009_cross_account_trust_without_external_id_triggers(self):
        doc = {
            "is_trust_policy": True,
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": "sts:AssumeRole",
                    "Principal": {"AWS": "arn:aws:iam::999988887777:root"},
                }
            ],
        }
        self.assertIn("ZTID-009", _rule_ids(ztid.audit_identity_document(doc)))

    def test_ztid_010_sensitive_policy_missing_abac_condition_triggers(self):
        doc = {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": ["kms:Decrypt"],
                    "Resource": ["arn:aws:kms:us-east-1:111122223333:key/abc"],
                }
            ]
        }
        self.assertIn("ZTID-010", _rule_ids(ztid.audit_identity_document(doc)))

    def test_ztid_011_break_glass_sms_mfa_and_standing_admin_triggers(self):
        doc = {"break_glass": {"mfa_required": True, "mfa_type": "sms", "standing_admin": True}}
        self.assertIn("ZTID-011", _rule_ids(ztid.audit_identity_document(doc)))

    def test_ztid_012_break_glass_long_session_ttl_triggers(self):
        doc = {"break_glass": {"mfa_required": True, "mfa_type": "fido2", "session_ttl_seconds": 14400}}
        self.assertIn("ZTID-012", _rule_ids(ztid.audit_identity_document(doc)))

    def test_ztid_013_default_sa_rolebinding_and_nhi_sprawl_trigger(self):
        rb = {
            "kind": "RoleBinding",
            "metadata": {"name": "bad-rb"},
            "subjects": [{"kind": "ServiceAccount", "name": "default"}],
        }
        nhi = {"non_human_identities": {"shared_service_account": True, "max_unused_days": 95}}
        self.assertIn("ZTID-013", _rule_ids(ztid.audit_identity_document(rb)))
        self.assertIn("ZTID-013", _rule_ids(ztid.audit_identity_document(nhi)))

    def test_ztid_014_join_token_attestation_triggers(self):
        doc = {"spire": {"trust_domain": "prod.acme.io", "node_attestor": "join_token", "hardware_attestation": False}}
        self.assertIn("ZTID-014", _rule_ids(ztid.audit_identity_document(doc)))

    def test_ztid_015_continuous_posture_disabled_triggers(self):
        doc = {"session_policy": {"continuous_verification": False, "device_posture_required": False}}
        self.assertIn("ZTID-015", _rule_ids(ztid.audit_identity_document(doc)))

    def test_ztid_016_oidc_wildcard_subject_claim_triggers(self):
        doc = {"oidc": {"audience": "sts.amazonaws.com", "token_ttl_seconds": 600, "subject_claim": "repo:acme/*:*"}}
        self.assertIn("ZTID-016", _rule_ids(ztid.audit_identity_document(doc)))

    def test_ztid_017_missing_jit_dual_control_triggers(self):
        doc = {
            "break_glass": {
                "mfa_required": True,
                "mfa_type": "fido2",
                "jit_approval_required": False,
                "dual_control_approval": False,
            }
        }
        self.assertIn("ZTID-017", _rule_ids(ztid.audit_identity_document(doc)))

    def test_ztid_018_ca_rotation_exceeds_90_days_triggers(self):
        doc = {"spire": {"trust_domain": "prod.acme.io", "key_rotation_enabled": True, "ca_rotation_days": 365}}
        self.assertIn("ZTID-018", _rule_ids(ztid.audit_identity_document(doc)))

    def test_ztid_019_selectors_missing_digest_attestation_triggers(self):
        doc = {"spire": {"trust_domain": "prod.acme.io", "selectors": ["k8s:ns:payments", "k8s:sa:app"]}}
        self.assertIn("ZTID-019", _rule_ids(ztid.audit_identity_document(doc)))

    def test_ztid_020_pdp_audit_logging_disabled_triggers(self):
        doc = {"pdp": {"enabled": True, "mode": "enforce", "pdp_audit_logging": False, "audit_retention_days": 30}}
        self.assertIn("ZTID-020", _rule_ids(ztid.audit_identity_document(doc)))

    def test_ztid_hcl_static_key_long_session_and_kms_rotation(self):
        hcl = '''
resource "aws_iam_access_key" "legacy" {
  user = "svc-ci"
}
resource "aws_iam_role" "admin" {
  max_session_duration = 43200
}
resource "aws_kms_key" "root" {
  enable_key_rotation = false
}
'''
        with tempfile.TemporaryDirectory() as td:
            tf = Path(td) / "iam.tf"
            tf.write_text(hcl, encoding="utf-8")
            rids = _rule_ids(ztid.audit_identity_file(tf))
            self.assertEqual(rids, {"ZTID-007", "ZTID-012", "ZTID-018"})

    def test_parse_duration_seconds_variants(self):
        self.assertEqual(ztid.parse_duration_seconds("1h"), 3600)
        self.assertEqual(ztid.parse_duration_seconds("5m"), 300)
        self.assertEqual(ztid.parse_duration_seconds("2d"), 172800)
        self.assertEqual(ztid.parse_duration_seconds(900), 900)
        self.assertIsNone(ztid.parse_duration_seconds("not-a-duration"))
        self.assertIsNone(ztid.parse_duration_seconds(True))


# ===========================================================================
# SECTION 2: ZTNET-001 through ZTNET-020 Unit Tests
# ===========================================================================
class TestZTNetworkMeshAuditor(unittest.TestCase):
    def test_ztnet_catalog_has_exact_20_rules(self):
        expected = {f"ZTNET-{i:03d}" for i in range(1, 21)}
        self.assertEqual(set(ztnet.NETWORK_RULE_CATALOG.keys()), expected)

    def test_hardened_network_baseline_zero_findings(self):
        findings = ztnet.audit_network_document(_hardened_network_doc())
        self.assertEqual(findings, [])

    def test_ztnet_001_missing_default_deny_ingress_descriptor_triggers(self):
        doc = {"network_policies": {"default_deny_ingress": False, "default_deny_egress": True}}
        self.assertIn("ZTNET-001", _rule_ids(ztnet.audit_network_document(doc)))

    def test_ztnet_002_missing_default_deny_egress_descriptor_triggers(self):
        doc = {"network_policies": {"default_deny_ingress": True, "default_deny_egress": False}}
        self.assertIn("ZTNET-002", _rule_ids(ztnet.audit_network_document(doc)))

    def test_ztnet_001_002_k8s_namespace_yaml_inventory_missing_policies(self):
        yaml_text = """---
apiVersion: v1
kind: Namespace
metadata:
  name: billing
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: invoice-api
  namespace: billing
spec:
  template:
    spec:
      containers:
        - name: app
          image: ghcr.io/acme/invoice:v1
"""
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "billing.yaml"
            p.write_text(yaml_text, encoding="utf-8")
            rids = _rule_ids(ztnet.audit_network_file(p))
            self.assertIn("ZTNET-001", rids)
            self.assertIn("ZTNET-002", rids)

    def test_ztnet_001_002_k8s_namespace_yaml_with_default_deny_passes(self):
        yaml_text = """---
apiVersion: v1
kind: Namespace
metadata:
  name: billing
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-all
  namespace: billing
spec:
  podSelector: {}
  policyTypes:
    - Ingress
    - Egress
"""
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "billing_hardened.yaml"
            p.write_text(yaml_text, encoding="utf-8")
            self.assertEqual(ztnet.audit_network_file(p), [])

    def test_ztnet_003_istio_permissive_mtls_triggers(self):
        doc = {
            "apiVersion": "security.istio.io/v1beta1",
            "kind": "PeerAuthentication",
            "metadata": {"name": "default"},
            "spec": {"mtls": {"mode": "PERMISSIVE"}},
        }
        self.assertIn("ZTNET-003", _rule_ids(ztnet.audit_network_document(doc)))

    def test_ztnet_003_istio_strict_mtls_passes(self):
        doc = {
            "kind": "PeerAuthentication",
            "metadata": {"name": "default"},
            "spec": {"mtls": {"mode": "STRICT"}},
        }
        self.assertEqual(ztnet.audit_network_document(doc), [])

    def test_ztnet_004_tls_1_2_gateway_triggers(self):
        doc = {
            "kind": "Gateway",
            "metadata": {"name": "edge-gw"},
            "spec": {"servers": [{"port": {"protocol": "HTTPS"}, "tls": {"minProtocolVersion": "TLSV1_2"}}]},
        }
        self.assertIn("ZTNET-004", _rule_ids(ztnet.audit_network_document(doc)))

    def test_ztnet_005_weak_cbc_cipher_suite_triggers(self):
        doc = {
            "service_mesh": {
                "mtls_mode": "STRICT",
                "minProtocolVersion": "TLSV1_3",
                "cipherSuites": ["TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256"],
            }
        }
        self.assertIn("ZTNET-005", _rule_ids(ztnet.audit_network_document(doc)))

    def test_ztnet_006_authz_policy_wildcard_principal_triggers(self):
        doc = {
            "kind": "AuthorizationPolicy",
            "metadata": {"name": "open-api"},
            "spec": {
                "action": "ALLOW",
                "rules": [{"from": [{"source": {"principals": ["*"]}}]}],
            },
        }
        self.assertIn("ZTNET-006", _rule_ids(ztnet.audit_network_document(doc)))

    def test_ztnet_006_authz_policy_missing_from_block_triggers(self):
        doc = {
            "kind": "AuthorizationPolicy",
            "metadata": {"name": "no-from"},
            "spec": {"action": "ALLOW", "rules": [{"to": [{"operation": {"methods": ["GET"], "paths": ["/v1/ok"]}}]}]},
        }
        self.assertIn("ZTNET-006", _rule_ids(ztnet.audit_network_document(doc)))

    def test_ztnet_007_authz_policy_wildcard_method_and_path_triggers(self):
        doc = {
            "kind": "AuthorizationPolicy",
            "metadata": {"name": "wide-op"},
            "spec": {
                "action": "ALLOW",
                "rules": [
                    {
                        "from": [{"source": {"principals": ["cluster.local/ns/web/sa/fe"]}}],
                        "to": [{"operation": {"methods": ["*"], "paths": ["/*"]}}],
                    }
                ],
            },
        }
        self.assertIn("ZTNET-007", _rule_ids(ztnet.audit_network_document(doc)))

    def test_ztnet_008_mesh_allow_any_outbound_triggers(self):
        doc = {"service_mesh": {"outboundTrafficPolicy": {"mode": "ALLOW_ANY"}}}
        self.assertIn("ZTNET-008", _rule_ids(ztnet.audit_network_document(doc)))

    def test_ztnet_008_and_018_netpol_open_cidr_triggers(self):
        doc = {
            "kind": "NetworkPolicy",
            "metadata": {"name": "open-egress"},
            "spec": {"egress": [{"to": [{"ipBlock": {"cidr": "0.0.0.0/0"}}]}]},
        }
        rids = _rule_ids(ztnet.audit_network_document(doc))
        self.assertIn("ZTNET-008", rids)
        self.assertIn("ZTNET-018", rids)

    def test_ztnet_009_dns_exfiltration_control_disabled_triggers(self):
        doc = {"service_mesh": {"dns_exfiltration_control": False}}
        self.assertIn("ZTNET-009", _rule_ids(ztnet.audit_network_document(doc)))

    def test_ztnet_009_netpol_unrestricted_port53_triggers(self):
        doc = {
            "kind": "NetworkPolicy",
            "metadata": {"name": "dns-any"},
            "spec": {"egress": [{"ports": [{"port": 53, "protocol": "UDP"}]}]},
        }
        self.assertIn("ZTNET-009", _rule_ids(ztnet.audit_network_document(doc)))

    def test_ztnet_010_sidecar_wildcard_egress_triggers(self):
        doc = {
            "kind": "Sidecar",
            "metadata": {"name": "default"},
            "spec": {"egress": [{"hosts": ["*/*"]}]},
        }
        self.assertIn("ZTNET-010", _rule_ids(ztnet.audit_network_document(doc)))

    def test_ztnet_010_east_west_graph_direct_dmz_to_tier0_triggers(self):
        doc = {"topology": {"edges": [["dmz-frontend", "payments-db"]]}}
        self.assertIn("ZTNET-010", _rule_ids(ztnet.audit_network_document(doc)))

    def test_ztnet_010_lateral_graph_multi_hop_without_pep_detected(self):
        paths = ztnet.analyze_lateral_movement_graph(
            [("edge-web", "app-worker"), ("app-worker", "tier0-vault")]
        )
        self.assertEqual(len(paths), 1)
        self.assertEqual(paths[0], ["edge-web", "app-worker", "tier0-vault"])

    def test_ztnet_010_lateral_graph_mediated_by_pep_broker_is_safe(self):
        paths = ztnet.analyze_lateral_movement_graph(
            [("edge-web", "policy-pep-gateway"), ("policy-pep-gateway", "tier0-vault")]
        )
        self.assertEqual(paths, [])

    def test_ztnet_011_loadbalancer_envoy_admin_port_triggers(self):
        doc = {
            "kind": "Service",
            "metadata": {"name": "envoy-admin-pub"},
            "spec": {"type": "LoadBalancer", "ports": [{"name": "admin", "port": 15000, "targetPort": 15000}]},
        }
        self.assertIn("ZTNET-011", _rule_ids(ztnet.audit_network_document(doc)))

    def test_ztnet_011_shadow_ingress_descriptor_triggers(self):
        doc = {"edge_gateway": {"shadow_ingress_detected": True}}
        self.assertIn("ZTNET-011", _rule_ids(ztnet.audit_network_document(doc)))

    def test_ztnet_012_shared_static_root_ca_and_http_bundle_triggers(self):
        doc = {
            "federation": {
                "shared_static_root_ca": True,
                "trust_bundle_endpoint": "http://insecure.cluster/bundle",
            }
        }
        self.assertIn("ZTNET-012", _rule_ids(ztnet.audit_network_document(doc)))

    def test_ztnet_012_destination_rule_insecure_skip_verify_triggers(self):
        doc = {
            "kind": "DestinationRule",
            "metadata": {"name": "fed-dr"},
            "spec": {"trafficPolicy": {"tls": {"mode": "MUTUAL", "insecureSkipVerify": True}}},
        }
        self.assertIn("ZTNET-012", _rule_ids(ztnet.audit_network_document(doc)))

    def test_ztnet_013_request_auth_http_jwks_triggers(self):
        doc = {
            "kind": "RequestAuthentication",
            "metadata": {"name": "jwt-auth"},
            "spec": {"jwtRules": [{"issuer": "https://idp.acme.io", "jwksUri": "http://idp.acme.io/jwks"}]},
        }
        self.assertIn("ZTNET-013", _rule_ids(ztnet.audit_network_document(doc)))

    def test_ztnet_014_destination_rule_tls_disable_triggers(self):
        doc = {
            "kind": "DestinationRule",
            "metadata": {"name": "plain-svc"},
            "spec": {"trafficPolicy": {"tls": {"mode": "DISABLE"}}},
        }
        self.assertIn("ZTNET-014", _rule_ids(ztnet.audit_network_document(doc)))

    def test_ztnet_015_gateway_http_without_redirect_triggers(self):
        doc = {
            "kind": "Gateway",
            "metadata": {"name": "pub-gw"},
            "spec": {"servers": [{"port": {"protocol": "HTTP"}, "tls": {"httpsRedirect": False}}]},
        }
        self.assertIn("ZTNET-015", _rule_ids(ztnet.audit_network_document(doc)))

    def test_ztnet_015_edge_gateway_missing_waf_triggers(self):
        doc = {"edge_gateway": {"waf_enabled": False, "rate_limit_enabled": False}}
        self.assertIn("ZTNET-015", _rule_ids(ztnet.audit_network_document(doc)))

    def test_ztnet_016_pod_hostnetwork_and_net_admin_triggers(self):
        doc = {
            "kind": "Pod",
            "metadata": {"name": "bypass-pod"},
            "spec": {
                "hostNetwork": True,
                "containers": [
                    {"name": "c", "securityContext": {"capabilities": {"add": ["NET_ADMIN"]}}}
                ],
            },
        }
        self.assertIn("ZTNET-016", _rule_ids(ztnet.audit_network_document(doc)))

    def test_ztnet_017_ebpf_disabled_triggers(self):
        doc = {"network_policies": {"ebpf_enforcement": False, "l7_policy_enforced": False}}
        self.assertIn("ZTNET-017", _rule_ids(ztnet.audit_network_document(doc)))

    def test_ztnet_018_imds_reachable_triggers(self):
        doc = {"network_policies": {"imds_egress_blocked": False, "imds_http_tokens": "optional"}}
        self.assertIn("ZTNET-018", _rule_ids(ztnet.audit_network_document(doc)))

    def test_ztnet_019_mesh_access_logs_disabled_triggers(self):
        doc = {"service_mesh": {"mesh_access_logs": False, "flow_logs_enabled": False}}
        self.assertIn("ZTNET-019", _rule_ids(ztnet.audit_network_document(doc)))

    def test_ztnet_020_public_storage_and_no_kms_private_endpoint_triggers(self):
        doc = {"data_plane": {"kms_private_endpoint": False, "storage_public_network_access": True}}
        self.assertIn("ZTNET-020", _rule_ids(ztnet.audit_network_document(doc)))

    def test_ztnet_hcl_imds_public_storage_and_weak_ssl_policy(self):
        hcl = '''
resource "aws_launch_template" "node" {
  metadata_options {
    http_tokens = "optional"
  }
}
resource "azurerm_storage_account" "ledger" {
  public_network_access_enabled = true
}
resource "aws_lb_listener" "https" {
  ssl_policy = "ELBSecurityPolicy-TLS-1-2-2017-01"
}
'''
        with tempfile.TemporaryDirectory() as td:
            tf = Path(td) / "net.tf"
            tf.write_text(hcl, encoding="utf-8")
            rids = _rule_ids(ztnet.audit_network_file(tf))
            self.assertEqual(rids, {"ZTNET-004", "ZTNET-018", "ZTNET-020"})


# ===========================================================================
# SECTION 3: Cross-Pillar Compound Risk Correlation (ZTE-X01..ZTE-X05)
# ===========================================================================
class TestCompoundRiskCorrelation(unittest.TestCase):
    def _id_f(self, rid: str) -> ztid.IdentityFinding:
        m = ztid.IDENTITY_RULE_CATALOG[rid]
        return ztid.IdentityFinding(rid, m.title, m.severity, m.pillar, "id.yaml", 1, "r", "msg", m.remediation)

    def _net_f(self, rid: str) -> ztnet.NetworkFinding:
        m = ztnet.NETWORK_RULE_CATALOG[rid]
        return ztnet.NetworkFinding(rid, m.title, m.severity, m.pillar, "net.yaml", 1, "r", "msg", m.remediation)

    def test_compound_catalog_has_exact_5_rules(self):
        expected = {f"ZTE-X{i:02d}" for i in range(1, 6)}
        self.assertEqual(set(gate_cli.COMPOUND_RULE_CATALOG.keys()), expected)

    def test_zte_x01_triggers_on_permissive_mtls_plus_wildcard_spiffe(self):
        res = gate_cli.evaluate_compound_risks([self._id_f("ZTID-002")], [self._net_f("ZTNET-003")])
        self.assertEqual(_rule_ids(res), {"ZTE-X01"})

    def test_zte_x01_does_not_trigger_single_sided(self):
        self.assertEqual(gate_cli.evaluate_compound_risks([], [self._net_f("ZTNET-003")]), [])
        self.assertEqual(gate_cli.evaluate_compound_risks([self._id_f("ZTID-002")], []), [])

    def test_zte_x02_triggers_on_open_egress_plus_static_credentials(self):
        res = gate_cli.evaluate_compound_risks([self._id_f("ZTID-007")], [self._net_f("ZTNET-002")])
        self.assertEqual(_rule_ids(res), {"ZTE-X02"})

    def test_zte_x02_does_not_trigger_without_egress_weakness(self):
        self.assertEqual(gate_cli.evaluate_compound_risks([self._id_f("ZTID-007")], []), [])

    def test_zte_x03_triggers_on_blind_telemetry_plus_bad_federation(self):
        res = gate_cli.evaluate_compound_risks([self._id_f("ZTID-020")], [self._net_f("ZTNET-012")])
        self.assertEqual(_rule_ids(res), {"ZTE-X03"})

    def test_zte_x03_triggers_on_mesh_logs_off_plus_unrotated_ca(self):
        res = gate_cli.evaluate_compound_risks([self._id_f("ZTID-018")], [self._net_f("ZTNET-019")])
        self.assertEqual(_rule_ids(res), {"ZTE-X03"})

    def test_zte_x04_triggers_on_lateral_graph_plus_weak_break_glass(self):
        res = gate_cli.evaluate_compound_risks([self._id_f("ZTID-011")], [self._net_f("ZTNET-010")])
        self.assertEqual(_rule_ids(res), {"ZTE-X04"})

    def test_zte_x04_triggers_on_shadow_admin_plus_fail_open_pdp(self):
        res = gate_cli.evaluate_compound_risks([self._id_f("ZTID-001")], [self._net_f("ZTNET-011")])
        self.assertEqual(_rule_ids(res), {"ZTE-X04"})

    def test_zte_x05_triggers_on_tls12_plus_long_svid_ttl(self):
        res = gate_cli.evaluate_compound_risks([self._id_f("ZTID-003")], [self._net_f("ZTNET-004")])
        self.assertEqual(_rule_ids(res), {"ZTE-X05"})

    def test_zte_x05_triggers_on_public_storage_plus_no_digest_attestation(self):
        res = gate_cli.evaluate_compound_risks([self._id_f("ZTID-019")], [self._net_f("ZTNET-020")])
        self.assertEqual(_rule_ids(res), {"ZTE-X05"})

    def test_all_five_compound_chains_trigger_simultaneously(self):
        ids = [
            self._id_f("ZTID-002"),
            self._id_f("ZTID-007"),
            self._id_f("ZTID-020"),
            self._id_f("ZTID-011"),
            self._id_f("ZTID-003"),
        ]
        nets = [
            self._net_f("ZTNET-003"),
            self._net_f("ZTNET-008"),
            self._net_f("ZTNET-012"),
            self._net_f("ZTNET-010"),
            self._net_f("ZTNET-004"),
        ]
        res = gate_cli.evaluate_compound_risks(ids, nets)
        self.assertEqual(_rule_ids(res), {"ZTE-X01", "ZTE-X02", "ZTE-X03", "ZTE-X04", "ZTE-X05"})


# ===========================================================================
# SECTION 4: Compliance Mappings & Five-Pillar Maturity Scoring
# ===========================================================================
class TestComplianceAndMaturity(unittest.TestCase):
    def test_all_45_rules_have_non_empty_four_framework_mappings(self):
        all_rules = {}
        all_rules.update(ztid.IDENTITY_RULE_CATALOG)
        all_rules.update(ztnet.NETWORK_RULE_CATALOG)
        all_rules.update(gate_cli.COMPOUND_RULE_CATALOG)
        self.assertEqual(len(all_rules), 45)
        for rid, meta in all_rules.items():
            self.assertTrue(len(meta.nist_800_207) >= 1, f"{rid} missing NIST 800-207")
            self.assertTrue(len(meta.soc2) >= 1, f"{rid} missing SOC 2")
            self.assertTrue(len(meta.iso27001) >= 1, f"{rid} missing ISO 27001")
            self.assertTrue(len(meta.cis_cloud_native) >= 1, f"{rid} missing CIS")
            self.assertIn(meta.pillar, gate_cli.ALL_PILLARS, f"{rid} invalid pillar")

    def test_pillar_weights_sum_to_one(self):
        self.assertAlmostEqual(sum(gate_cli.PILLAR_WEIGHTS.values()), 1.0, places=6)

    def test_clean_posture_maturity_is_100_optimal(self):
        mat = gate_cli.compute_maturity_score([], [], [])
        self.assertEqual(mat["overall_score"], 100.0)
        self.assertEqual(mat["maturity_tier"], "Optimal")
        for p in gate_cli.ALL_PILLARS:
            self.assertEqual(mat["pillars"][p]["score"], 100)
            self.assertEqual(mat["pillars"][p]["tier"], "Optimal")

    def test_single_critical_identity_finding_reduces_identity_pillar_by_22(self):
        m = ztid.IDENTITY_RULE_CATALOG["ZTID-001"]
        f = ztid.IdentityFinding("ZTID-001", m.title, "CRITICAL", "Identity", "a.json", 1, "r", "m", m.remediation)
        mat = gate_cli.compute_maturity_score([f], [], [])
        self.assertEqual(mat["pillars"]["Identity"]["score"], 78)
        self.assertEqual(mat["pillars"]["Identity"]["tier"], "Managed")
        # Weighted overall = 78*0.25 + 100*0.75 = 94.5
        self.assertEqual(mat["overall_score"], 94.5)

    def test_repeated_same_rule_applies_bounded_drift_tax(self):
        m = ztid.IDENTITY_RULE_CATALOG["ZTID-001"]
        fs = [
            ztid.IdentityFinding("ZTID-001", m.title, "CRITICAL", "Identity", f"f{i}.json", 1, "r", "m", m.remediation)
            for i in range(6)
        ]
        mat = gate_cli.compute_maturity_score(fs, [], [])
        # First = 22, 2nd = 5, 3rd = 5, 4th+ = 0 => total penalty 32 => score 68
        self.assertEqual(mat["pillars"]["Identity"]["score"], 68)
        self.assertEqual(mat["pillars"]["Identity"]["unique_rules_violated"], 1)
        self.assertEqual(mat["pillars"]["Identity"]["finding_count"], 6)

    def test_pillar_score_floors_at_zero(self):
        fs = [
            ztid.IdentityFinding(rid, m.title, m.severity, "Identity", "a.json", 1, "r", "m", m.remediation)
            for rid, m in ztid.IDENTITY_RULE_CATALOG.items()
            if m.pillar == "Identity"
        ]
        mat = gate_cli.compute_maturity_score(fs, [], [])
        self.assertEqual(mat["pillars"]["Identity"]["score"], 0)
        self.assertEqual(mat["pillars"]["Identity"]["tier"], "Initial")

    def test_maturity_tier_boundaries(self):
        self.assertEqual(gate_cli._maturity_tier(95.0), "Optimal")
        self.assertEqual(gate_cli._maturity_tier(90.0), "Optimal")
        self.assertEqual(gate_cli._maturity_tier(89.9), "Managed")
        self.assertEqual(gate_cli._maturity_tier(75.0), "Managed")
        self.assertEqual(gate_cli._maturity_tier(60.0), "Defined")
        self.assertEqual(gate_cli._maturity_tier(40.0), "Developing")
        self.assertEqual(gate_cli._maturity_tier(39.9), "Initial")

    def test_compliance_matrix_100_percent_when_clean(self):
        matrix = gate_cli.compute_compliance_matrix([], [], [])
        for fw in ("nist_800_207", "soc2", "iso27001", "cis_cloud_native"):
            self.assertEqual(matrix[fw]["readiness_percent"], 100.0)
            self.assertEqual(matrix[fw]["controls_failing"], 0)
            self.assertGreater(matrix[fw]["total_controls_mapped"], 0)

    def test_compliance_matrix_marks_failed_controls_accurately(self):
        m = ztid.IDENTITY_RULE_CATALOG["ZTID-001"]
        f = ztid.IdentityFinding("ZTID-001", m.title, "CRITICAL", "Identity", "a.json", 1, "r", "m", m.remediation)
        matrix = gate_cli.compute_compliance_matrix([f], [], [])
        self.assertIn("T1", matrix["nist_800_207"]["failing_controls"])
        self.assertIn("CC6.1", matrix["soc2"]["failing_controls"])
        self.assertIn("A.5.15", matrix["iso27001"]["failing_controls"])
        self.assertIn("CIS-K8S-5.1.1", matrix["cis_cloud_native"]["failing_controls"])
        self.assertLess(matrix["soc2"]["readiness_percent"], 100.0)

    def test_finding_to_dict_contains_four_frameworks(self):
        f = ztid.audit_identity_document({"pdp": {"fail_open": True}})[0]
        d = f.to_dict()
        self.assertIn("compliance", d)
        self.assertEqual(set(d["compliance"].keys()), {"nist_800_207", "soc2", "iso27001", "cis_cloud_native"})

    def test_network_finding_to_dict_contains_four_frameworks(self):
        f = ztnet.audit_network_document({"service_mesh": {"mtls_mode": "PERMISSIVE"}})[0]
        d = f.to_dict()
        self.assertIn("compliance", d)
        self.assertIn("A.8.24", d["compliance"]["iso27001"])

    def test_compound_finding_to_dict_structure(self):
        m1 = ztid.IDENTITY_RULE_CATALOG["ZTID-002"]
        m2 = ztnet.NETWORK_RULE_CATALOG["ZTNET-003"]
        cf = gate_cli.evaluate_compound_risks(
            [ztid.IdentityFinding("ZTID-002", m1.title, m1.severity, m1.pillar, "a", 1, "r", "m", m1.remediation)],
            [ztnet.NetworkFinding("ZTNET-003", m2.title, m2.severity, m2.pillar, "b", 1, "r", "m", m2.remediation)],
        )[0]
        d = cf.to_dict()
        self.assertEqual(d["rule_id"], "ZTE-X01")
        self.assertEqual(d["left_matched"], ["ZTNET-003"])
        self.assertEqual(d["right_matched"], ["ZTID-002"])


# ===========================================================================
# SECTION 5: OASIS SARIF 2.1.0, Reports, Digests & Ecosystem Metadata
# ===========================================================================
class TestSarifAndExecutiveReports(unittest.TestCase):
    def test_sarif_schema_version_and_45_rules(self):
        sarif = gate_cli.build_sarif_210([], [], [], "/tmp/repo")
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertIn("sarif-2.1.0", sarif["$schema"])
        self.assertEqual(len(sarif["runs"]), 1)
        rules = sarif["runs"][0]["tool"]["driver"]["rules"]
        self.assertEqual(len(rules), 45)
        self.assertEqual(sarif["runs"][0]["results"], [])

    def test_sarif_rules_carry_compliance_tags(self):
        sarif = gate_cli.build_sarif_210([], [], [], "/tmp/repo")
        r0 = sarif["runs"][0]["tool"]["driver"]["rules"][0]
        tags = r0["properties"]["tags"]
        self.assertTrue(any(t.startswith("NIST-800-207:") for t in tags))
        self.assertTrue(any(t.startswith("SOC2:") for t in tags))
        self.assertTrue(any(t.startswith("ISO27001:") for t in tags))
        self.assertTrue(any(t.startswith("CIS:") for t in tags))

    def test_sarif_severity_to_level_mapping(self):
        self.assertEqual(gate_cli._sarif_level("CRITICAL"), "error")
        self.assertEqual(gate_cli._sarif_level("HIGH"), "error")
        self.assertEqual(gate_cli._sarif_level("MEDIUM"), "warning")
        self.assertEqual(gate_cli._sarif_level("LOW"), "note")

    def test_sarif_results_include_locations_and_fingerprints(self):
        idf = ztid.audit_identity_document({"pdp": {"fail_open": True}}, "prod/pdp.yaml", 12)
        sarif = gate_cli.build_sarif_210(idf, [], [], "prod")
        res = sarif["runs"][0]["results"]
        self.assertEqual(len(res), 1)
        self.assertEqual(res[0]["ruleId"], "ZTID-001")
        self.assertEqual(res[0]["level"], "error")
        loc = res[0]["locations"][0]["physicalLocation"]
        self.assertEqual(loc["artifactLocation"]["uri"], "prod/pdp.yaml")
        self.assertEqual(loc["region"]["startLine"], 12)
        self.assertEqual(len(res[0]["partialFingerprints"]["primaryLocationLineHash"]), 24)

    def test_companion_ecosystem_metadata_contains_ls87_and_tools(self):
        eco = gate_cli.COMPANION_ECOSYSTEM
        self.assertEqual(eco["flagship_vault"]["sku_id"], "LS-87")
        self.assertEqual(eco["flagship_vault"]["price_usd"], 599)
        self.assertEqual(eco["flagship_vault"]["seat_license"], 100)
        self.assertEqual(eco["flagship_vault"]["sku_coverage"], 700)
        self.assertIn("tool_167", eco["interactive_tools"])
        self.assertIn("tool_170", eco["interactive_tools"])
        self.assertIn("tool_172", eco["interactive_tools"])

    def test_executive_markdown_contains_scorecard_frameworks_and_ls87(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "clean.json"
            p.write_text(json.dumps({**_hardened_identity_doc(), **_hardened_network_doc()}), encoding="utf-8")
            report, _, md, code = gate_cli.run_enterprise_gate(td, fail_on="HIGH")
            self.assertEqual(code, 0)
            self.assertIn("LS-87", md)
            self.assertIn("$599", md)
            self.assertIn("tool_167", md)
            self.assertIn("tool_170", md)
            self.assertIn("tool_172", md)
            self.assertIn("NIST SP 800-207", md)
            self.assertIn("SOC 2 Type II", md)
            self.assertIn("ISO/IEC 27001:2022", md)
            self.assertIn("CIS Cloud-Native Benchmarks", md)
            self.assertIn("100.0 / 100", md)

    def test_deterministic_sha256_digest_identical_across_runs(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "estate.json"
            p.write_text(json.dumps({"pdp": {"fail_open": True}, "service_mesh": {"mtls_mode": "PERMISSIVE"}}), encoding="utf-8")
            r1, _, _, _ = gate_cli.run_enterprise_gate(td)
            r2, _, _, _ = gate_cli.run_enterprise_gate(td)
            self.assertEqual(len(r1["report_sha256"]), 64)
            self.assertEqual(r1["report_sha256"], r2["report_sha256"])

    def test_digest_changes_when_posture_changes(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "estate.json"
            p.write_text(json.dumps({"pdp": {"fail_open": True}}), encoding="utf-8")
            r1, _, _, _ = gate_cli.run_enterprise_gate(td)
            p.write_text(json.dumps({"pdp": {"fail_open": False}}), encoding="utf-8")
            r2, _, _, _ = gate_cli.run_enterprise_gate(td)
            self.assertNotEqual(r1["report_sha256"], r2["report_sha256"])

    def test_markdown_lists_compound_chains_when_present(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "risky.json"
            p.write_text(
                json.dumps(
                    {
                        "spire": {"trust_domain": "example.org"},
                        "service_mesh": {"mtls_mode": "PERMISSIVE"},
                    }
                ),
                encoding="utf-8",
            )
            report, _, md, code = gate_cli.run_enterprise_gate(td)
            self.assertEqual(code, 2)
            self.assertIn("ZTE-X01", md)
            self.assertEqual(report["summary"]["compound_findings"], 1)

    def test_sarif_includes_compound_findings_as_results(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "risky.json"
            p.write_text(
                json.dumps(
                    {
                        "credentials": {"static_credentials_enabled": True},
                        "network_policies": {"default_deny_egress": False},
                    }
                ),
                encoding="utf-8",
            )
            _, sarif, _, _ = gate_cli.run_enterprise_gate(td)
            result_rids = {r["ruleId"] for r in sarif["runs"][0]["results"]}
            self.assertIn("ZTID-007", result_rids)
            self.assertIn("ZTNET-002", result_rids)
            self.assertIn("ZTE-X02", result_rids)


# ===========================================================================
# SECTION 6: CLI Execution, Exit Codes & Maturity Gate Thresholds
# ===========================================================================
class TestCLIExecutionAndExitCodes(unittest.TestCase):
    def test_gate_cli_clean_enterprise_exits_0_and_writes_all_reports(self):
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            repo.mkdir()
            (repo / "identity.json").write_text(json.dumps(_hardened_identity_doc()), encoding="utf-8")
            (repo / "network.json").write_text(json.dumps(_hardened_network_doc()), encoding="utf-8")
            sarif_p = Path(td) / "out.sarif"
            json_p = Path(td) / "out.json"
            md_p = Path(td) / "out.md"

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = gate_cli.main(
                    [
                        "--target", str(repo),
                        "--fail-on", "HIGH",
                        "--min-maturity", "90",
                        "--sarif-out", str(sarif_p),
                        "--json-out", str(json_p),
                        "--md-out", str(md_p),
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertTrue(sarif_p.exists())
            self.assertTrue(json_p.exists())
            self.assertTrue(md_p.exists())
            self.assertEqual(json.loads(sarif_p.read_text(encoding="utf-8"))["version"], "2.1.0")
            self.assertEqual(json.loads(json_p.read_text(encoding="utf-8"))["gate_status"], "PASS")
            self.assertIn("PASS", buf.getvalue())

    def test_gate_cli_violation_exits_2(self):
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "bad.json").write_text(json.dumps({"pdp": {"fail_open": True}}), encoding="utf-8")
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = gate_cli.main(["--target", td, "--fail-on", "CRITICAL"])
            self.assertEqual(rc, 2)
            self.assertIn("FAIL", buf.getvalue())

    def test_gate_cli_min_maturity_fails_even_with_fail_on_none(self):
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "mid.json").write_text(
                json.dumps({"pdp": {"fail_open": True}, "service_mesh": {"mtls_mode": "PERMISSIVE"}}),
                encoding="utf-8",
            )
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = gate_cli.main(["--target", td, "--fail-on", "NONE", "--min-maturity", "95"])
            self.assertEqual(rc, 2)

    def test_gate_cli_missing_target_exits_1(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = gate_cli.main(["--target", "/nonexistent/book162/path"])
        self.assertEqual(rc, 1)
        self.assertIn("ERROR", err.getvalue())

    def test_gate_cli_invalid_min_maturity_exits_1(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = gate_cli.main(["--target", ".", "--min-maturity", "150"])
        self.assertEqual(rc, 1)

    def test_standalone_identity_cli_json_and_exit_codes(self):
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "bad.json"
            bad.write_text(json.dumps({"credentials": {"static_credentials_enabled": True}}), encoding="utf-8")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = ztid.main([str(bad), "--json", "--fail-on", "CRITICAL"])
            self.assertEqual(rc, 2)
            payload = json.loads(out.getvalue())
            self.assertEqual(payload["finding_count"], 1)
            self.assertEqual(payload["findings"][0]["rule_id"], "ZTID-007")

    def test_standalone_identity_cli_missing_path_exits_1(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = ztid.main(["/does/not/exist.json"])
        self.assertEqual(rc, 1)

    def test_standalone_network_cli_json_and_exit_codes(self):
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "bad.json"
            bad.write_text(json.dumps({"service_mesh": {"mtls_mode": "DISABLE"}}), encoding="utf-8")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = ztnet.main([str(bad), "--json", "--fail-on", "HIGH"])
            self.assertEqual(rc, 2)
            payload = json.loads(out.getvalue())
            self.assertEqual(payload["findings"][0]["rule_id"], "ZTNET-003")

    def test_standalone_network_cli_clean_exits_0(self):
        with tempfile.TemporaryDirectory() as td:
            good = Path(td) / "good.json"
            good.write_text(json.dumps(_hardened_network_doc()), encoding="utf-8")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = ztnet.main([str(good)])
            self.assertEqual(rc, 0)

    def test_subprocess_cli_zero_bytecode_and_exit_0(self):
        with tempfile.TemporaryDirectory() as td:
            good = Path(td) / "enterprise.json"
            good.write_text(json.dumps({**_hardened_identity_doc(), **_hardened_network_doc()}), encoding="utf-8")
            env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
            proc = subprocess.run(
                [sys.executable, "-B", str(CODE_DIR / "enterprise_compliance_sarif_gate_cli.py"), "--target", str(td)],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(proc.returncode, 0)
            self.assertIn("status=PASS", proc.stdout)
            self.assertIn("maturity=100.0/100", proc.stdout)


# ===========================================================================
# SECTION 7: Malformed Input Resilience & Full Enterprise Fixtures
# ===========================================================================
class TestMalformedInputsAndEnterpriseFixtures(unittest.TestCase):
    def test_corrupt_json_file_handled_gracefully(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "broken.json"
            p.write_text("{not valid json: [1, 2", encoding="utf-8")
            self.assertEqual(ztid.audit_identity_file(p), [])
            self.assertEqual(ztnet.audit_network_file(p), [])

    def test_empty_files_handled_gracefully(self):
        with tempfile.TemporaryDirectory() as td:
            for ext in (".json", ".yaml", ".yml", ".tf"):
                p = Path(td) / f"empty{ext}"
                p.write_text("", encoding="utf-8")
            report, _, _, rc = gate_cli.run_enterprise_gate(td)
            self.assertEqual(rc, 0)
            self.assertEqual(report["summary"]["total_findings"], 0)

    def test_binary_garbage_in_yaml_handled_gracefully(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "garbage.yaml"
            p.write_bytes(b"\xff\xfe\x00\x01\x80\x99not-utf8:::\n\x00")
            self.assertEqual(ztid.audit_identity_file(p), [])
            self.assertEqual(ztnet.audit_network_file(p), [])

    def test_unsupported_extensions_ignored_in_directory_scan(self):
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "notes.txt").write_text("AKIA" + "1234567890ABCDEF", encoding="utf-8")
            (Path(td) / "readme.md").write_text("# docs", encoding="utf-8")
            self.assertEqual(ztid.audit_identity_path(td), [])
            self.assertEqual(ztnet.audit_network_path(td), [])

    def test_yaml_comments_and_multidoc_parsing(self):
        text = """# header comment
---
kind: PeerAuthentication
metadata:
  name: prod-strict # inline comment
spec:
  mtls:
    mode: STRICT
---
kind: PeerAuthentication
metadata:
  name: dev-permissive
spec:
  mtls:
    mode: PERMISSIVE
...
"""
        docs = ztid.parse_structured_documents(text, "mesh.yaml")
        self.assertEqual(len(docs), 2)
        findings = []
        for ln, d in docs:
            findings.extend(ztnet.audit_network_document(d, "mesh.yaml", ln))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].resource, "PeerAuthentication/dev-permissive")
        self.assertGreater(findings[0].line, 5)

    def test_json_array_of_documents_supported(self):
        arr = json.dumps([
            {"kind": "PeerAuthentication", "metadata": {"name": "a"}, "spec": {"mtls": {"mode": "PERMISSIVE"}}},
            {"kind": "DestinationRule", "metadata": {"name": "b"}, "spec": {"trafficPolicy": {"tls": {"mode": "DISABLE"}}}},
        ])
        docs = ztid.parse_structured_documents(arr, "bundle.json")
        self.assertEqual(len(docs), 2)
        rids = set()
        for ln, d in docs:
            rids |= _rule_ids(ztnet.audit_network_document(d, "bundle.json", ln))
        self.assertEqual(rids, {"ZTNET-003", "ZTNET-014"})

    def test_hcl_embedded_json_heredoc_iam_wildcard_and_trust_policy(self):
        hcl = '''
resource "aws_iam_policy" "bad_inline" {
  name   = "bad-trust-and-wildcard"
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["kms:*"],
      "Resource": "*"
    }
  ]
}
EOF
}
'''
        with tempfile.TemporaryDirectory() as td:
            tf = Path(td) / "policy.tf"
            tf.write_text(hcl, encoding="utf-8")
            rids = _rule_ids(ztid.audit_identity_file(tf))
            self.assertIn("ZTID-008", rids)
            self.assertIn("ZTID-010", rids)

    def test_full_enterprise_vulnerable_multidomain_fixture(self):
        """Simulate a realistic brownfield enterprise repo failing across all 5 pillars."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "01_identity_pdp.json").write_text(
                json.dumps(
                    {
                        "name": "legacy-corp-idp",
                        "pdp": {"enabled": True, "mode": "audit_only", "fail_open": True, "pdp_audit_logging": False},
                        "spire": {
                            "trust_domain": "example.org",
                            "default_x509_svid_ttl": "72h",
                            "default_jwt_svid_ttl": "2h",
                            "node_attestor": "join_token",
                            "ca_rotation_days": 365,
                            "selectors": ["k8s:ns:prod"],
                        },
                        "credentials": {"static_credentials_enabled": True},
                        "break_glass": {
                            "mfa_required": False,
                            "standing_admin": True,
                            "session_ttl_seconds": 28800,
                            "jit_approval_required": False,
                        },
                        "session_policy": {"continuous_verification": False},
                    }
                ),
                encoding="utf-8",
            )
            (root / "02_mesh_and_network.json").write_text(
                json.dumps(
                    {
                        "name": "legacy-corp-mesh",
                        "network_policies": {
                            "default_deny_ingress": False,
                            "default_deny_egress": False,
                            "ebpf_enforcement": False,
                            "imds_egress_blocked": False,
                        },
                        "service_mesh": {
                            "mtls_mode": "PERMISSIVE",
                            "minProtocolVersion": "TLSV1_2",
                            "cipherSuites": ["TLS_RSA_WITH_AES_128_CBC_SHA"],
                            "outboundTrafficPolicy": {"mode": "ALLOW_ANY"},
                            "dns_exfiltration_control": False,
                            "cleartext_internal_traffic": True,
                            "mesh_access_logs": False,
                        },
                        "topology": {"edges": [["public-ingress", "tier0-ledger-db"]]},
                        "edge_gateway": {
                            "shadow_ingress_detected": True,
                            "jwt_claim_binding": False,
                            "waf_enabled": False,
                        },
                        "federation": {"shared_static_root_ca": True},
                        "data_plane": {"kms_private_endpoint": False, "storage_public_network_access": True},
                    }
                ),
                encoding="utf-8",
            )
            report, sarif, md, rc = gate_cli.run_enterprise_gate(root, fail_on="HIGH", min_maturity=80)
            self.assertEqual(rc, 2)
            self.assertEqual(report["gate_status"], "FAIL")
            self.assertEqual(report["summary"]["compound_findings"], 5)
            self.assertLess(report["maturity"]["overall_score"], 40.0)
            self.assertEqual(report["maturity"]["maturity_tier"], "Initial")
            self.assertGreaterEqual(len(sarif["runs"][0]["results"]), 25)
            self.assertIn("ZTE-X01", md)
            self.assertIn("ZTE-X05", md)

    def test_full_enterprise_hardened_multidomain_fixture(self):
        """Simulate a fully hardened 100-seat enterprise production repository across K8s YAML + JSON + TF."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "01_identity.json").write_text(json.dumps(_hardened_identity_doc()), encoding="utf-8")
            (root / "02_network.json").write_text(json.dumps(_hardened_network_doc()), encoding="utf-8")
            (root / "03_k8s_mesh.yaml").write_text(
                """---
apiVersion: v1
kind: Namespace
metadata:
  name: payments
---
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
apiVersion: security.istio.io/v1beta1
kind: PeerAuthentication
metadata:
  name: strict-mtls
  namespace: payments
spec:
  mtls:
    mode: STRICT
---
apiVersion: security.istio.io/v1beta1
kind: AuthorizationPolicy
metadata:
  name: ledger-allow
  namespace: payments
spec:
  action: ALLOW
  rules:
    - from:
        - source:
            principals:
              - cluster.local/ns/payments/sa/checkout-svc
      to:
        - operation:
            methods:
              - POST
            paths:
              - /v2/ledger/commit
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: ledger-svc
  namespace: payments
spec:
  template:
    spec:
      serviceAccountName: ledger-svc
      automountServiceAccountToken: false
      containers:
        - name: ledger
          image: ghcr.io/acme/ledger@sha256:abcdef0123456789
      volumes:
        - name: oidc-token
          projected:
            sources:
              - serviceAccountToken:
                  audience: https://sts.acme-bank.internal/payments
                  expirationSeconds: 1800
""",
                encoding="utf-8",
            )
            (root / "04_cloud_infra.tf").write_text(
                '''
resource "aws_kms_key" "payments" {
  enable_key_rotation = true
}
resource "aws_launch_template" "eks_node" {
  metadata_options {
    http_tokens = "required"
  }
}
''',
                encoding="utf-8",
            )
            report, sarif, md, rc = gate_cli.run_enterprise_gate(root, fail_on="LOW", min_maturity=100)
            self.assertEqual(rc, 0)
            self.assertEqual(report["gate_status"], "PASS")
            self.assertEqual(report["summary"]["total_findings"], 0)
            self.assertEqual(report["maturity"]["overall_score"], 100.0)
            self.assertEqual(sarif["runs"][0]["results"], [])
            self.assertIn("All 45 enterprise Zero-Trust checks passed", md)

    def test_cronjob_and_statefulset_identity_extraction(self):
        cj = {
            "kind": "CronJob",
            "metadata": {"name": "nightly-sync"},
            "spec": {
                "jobTemplate": {
                    "spec": {
                        "template": {
                            "spec": {
                                "serviceAccountName": "default",
                                "automountServiceAccountToken": True,
                            }
                        }
                    }
                }
            },
        }
        rids = _rule_ids(ztid.audit_identity_document(cj))
        self.assertIn("ZTID-005", rids)
        self.assertIn("ZTID-013", rids)

    def test_yaml_inline_lists_and_dicts_parsed_correctly(self):
        yaml_str = """
kind: AuthorizationPolicy
metadata: {name: inline-ap}
spec:
  action: ALLOW
  rules:
    - from: [{source: {principals: ["*"]}}]
      to: [{operation: {methods: ["*"], paths: ["/admin/*"]}}]
"""
        docs = ztid.parse_structured_documents(yaml_str, "ap.yaml")
        self.assertEqual(len(docs), 1)
        rids = _rule_ids(ztnet.audit_network_document(docs[0][1]))
        self.assertIn("ZTNET-006", rids)
        self.assertIn("ZTNET-007", rids)

    def test_audit_identity_non_dict_document_safe(self):
        self.assertEqual(ztid.audit_identity_document("invalid"), [])  # type: ignore[arg-type]
        self.assertEqual(ztnet.audit_network_document(["invalid"]), [])  # type: ignore[arg-type]

    def test_serviceaccount_automount_true_triggers_ztid_005(self):
        sa = {"kind": "ServiceAccount", "metadata": {"name": "legacy-sa"}, "automountServiceAccountToken": True}
        self.assertIn("ZTID-005", _rule_ids(ztid.audit_identity_document(sa)))

    def test_oidc_trust_policy_sub_wildcard_triggers_ztid_016(self):
        doc = {
            "is_trust_policy": True,
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": "sts:AssumeRoleWithWebIdentity",
                    "Principal": {"Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"},
                    "Condition": {
                        "StringLike": {
                            "token.actions.githubusercontent.com:sub": "repo:acme/*"
                        }
                    },
                }
            ],
        }
        self.assertIn("ZTID-016", _rule_ids(ztid.audit_identity_document(doc)))

    def test_oidc_key_rotation_disabled_triggers_ztid_018(self):
        doc = {"oidc": {"audience": "api.acme.internal", "token_ttl_seconds": 600, "key_rotation_enabled": False}}
        self.assertIn("ZTID-018", _rule_ids(ztid.audit_identity_document(doc)))

    def test_standalone_hardware_attestation_policy_triggers_ztid_014(self):
        doc = {"hardware_attestation_policy": {"hardware_backed": False, "tpm_required": False}}
        self.assertIn("ZTID-014", _rule_ids(ztid.audit_identity_document(doc)))

    def test_top_level_telemetry_short_retention_triggers_ztid_020(self):
        doc = {"telemetry": {"enabled": True, "retention_days": 90}}
        self.assertIn("ZTID-020", _rule_ids(ztid.audit_identity_document(doc)))

    def test_iam_abac_disabled_flag_triggers_ztid_010(self):
        doc = {"iam": {"abac_enforced": False}}
        self.assertIn("ZTID-010", _rule_ids(ztid.audit_identity_document(doc)))

    def test_raw_yaml_akia_pattern_triggers_ztid_007(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "env.yaml"
            p.write_text("env:\n  AWS_ACCESS_KEY_ID: " + "AKIA" + "IOSFODNN7EXAMPLE\n", encoding="utf-8")
            self.assertIn("ZTID-007", _rule_ids(ztid.audit_identity_file(p)))

    def test_statefulset_hostport_triggers_ztnet_016(self):
        sts = {
            "kind": "StatefulSet",
            "metadata": {"name": "cache"},
            "spec": {
                "template": {
                    "spec": {
                        "containers": [{"name": "redis", "ports": [{"containerPort": 6379, "hostPort": 6379}]}]
                    }
                }
            },
        }
        self.assertIn("ZTNET-016", _rule_ids(ztnet.audit_network_document(sts)))

    def test_authz_policy_wildcard_request_principals_without_when_triggers_ztnet_013(self):
        ap = {
            "kind": "AuthorizationPolicy",
            "metadata": {"name": "jwt-loose"},
            "spec": {
                "action": "ALLOW",
                "rules": [{"from": [{"source": {"requestPrincipals": ["*"]}}]}],
            },
        }
        self.assertIn("ZTNET-013", _rule_ids(ztnet.audit_network_document(ap)))

    def test_service_clusterip_non_admin_port_passes(self):
        svc = {
            "kind": "Service",
            "metadata": {"name": "payments-svc"},
            "spec": {"type": "ClusterIP", "ports": [{"name": "https", "port": 8443, "targetPort": 8443}]},
        }
        self.assertEqual(ztnet.audit_network_document(svc), [])

    def test_allow_all_east_west_flag_triggers_ztnet_010(self):
        doc = {"service_mesh": {"allow_all_east_west": True}}
        self.assertIn("ZTNET-010", _rule_ids(ztnet.audit_network_document(doc)))

    def test_edge_gateway_tls_1_1_and_weak_cipher_triggers_004_005(self):
        doc = {
            "edge_gateway": {
                "min_tls_version": "TLSv1.1",
                "cipher_suites": ["TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA"],
            }
        }
        rids = _rule_ids(ztnet.audit_network_document(doc))
        self.assertIn("ZTNET-004", rids)
        self.assertIn("ZTNET-005", rids)

    def test_federation_auto_refresh_false_triggers_ztnet_012(self):
        doc = {"multi_cluster_trust": {"trust_bundle_auto_refresh": False}}
        self.assertIn("ZTNET-012", _rule_ids(ztnet.audit_network_document(doc)))

    def test_data_plane_confidential_compute_false_triggers_ztnet_020(self):
        doc = {"kms_data_protection": {"kms_private_endpoint": True, "confidential_compute_required": False}}
        self.assertIn("ZTNET-020", _rule_ids(ztnet.audit_network_document(doc)))

    def test_service_mesh_cleartext_internal_traffic_triggers_ztnet_014(self):
        doc = {"service_mesh": {"cleartext_internal_traffic": True}}
        self.assertIn("ZTNET-014", _rule_ids(ztnet.audit_network_document(doc)))

    def test_edge_gateway_jwt_binding_false_triggers_ztnet_013(self):
        doc = {"api_gateway": {"jwt_claim_binding": False}}
        self.assertIn("ZTNET-013", _rule_ids(ztnet.audit_network_document(doc)))

    def test_edge_gateway_redirect_false_triggers_ztnet_015(self):
        doc = {"edge_gateway": {"redirect_http_to_https": False}}
        self.assertIn("ZTNET-015", _rule_ids(ztnet.audit_network_document(doc)))

    def test_service_mesh_egress_gateway_false_triggers_ztnet_008(self):
        doc = {"service_mesh": {"egress_gateway_enforced": False}}
        self.assertIn("ZTNET-008", _rule_ids(ztnet.audit_network_document(doc)))

    def test_service_mesh_fqdn_allowlist_false_triggers_ztnet_009(self):
        doc = {"service_mesh": {"fqdn_allowlist_enforced": False}}
        self.assertIn("ZTNET-009", _rule_ids(ztnet.audit_network_document(doc)))

    def test_service_mesh_flow_logs_false_triggers_ztnet_019(self):
        doc = {"service_mesh": {"flow_logs_enabled": False}}
        self.assertIn("ZTNET-019", _rule_ids(ztnet.audit_network_document(doc)))

    def test_topology_dict_edge_format_supported(self):
        doc = {"east_west_graph": {"edges": [{"from": "frontend", "to": "kms"}]}}
        self.assertIn("ZTNET-010", _rule_ids(ztnet.audit_network_document(doc)))

    def test_lateral_graph_isolated_tiers_no_risk(self):
        paths = ztnet.analyze_lateral_movement_graph(
            [("edge-api", "app-tier"), ("payments-worker", "payments-db")]
        )
        self.assertEqual(paths, [])

    def test_zero_third_party_imports_in_all_suite_modules(self):
        stdlib_names = set(sys.stdlib_module_names)
        local_modules = {
            "zt_identity_workload_auditor",
            "zt_network_mesh_auditor",
            "enterprise_compliance_sarif_gate_cli",
        }
        import ast

        for fname in (
            "zt_identity_workload_auditor.py",
            "zt_network_mesh_auditor.py",
            "enterprise_compliance_sarif_gate_cli.py",
            "test_zerotrust_enterprise_suite.py",
        ):
            tree = ast.parse((CODE_DIR / fname).read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertIn(top, stdlib_names | local_modules, f"Non-stdlib import {top} in {fname}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    self.assertIn(top, stdlib_names | local_modules, f"Non-stdlib import {top} in {fname}")

    def test_gate_cli_fail_on_medium_passes_when_only_low_or_clean(self):
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "ok.json").write_text(json.dumps(_hardened_identity_doc()), encoding="utf-8")
            _, _, _, rc = gate_cli.run_enterprise_gate(td, fail_on="MEDIUM")
            self.assertEqual(rc, 0)

    def test_gate_cli_fail_on_medium_fails_on_medium_finding(self):
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "med.json").write_text(
                json.dumps({"network_policies": {"ebpf_enforcement": False}}), encoding="utf-8"
            )
            _, _, _, rc = gate_cli.run_enterprise_gate(td, fail_on="MEDIUM")
            self.assertEqual(rc, 2)

    def test_gate_cli_fail_on_high_passes_on_medium_only_finding(self):
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "med.json").write_text(
                json.dumps({"network_policies": {"ebpf_enforcement": False}}), encoding="utf-8"
            )
            _, _, _, rc = gate_cli.run_enterprise_gate(td, fail_on="HIGH")
            self.assertEqual(rc, 0)

    def test_nhi_high_sprawl_ratio_triggers_ztid_013(self):
        doc = {"non_human_identities": {"shared_service_account": False, "max_unused_days": 5, "identities_per_workload": 4.5}}
        self.assertIn("ZTID-013", _rule_ids(ztid.audit_identity_document(doc)))

    def test_continuous_auth_reauth_interval_over_1800_triggers_ztid_015(self):
        doc = {"continuous_auth": {"continuous_verification": True, "device_posture_required": True, "reauth_interval_seconds": 7200}}
        self.assertIn("ZTID-015", _rule_ids(ztid.audit_identity_document(doc)))

    def test_pdp_short_audit_retention_under_365_triggers_ztid_020(self):
        doc = {"pdp": {"enabled": True, "mode": "enforce", "pdp_audit_logging": True, "audit_retention_days": 180}}
        self.assertIn("ZTID-020", _rule_ids(ztid.audit_identity_document(doc)))

    def test_digest_attestation_false_triggers_ztid_019(self):
        doc = {"spire": {"trust_domain": "prod.acme.io", "digest_attestation": False}}
        self.assertIn("ZTID-019", _rule_ids(ztid.audit_identity_document(doc)))

    def test_role_wildcard_resource_triggers_ztid_008(self):
        doc = {"kind": "Role", "metadata": {"name": "r"}, "rules": [{"verbs": ["get"], "resources": ["*"]}]}
        self.assertIn("ZTID-008", _rule_ids(ztid.audit_identity_document(doc)))

    def test_iam_wildcard_principal_star_in_trust_policy_triggers_ztid_009(self):
        doc = {
            "is_trust_policy": True,
            "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": "*"}],
        }
        self.assertIn("ZTID-009", _rule_ids(ztid.audit_identity_document(doc)))

    def test_iam_deny_wildcard_does_not_false_positive_ztid_008(self):
        doc = {"Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}]}
        self.assertEqual(ztid.audit_identity_document(doc), [])

    def test_spiffe_valid_nested_path_passes_ztid_002(self):
        doc = {"spire": {"trust_domain": "prod-us-east.bank.internal", "spiffe_id": "spiffe://prod-us-east.bank.internal/ns/core/sa/tx-v2"}}
        self.assertEqual(ztid.audit_identity_document(doc), [])


if __name__ == "__main__":
    unittest.main()
