#!/usr/bin/env python3
"""
Book158 Comprehensive Zero-Dependency Unit Test Suite (125 Tests)
Verifies:
  - Pillar 1 (LS-82 / tool_157): ADMIT-001..ADMIT-020 + hardened baselines
  - Pillar 2 (LS-83 / tool_158): OAUTH-001..OAUTH-020 + hardened baselines
  - Pillar 3 (LS-84 / tool_159): MRDR-001..MRDR-020 (HCL + JSON) + hardened baselines
  - Unified CLI Gate: K8SODR-X01..K8SODR-X05, OASIS SARIF 2.1.0, JSON/MD, exit codes, determinism

Run with:
  PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_k8s_oauth_dr_suite.py
"""

from __future__ import annotations

import copy
import io
import json
import pathlib
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

import k8s_admission_auditor as admit
import k8s_oauth_dr_gate_cli as cli
import multiregion_dr_auditor as mrdr
import oauth21_session_auditor as oauth


HARDENED_OAUTH_CONFIG: dict = {
    "issuer": "https://auth.example.com",
    "jwks_uri": "https://auth.example.com/.well-known/jwks.json",
    "jwks_cache_ttl_seconds": 3600,
    "grant_types": ["authorization_code", "refresh_token"],
    "response_types": ["code"],
    "require_pkce": True,
    "code_challenge_methods_supported": ["S256"],
    "redirect_uris": ["https://app.example.com/oauth/callback"],
    "dpop": {
        "enabled": True,
        "nonce_required": True,
        "jti_replay_cache": True,
        "max_clock_skew_seconds": 30,
    },
    "refresh_token_rotation": True,
    "refresh_token_reuse_detection": True,
    "access_token_ttl_seconds": 600,
    "refresh_token_ttl_seconds": 604800,
    "refresh_token_idle_ttl_seconds": 86400,
    "jwt_signing_algs": ["ES256", "EdDSA"],
    "jwt_validation": {
        "verify_iss": True,
        "verify_aud": True,
        "verify_exp": True,
        "expected_audience": "https://api.example.com",
    },
    "session_cookie": {
        "name": "__Host-session",
        "http_only": True,
        "secure": True,
        "same_site": "Strict",
    },
    "token_endpoint_auth_method": "private_key_jwt",
    "require_state": True,
    "require_nonce": True,
    "authorization_response_iss_parameter_supported": True,
    "backchannel_logout_uri": "https://app.example.com/oidc/backchannel-logout",
    "backchannel_logout_session_required": True,
    "revocation_endpoint": "https://auth.example.com/oauth2/revoke",
    "scopes": ["openid", "profile", "orders:read"],
    "require_pushed_authorization_requests": True,
}


HARDENED_DR_JSON: dict = {
    "rpo_minutes": 5,
    "rto_minutes": 30,
    "failover_drill_verified": True,
    "last_failover_drill_days": 30,
    "s3_object_lock": {
        "enabled": True,
        "mode": "COMPLIANCE",
        "retention_days": 90,
        "allow_bypass_governance": False,
        "versioning_enabled": True,
        "mfa_delete_enabled": True,
        "public_access_blocked": True,
        "sse_algorithm": "aws:kms",
    },
    "cross_region_replication": {
        "enabled": True,
        "source_region": "us-east-1",
        "destination_region": "us-west-2",
        "source_account_id": "111122223333",
        "destination_account_id": "444455556666",
        "cross_account_isolated": True,
    },
    "kms_multi_region": {
        "multi_region": True,
        "auto_rotation": True,
        "wildcard_principal": False,
    },
    "backup_vault_lock": {
        "locked": True,
        "min_retention_days": 90,
        "allow_delete_recovery_point": False,
    },
    "database_continuity": {
        "storage_encrypted": True,
        "deletion_protection": True,
        "backup_retention_days": 35,
        "cross_region_global_cluster": True,
        "dynamodb_pitr_enabled": True,
        "dynamodb_global_replicas": 2,
    },
    "break_glass_quorum": {
        "min_approvers": 2,
        "state_cross_region_replicated": True,
        "state_locking_enabled": True,
    },
}


HARDENED_K8S_MANIFEST = """\
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: enforce-signed-images
spec:
  validationFailureAction: Enforce
  background: true
  rules:
    - name: verify-cosign
      match:
        any:
          - resources:
              kinds: ["Pod"]
      verifyImages:
        - imageReferences: ["registry.example.com/prod/*"]
          required: true
          verifyDigest: true
          mutateDigest: true
          attestors:
            - entries:
                - keyless:
                    subject: "https://github.com/org/repo/.github/workflows/release.yml@refs/tags/*"
                    issuer: "https://token.actions.githubusercontent.com"
                    rekor:
                      url: "https://rekor.sigstore.dev"
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: disallow-hostpath
spec:
  failurePolicy: Fail
  matchConstraints:
    resourceRules:
      - apiGroups: [""]
        apiVersions: ["v1"]
        operations: ["CREATE", "UPDATE"]
        resources: ["pods"]
  validations:
    - expression: "!has(object.spec.volumes) || object.spec.volumes.all(v, !has(v.hostPath))"
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata:
  name: disallow-hostpath-binding
spec:
  policyName: disallow-hostpath
  validationActions: ["Deny", "Audit"]
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingWebhookConfiguration
metadata:
  name: prod-policy-webhook
  annotations:
    cert-manager.io/inject-ca-from: kyverno/kyverno-tls
webhooks:
  - name: validate.prod.example.com
    failurePolicy: Fail
    timeoutSeconds: 5
    sideEffects: None
    admissionReviewVersions: ["v1"]
    namespaceSelector:
      matchExpressions:
        - key: kubernetes.io/metadata.name
          operator: NotIn
          values: ["kube-system"]
    rules:
      - apiGroups: ["apps"]
        apiVersions: ["v1"]
        operations: ["CREATE", "UPDATE"]
        resources: ["deployments"]
    clientConfig:
      service:
        name: policy-svc
        namespace: kyverno
---
apiVersion: v1
kind: Namespace
metadata:
  name: payments-prod
  labels:
    pod-security.kubernetes.io/enforce: restricted
    pod-security.kubernetes.io/enforce-version: v1.30
    pod-security.kubernetes.io/audit: restricted
    pod-security.kubernetes.io/warn: restricted
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: kyverno-admission-controller
spec:
  replicas: 3
  template:
    spec:
      securityContext:
        runAsNonRoot: true
      containers:
        - name: kyverno
          securityContext:
            readOnlyRootFilesystem: true
"""


HARDENED_DR_TERRAFORM = """\
terraform {
  backend "s3" {
    bucket         = "org-tf-state-prod"
    key            = "dr/terraform.tfstate"
    region         = "us-east-1"
    encrypt        = true
    dynamodb_table = "org-tf-locks"
  }
}

resource "aws_s3_bucket" "immutable_dr_backup" {
  bucket              = "org-immutable-dr-backup-primary"
  object_lock_enabled = true
}

resource "aws_s3_bucket_object_lock_configuration" "dr_lock" {
  bucket = aws_s3_bucket.immutable_dr_backup.id
  rule {
    default_retention {
      mode = "COMPLIANCE"
      days = 90
    }
  }
}

resource "aws_s3_bucket_versioning" "primary_backup_versioning" {
  bucket = aws_s3_bucket.immutable_dr_backup.id
  versioning_configuration {
    status     = "Enabled"
    mfa_delete = "Enabled"
  }
}

resource "aws_s3_bucket_public_access_block" "dr_pab" {
  bucket                  = aws_s3_bucket.immutable_dr_backup.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "dr_sse" {
  bucket = aws_s3_bucket.immutable_dr_backup.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.dr_mrk.arn
    }
  }
}

resource "aws_s3_bucket_replication_configuration" "dr_crr" {
  bucket = aws_s3_bucket.immutable_dr_backup.id
  role   = "arn:aws:iam::111122223333:role/crr-role"
  rule {
    id     = "cross-account-dr"
    status = "Enabled"
    destination {
      bucket  = "arn:aws:s3:::org-dr-vault-west"
      account = "444455556666"
      access_control_translation {
        owner = "Destination"
      }
    }
  }
}

resource "aws_kms_key" "dr_mrk" {
  description         = "Multi-Region DR KMS Key"
  multi_region        = true
  enable_key_rotation = true
  policy              = "{\\"Statement\\":[{\\"Effect\\":\\"Allow\\",\\"Principal\\":{\\"AWS\\":\\"arn:aws:iam::111122223333:root\\"},\\"Action\\":\\"kms:*\\",\\"Resource\\":\\"*\\"}]}"
}

resource "aws_backup_vault_lock_configuration" "vault_lock" {
  backup_vault_name   = "prod-dr-vault"
  changeable_for_days = 3
  min_retention_days  = 90
}

resource "aws_backup_vault_policy" "vault_policy" {
  backup_vault_name = "prod-dr-vault"
  policy = "{\\"Statement\\":[{\\"Effect\\":\\"Deny\\",\\"Action\\":[\\"backup:DeleteRecoveryPoint\\",\\"backup:DeleteBackupVault\\"],\\"Resource\\":\\"*\\"}]}"
}

resource "aws_rds_cluster" "aurora_prod" {
  cluster_identifier        = "aurora-prod"
  global_cluster_identifier = "aurora-global-prod"
  storage_encrypted         = true
  deletion_protection       = true
  backup_retention_period   = 35
}

resource "aws_dynamodb_table" "ledger_global" {
  name                        = "ledger-global"
  deletion_protection_enabled = true
  point_in_time_recovery {
    enabled = true
  }
  replica {
    region_name = "us-west-2"
  }
}
"""


class TestPillar1KubernetesAdmission(unittest.TestCase):
    """Tests 1-28: ADMIT-001..ADMIT-020 + baselines & edge cases."""

    def _ids(self, text: str) -> set[str]:
        return {f.rule_id for f in admit.audit_k8s_admission_text(text)}

    def test_01_admit_001_kyverno_audit_mode(self) -> None:
        doc = "apiVersion: kyverno.io/v1\nkind: ClusterPolicy\nmetadata:\n  name: p1\nspec:\n  validationFailureAction: Audit\n  background: true\n"
        self.assertIn("ADMIT-001", self._ids(doc))

    def test_02_admit_001_kyverno_missing_action_on_validate(self) -> None:
        doc = "apiVersion: kyverno.io/v1\nkind: Policy\nmetadata:\n  name: p1b\nspec:\n  background: true\n  rules:\n    - name: r1\n      validate:\n        message: deny\n"
        self.assertIn("ADMIT-001", self._ids(doc))

    def test_03_admit_002_kyverno_background_false(self) -> None:
        doc = "apiVersion: kyverno.io/v1\nkind: ClusterPolicy\nmetadata:\n  name: p2\nspec:\n  validationFailureAction: Enforce\n  background: false\n"
        self.assertIn("ADMIT-002", self._ids(doc))

    def test_04_admit_003_kyverno_wildcard_exclude_namespace(self) -> None:
        doc = "apiVersion: kyverno.io/v1\nkind: ClusterPolicy\nmetadata:\n  name: p3\nspec:\n  validationFailureAction: Enforce\n  rules:\n    - name: r\n      exclude:\n        any:\n          - resources:\n              namespaces: [\"*\"]\n"
        self.assertIn("ADMIT-003", self._ids(doc))

    def test_05_admit_003_kyverno_system_authenticated_exclude(self) -> None:
        doc = "apiVersion: kyverno.io/v1\nkind: ClusterPolicy\nmetadata:\n  name: p3b\nspec:\n  validationFailureAction: Enforce\n  rules:\n    - name: r\n      exclude:\n        any:\n          - subjects:\n              - name: system:authenticated\n"
        self.assertIn("ADMIT-003", self._ids(doc))

    def test_06_admit_004_verify_images_mutate_digest_false(self) -> None:
        doc = "apiVersion: kyverno.io/v1\nkind: ClusterPolicy\nmetadata:\n  name: p4\nspec:\n  validationFailureAction: Enforce\n  rules:\n    - name: vi\n      verifyImages:\n        - imageReferences: [\"*\"]\n          verifyDigest: true\n          mutateDigest: false\n"
        self.assertIn("ADMIT-004", self._ids(doc))

    def test_07_admit_004_verify_images_omitted_digest_flags(self) -> None:
        doc = "apiVersion: kyverno.io/v1\nkind: ClusterPolicy\nmetadata:\n  name: p4b\nspec:\n  validationFailureAction: Enforce\n  rules:\n    - name: vi\n      verifyImages:\n        - imageReferences: [\"reg/*\"]\n"
        self.assertIn("ADMIT-004", self._ids(doc))

    def test_08_admit_005_verify_images_ignore_tlog(self) -> None:
        doc = "apiVersion: kyverno.io/v1\nkind: ClusterPolicy\nmetadata:\n  name: p5\nspec:\n  validationFailureAction: Enforce\n  rules:\n    - name: vi\n      verifyImages:\n        - verifyDigest: true\n          mutateDigest: true\n          ignoreTlog: true\n"
        self.assertIn("ADMIT-005", self._ids(doc))

    def test_09_admit_006_verify_images_required_false(self) -> None:
        doc = "apiVersion: kyverno.io/v1\nkind: ClusterPolicy\nmetadata:\n  name: p6\nspec:\n  validationFailureAction: Enforce\n  rules:\n    - name: vi\n      verifyImages:\n        - verifyDigest: true\n          mutateDigest: true\n          required: false\n"
        self.assertIn("ADMIT-006", self._ids(doc))

    def test_10_admit_006_verify_images_wildcard_subject(self) -> None:
        doc = "apiVersion: kyverno.io/v1\nkind: ClusterPolicy\nmetadata:\n  name: p6b\nspec:\n  validationFailureAction: Enforce\n  rules:\n    - name: vi\n      verifyImages:\n        - verifyDigest: true\n          mutateDigest: true\n          keyless:\n            subject: \"*\"\n"
        self.assertIn("ADMIT-006", self._ids(doc))

    def test_11_admit_007_vap_failure_policy_ignore(self) -> None:
        doc = "apiVersion: admissionregistration.k8s.io/v1\nkind: ValidatingAdmissionPolicy\nmetadata:\n  name: v1\nspec:\n  failurePolicy: Ignore\n  matchConstraints:\n    resourceRules: []\n  validations:\n    - expression: \"object.spec.replicas <= 10\"\n"
        self.assertIn("ADMIT-007", self._ids(doc))

    def test_12_admit_008_vap_tautology_expression(self) -> None:
        doc = "apiVersion: admissionregistration.k8s.io/v1\nkind: ValidatingAdmissionPolicy\nmetadata:\n  name: v2\nspec:\n  failurePolicy: Fail\n  matchConstraints:\n    resourceRules: []\n  validations:\n    - expression: \"true\"\n"
        self.assertIn("ADMIT-008", self._ids(doc))

    def test_13_admit_008_vap_missing_match_constraints(self) -> None:
        doc = "apiVersion: admissionregistration.k8s.io/v1\nkind: ValidatingAdmissionPolicy\nmetadata:\n  name: v3\nspec:\n  failurePolicy: Fail\n  validations:\n    - expression: \"object.spec.replicas >= 1\"\n"
        self.assertIn("ADMIT-008", self._ids(doc))

    def test_14_admit_009_vap_binding_missing_deny(self) -> None:
        doc = "apiVersion: admissionregistration.k8s.io/v1\nkind: ValidatingAdmissionPolicyBinding\nmetadata:\n  name: vb1\nspec:\n  policyName: v1\n  validationActions: [\"Audit\", \"Warn\"]\n"
        self.assertIn("ADMIT-009", self._ids(doc))

    def test_15_admit_010_webhook_failure_policy_ignore(self) -> None:
        doc = "apiVersion: admissionregistration.k8s.io/v1\nkind: ValidatingWebhookConfiguration\nmetadata:\n  name: w1\n  annotations:\n    cert-manager.io/inject-ca-from: ns/cert\nwebhooks:\n  - name: w.example.com\n    failurePolicy: Ignore\n    timeoutSeconds: 5\n    sideEffects: None\n    admissionReviewVersions: [\"v1\"]\n    namespaceSelector:\n      matchExpressions:\n        - key: kubernetes.io/metadata.name\n          operator: NotIn\n          values: [\"kube-system\"]\n"
        self.assertIn("ADMIT-010", self._ids(doc))

    def test_16_admit_011_webhook_timeout_too_high(self) -> None:
        doc = "apiVersion: admissionregistration.k8s.io/v1\nkind: MutatingWebhookConfiguration\nmetadata:\n  name: w2\n  annotations:\n    cert-manager.io/inject-ca-from: ns/cert\nwebhooks:\n  - name: w.example.com\n    failurePolicy: Fail\n    timeoutSeconds: 30\n    sideEffects: None\n    admissionReviewVersions: [\"v1\"]\n    namespaceSelector:\n      matchExpressions:\n        - key: kubernetes.io/metadata.name\n          operator: NotIn\n          values: [\"kube-system\"]\n"
        self.assertIn("ADMIT-011", self._ids(doc))

    def test_17_admit_012_webhook_missing_kube_system_exclusion(self) -> None:
        doc = "apiVersion: admissionregistration.k8s.io/v1\nkind: ValidatingWebhookConfiguration\nmetadata:\n  name: w3\n  annotations:\n    cert-manager.io/inject-ca-from: ns/cert\nwebhooks:\n  - name: w.example.com\n    failurePolicy: Fail\n    timeoutSeconds: 5\n    sideEffects: None\n    admissionReviewVersions: [\"v1\"]\n"
        self.assertIn("ADMIT-012", self._ids(doc))

    def test_18_admit_012_webhook_wildcard_scope(self) -> None:
        doc = "apiVersion: admissionregistration.k8s.io/v1\nkind: ValidatingWebhookConfiguration\nmetadata:\n  name: w3b\n  annotations:\n    cert-manager.io/inject-ca-from: ns/cert\nwebhooks:\n  - name: w.example.com\n    failurePolicy: Fail\n    timeoutSeconds: 5\n    sideEffects: None\n    admissionReviewVersions: [\"v1\"]\n    namespaceSelector:\n      matchExpressions:\n        - key: kubernetes.io/metadata.name\n          operator: NotIn\n          values: [\"kube-system\"]\n    rules:\n      - apiGroups: [\"*\"]\n        resources: [\"*\"]\n"
        self.assertIn("ADMIT-012", self._ids(doc))

    def test_19_admit_013_webhook_plaintext_http_url(self) -> None:
        doc = "apiVersion: admissionregistration.k8s.io/v1\nkind: ValidatingWebhookConfiguration\nmetadata:\n  name: w4\nwebhooks:\n  - name: w.example.com\n    failurePolicy: Fail\n    timeoutSeconds: 5\n    sideEffects: None\n    admissionReviewVersions: [\"v1\"]\n    clientConfig:\n      url: http://webhook.internal/validate\n"
        self.assertIn("ADMIT-013", self._ids(doc))

    def test_20_admit_013_webhook_missing_cabundle(self) -> None:
        doc = "apiVersion: admissionregistration.k8s.io/v1\nkind: ValidatingWebhookConfiguration\nmetadata:\n  name: w4b\nwebhooks:\n  - name: w.example.com\n    failurePolicy: Fail\n    timeoutSeconds: 5\n    sideEffects: None\n    admissionReviewVersions: [\"v1\"]\n    clientConfig:\n      service:\n        name: svc\n"
        self.assertIn("ADMIT-013", self._ids(doc))

    def test_21_admit_014_webhook_bad_side_effects(self) -> None:
        doc = "apiVersion: admissionregistration.k8s.io/v1\nkind: ValidatingWebhookConfiguration\nmetadata:\n  name: w5\n  annotations:\n    cert-manager.io/inject-ca-from: ns/cert\nwebhooks:\n  - name: w.example.com\n    failurePolicy: Fail\n    timeoutSeconds: 5\n    sideEffects: Some\n    admissionReviewVersions: [\"v1beta1\"]\n    namespaceSelector:\n      matchExpressions:\n        - key: kubernetes.io/metadata.name\n          operator: NotIn\n          values: [\"kube-system\"]\n"
        self.assertIn("ADMIT-014", self._ids(doc))

    def test_22_admit_015_namespace_psa_privileged(self) -> None:
        doc = "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: app-ns\n  labels:\n    pod-security.kubernetes.io/enforce: privileged\n"
        self.assertIn("ADMIT-015", self._ids(doc))

    def test_23_admit_016_namespace_psa_baseline(self) -> None:
        doc = "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: app-ns\n  labels:\n    pod-security.kubernetes.io/enforce: baseline\n    pod-security.kubernetes.io/enforce-version: v1.30\n"
        self.assertIn("ADMIT-016", self._ids(doc))

    def test_24_admit_017_namespace_psa_latest_version(self) -> None:
        doc = "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: app-ns\n  labels:\n    pod-security.kubernetes.io/enforce: restricted\n    pod-security.kubernetes.io/enforce-version: latest\n"
        self.assertIn("ADMIT-017", self._ids(doc))

    def test_25_admit_018_rbac_webhook_mutation(self) -> None:
        doc = "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: dev-ops-role\nrules:\n  - apiGroups: [\"admissionregistration.k8s.io\"]\n    resources: [\"validatingwebhookconfigurations\"]\n    verbs: [\"get\", \"delete\", \"patch\"]\n"
        self.assertIn("ADMIT-018", self._ids(doc))

    def test_26_admit_019_kyverno_mutate_privileged_and_generate_nosync(self) -> None:
        doc = "apiVersion: kyverno.io/v1\nkind: ClusterPolicy\nmetadata:\n  name: bad-mut\nspec:\n  validationFailureAction: Enforce\n  rules:\n    - name: m1\n      mutate:\n        patchStrategicMerge:\n          spec:\n            containers:\n              - securityContext:\n                  privileged: true\n"
        self.assertIn("ADMIT-019", self._ids(doc))
        doc2 = "apiVersion: kyverno.io/v1\nkind: ClusterPolicy\nmetadata:\n  name: bad-gen\nspec:\n  validationFailureAction: Enforce\n  rules:\n    - name: g1\n      generate:\n        synchronize: false\n        kind: NetworkPolicy\n"
        self.assertIn("ADMIT-019", self._ids(doc2))

    def test_27_admit_020_admission_deployment_single_replica(self) -> None:
        doc = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: kyverno-admission-controller\nspec:\n  replicas: 1\n  template:\n    spec:\n      containers:\n        - name: kyverno\n"
        self.assertIn("ADMIT-020", self._ids(doc))

    def test_28_hardened_k8s_baseline_zero_findings(self) -> None:
        self.assertEqual(admit.audit_k8s_admission_text(HARDENED_K8S_MANIFEST), [])

    def test_29_kube_system_namespace_psa_exempt(self) -> None:
        doc = "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: kube-system\n"
        self.assertEqual(admit.audit_k8s_admission_text(doc), [])

    def test_30_admit_catalog_exactly_20_rules(self) -> None:
        self.assertEqual(len(admit.ADMIT_RULE_CATALOG), 20)
        for i in range(1, 21):
            self.assertIn(f"ADMIT-{i:03d}", admit.ADMIT_RULE_CATALOG)


class TestPillar2OAuth21Session(unittest.TestCase):
    """Tests 31-58: OAUTH-001..OAUTH-020 + hardened baselines & variations."""

    def _audit(self, overrides: dict) -> set[str]:
        cfg = copy.deepcopy(HARDENED_OAUTH_CONFIG)
        cfg.update(overrides)
        return {f.rule_id for f in oauth.audit_oauth21_text(json.dumps(cfg, indent=2))}

    def test_31_hardened_oauth_baseline_zero_findings(self) -> None:
        self.assertEqual(oauth.audit_oauth21_text(json.dumps(HARDENED_OAUTH_CONFIG, indent=2)), [])

    def test_32_oauth_001_implicit_grant(self) -> None:
        self.assertIn("OAUTH-001", self._audit({"grant_types": ["authorization_code", "implicit"]}))

    def test_33_oauth_001_token_response_type(self) -> None:
        self.assertIn("OAUTH-001", self._audit({"response_types": ["token"]}))

    def test_34_oauth_002_ropc_password_grant(self) -> None:
        self.assertIn("OAUTH-002", self._audit({"grant_types": ["authorization_code", "password"]}))

    def test_35_oauth_003_pkce_disabled(self) -> None:
        self.assertIn("OAUTH-003", self._audit({"require_pkce": False}))

    def test_36_oauth_003_pkce_plain_method(self) -> None:
        self.assertIn("OAUTH-003", self._audit({"code_challenge_methods_supported": ["S256", "plain"]}))

    def test_37_oauth_004_wildcard_redirect_uri(self) -> None:
        self.assertIn("OAUTH-004", self._audit({"redirect_uris": ["https://*.example.com/cb"]}))

    def test_38_oauth_004_non_loopback_http_redirect(self) -> None:
        self.assertIn("OAUTH-004", self._audit({"redirect_uris": ["http://app.example.com/cb"]}))

    def test_39_oauth_004_loopback_http_redirect_allowed(self) -> None:
        self.assertNotIn("OAUTH-004", self._audit({"redirect_uris": ["http://127.0.0.1:8080/cb"]}))

    def test_40_oauth_005_missing_sender_constrained_tokens(self) -> None:
        self.assertIn("OAUTH-005", self._audit({"dpop": {"enabled": False}, "mtls_token_binding": False}))

    def test_41_oauth_005_mtls_satisfies_sender_constraint(self) -> None:
        self.assertNotIn("OAUTH-005", self._audit({"dpop": {"enabled": False}, "mtls_token_binding": True}))

    def test_42_oauth_006_dpop_replay_protection_weak(self) -> None:
        self.assertIn("OAUTH-006", self._audit({"dpop": {"enabled": True, "nonce_required": False, "jti_replay_cache": True, "max_clock_skew_seconds": 30}}))

    def test_43_oauth_006_dpop_clock_skew_excessive(self) -> None:
        self.assertIn("OAUTH-006", self._audit({"dpop": {"enabled": True, "nonce_required": True, "jti_replay_cache": True, "max_clock_skew_seconds": 300}}))

    def test_44_oauth_007_refresh_rotation_disabled(self) -> None:
        self.assertIn("OAUTH-007", self._audit({"refresh_token_rotation": False}))

    def test_45_oauth_008_refresh_reuse_detection_disabled(self) -> None:
        self.assertIn("OAUTH-008", self._audit({"refresh_token_reuse_detection": False}))

    def test_46_oauth_009_excessive_access_token_ttl(self) -> None:
        self.assertIn("OAUTH-009", self._audit({"access_token_ttl_seconds": 3600}))

    def test_47_oauth_010_excessive_refresh_token_ttl(self) -> None:
        self.assertIn("OAUTH-010", self._audit({"refresh_token_ttl_seconds": 7776000}))

    def test_48_oauth_010_missing_refresh_idle_ttl(self) -> None:
        self.assertIn("OAUTH-010", self._audit({"refresh_token_idle_ttl_seconds": 0}))

    def test_49_oauth_011_jwt_alg_none(self) -> None:
        self.assertIn("OAUTH-011", self._audit({"jwt_signing_algs": ["none"]}))

    def test_50_oauth_011_jwt_alg_hs256(self) -> None:
        self.assertIn("OAUTH-011", self._audit({"jwt_signing_algs": ["HS256"]}))

    def test_51_oauth_012_jwt_verify_aud_disabled(self) -> None:
        self.assertIn("OAUTH-012", self._audit({"jwt_validation": {"verify_iss": True, "verify_aud": False, "verify_exp": True, "expected_audience": "api"}}))

    def test_52_oauth_013_cookie_missing_httponly(self) -> None:
        self.assertIn("OAUTH-013", self._audit({"session_cookie": {"name": "__Host-s", "http_only": False, "secure": True, "same_site": "Strict"}}))

    def test_53_oauth_014_cookie_missing_secure_and_host_prefix(self) -> None:
        self.assertIn("OAUTH-014", self._audit({"session_cookie": {"name": "sid", "http_only": True, "secure": False, "same_site": "Strict"}}))

    def test_54_oauth_015_cookie_samesite_none(self) -> None:
        self.assertIn("OAUTH-015", self._audit({"session_cookie": {"name": "__Host-s", "http_only": True, "secure": True, "same_site": "None"}}))

    def test_55_oauth_016_oidc_http_jwks(self) -> None:
        self.assertIn("OAUTH-016", self._audit({"jwks_uri": "http://auth.example.com/jwks.json"}))

    def test_56_oauth_017_static_client_secret(self) -> None:
        self.assertIn("OAUTH-017", self._audit({"token_endpoint_auth_method": "client_secret_post", "client_secret": "hardcoded_sample_secret_value"}))

    def test_57_oauth_018_missing_state_or_iss(self) -> None:
        self.assertIn("OAUTH-018", self._audit({"require_state": False}))
        self.assertIn("OAUTH-018", self._audit({"authorization_response_iss_parameter_supported": False}))

    def test_58_oauth_019_missing_backchannel_logout(self) -> None:
        self.assertIn("OAUTH-019", self._audit({"backchannel_logout_session_required": False}))

    def test_59_oauth_020_wildcard_scope_and_missing_par(self) -> None:
        self.assertIn("OAUTH-020", self._audit({"scopes": ["openid", "admin:*"]}))
        self.assertIn("OAUTH-020", self._audit({"require_pushed_authorization_requests": False}))

    def test_60_oauth_catalog_exactly_20_rules(self) -> None:
        self.assertEqual(len(oauth.OAUTH_RULE_CATALOG), 20)
        for i in range(1, 21):
            self.assertIn(f"OAUTH-{i:03d}", oauth.OAUTH_RULE_CATALOG)


class TestPillar3MultiRegionDR(unittest.TestCase):
    """Tests 61-92: MRDR-001..MRDR-020 (Terraform HCL + JSON) & hardened baselines."""

    def _ids_hcl(self, tf: str) -> set[str]:
        return {f.rule_id for f in mrdr.audit_multiregion_dr_text(tf)}

    def _ids_json(self, overrides: dict) -> set[str]:
        cfg = copy.deepcopy(HARDENED_DR_JSON)
        for k, v in overrides.items():
            if isinstance(v, dict) and isinstance(cfg.get(k), dict):
                cfg[k].update(v)
            else:
                cfg[k] = v
        return {f.rule_id for f in mrdr.audit_multiregion_dr_text(json.dumps(cfg, indent=2))}

    def test_61_hardened_dr_terraform_zero_findings(self) -> None:
        self.assertEqual(mrdr.audit_multiregion_dr_text(HARDENED_DR_TERRAFORM), [])

    def test_62_hardened_dr_json_zero_findings(self) -> None:
        self.assertEqual(mrdr.audit_multiregion_dr_text(json.dumps(HARDENED_DR_JSON, indent=2)), [])

    def test_63_mrdr_001_s3_object_lock_missing_hcl(self) -> None:
        tf = 'resource "aws_s3_bucket" "dr_backup_bucket" {\n  bucket = "b"\n  object_lock_enabled = false\n}\n'
        self.assertIn("MRDR-001", self._ids_hcl(tf))

    def test_64_mrdr_002_s3_object_lock_governance_hcl(self) -> None:
        tf = 'resource "aws_s3_bucket_object_lock_configuration" "l" {\n  rule {\n    default_retention {\n      mode = "GOVERNANCE"\n      days = 90\n    }\n  }\n}\n'
        self.assertIn("MRDR-002", self._ids_hcl(tf))

    def test_65_mrdr_003_s3_object_lock_short_retention_hcl(self) -> None:
        tf = 'resource "aws_s3_bucket_object_lock_configuration" "l" {\n  rule {\n    default_retention {\n      mode = "COMPLIANCE"\n      days = 7\n    }\n  }\n}\n'
        self.assertIn("MRDR-003", self._ids_hcl(tf))

    def test_66_mrdr_004_iam_bypass_governance_hcl(self) -> None:
        tf = 'resource "aws_iam_policy" "bad" {\n  policy = "{\\"Effect\\":\\"Allow\\",\\"Action\\":\\"s3:BypassGovernanceRetention\\"}"\n}\n'
        self.assertIn("MRDR-004", self._ids_hcl(tf))

    def test_67_mrdr_005_s3_versioning_suspended_hcl(self) -> None:
        tf = 'resource "aws_s3_bucket_versioning" "v" {\n  versioning_configuration {\n    status = "Suspended"\n    mfa_delete = "Enabled"\n  }\n}\n'
        self.assertIn("MRDR-005", self._ids_hcl(tf))

    def test_68_mrdr_006_s3_mfa_delete_disabled_hcl(self) -> None:
        tf = 'resource "aws_s3_bucket_versioning" "primary_backup" {\n  versioning_configuration {\n    status = "Enabled"\n    mfa_delete = "Disabled"\n  }\n}\n'
        self.assertIn("MRDR-006", self._ids_hcl(tf))

    def test_69_mrdr_007_crr_disabled_hcl(self) -> None:
        tf = 'resource "aws_s3_bucket_replication_configuration" "crr" {\n  rule {\n    status = "Disabled"\n    destination {\n      account = "444455556666"\n      access_control_translation { owner = "Destination" }\n    }\n  }\n}\n'
        self.assertIn("MRDR-007", self._ids_hcl(tf))

    def test_70_mrdr_008_crr_same_account_hcl(self) -> None:
        tf = 'resource "aws_s3_bucket_replication_configuration" "crr" {\n  rule {\n    status = "Enabled"\n    destination {\n      bucket = "arn:aws:s3:::west"\n    }\n  }\n}\n'
        self.assertIn("MRDR-008", self._ids_hcl(tf))

    def test_71_mrdr_009_kms_missing_multi_region_hcl(self) -> None:
        tf = 'resource "aws_kms_key" "k" {\n  multi_region = false\n  enable_key_rotation = true\n}\n'
        self.assertIn("MRDR-009", self._ids_hcl(tf))

    def test_72_mrdr_010_kms_rotation_disabled_hcl(self) -> None:
        tf = 'resource "aws_kms_key" "k" {\n  multi_region = true\n  enable_key_rotation = false\n}\n'
        self.assertIn("MRDR-010", self._ids_hcl(tf))

    def test_73_mrdr_011_kms_wildcard_principal_hcl(self) -> None:
        tf = 'resource "aws_kms_key" "k" {\n  multi_region = true\n  enable_key_rotation = true\n  policy = "{\\"Principal\\":\\"*\\",\\"Action\\":\\"kms:*\\"}"\n}\n'
        self.assertIn("MRDR-011", self._ids_hcl(tf))

    def test_74_mrdr_012_backup_vault_lock_short_hcl(self) -> None:
        tf = 'resource "aws_backup_vault_lock_configuration" "vl" {\n  min_retention_days = 7\n  changeable_for_days = 3\n}\n'
        self.assertIn("MRDR-012", self._ids_hcl(tf))

    def test_75_mrdr_013_backup_vault_policy_delete_allowed_hcl(self) -> None:
        tf = 'resource "aws_backup_vault_policy" "vp" {\n  policy = "{\\"Effect\\":\\"Allow\\",\\"Action\\":\\"backup:DeleteRecoveryPoint\\"}"\n}\n'
        self.assertIn("MRDR-013", self._ids_hcl(tf))

    def test_76_mrdr_014_rds_unencrypted_hcl(self) -> None:
        tf = 'resource "aws_rds_cluster" "db" {\n  global_cluster_identifier = "g1"\n  storage_encrypted = false\n  deletion_protection = true\n  backup_retention_period = 14\n}\n'
        self.assertIn("MRDR-014", self._ids_hcl(tf))

    def test_77_mrdr_015_rds_no_global_cluster_hcl(self) -> None:
        tf = 'resource "aws_rds_cluster" "db" {\n  storage_encrypted = true\n  deletion_protection = true\n  backup_retention_period = 30\n}\n'
        self.assertIn("MRDR-015", self._ids_hcl(tf))

    def test_78_mrdr_016_dynamodb_missing_pitr_and_replica_hcl(self) -> None:
        tf = 'resource "aws_dynamodb_table" "t" {\n  name = "t"\n  deletion_protection_enabled = false\n}\n'
        self.assertIn("MRDR-016", self._ids_hcl(tf))

    def test_79_mrdr_017_rpo_rto_sla_violation_json(self) -> None:
        self.assertIn("MRDR-017", self._ids_json({"rpo_minutes": 45}))
        self.assertIn("MRDR-017", self._ids_json({"rto_minutes": 180}))

    def test_80_mrdr_018_failover_drill_stale_json(self) -> None:
        self.assertIn("MRDR-018", self._ids_json({"last_failover_drill_days": 120}))
        self.assertIn("MRDR-018", self._ids_json({"failover_drill_verified": False}))

    def test_81_mrdr_019_s3_pab_incomplete_and_aes256_hcl(self) -> None:
        tf = 'resource "aws_s3_bucket_public_access_block" "pab" {\n  block_public_acls = false\n  block_public_policy = true\n  ignore_public_acls = true\n  restrict_public_buckets = true\n}\n'
        self.assertIn("MRDR-019", self._ids_hcl(tf))
        tf2 = 'resource "aws_s3_bucket_server_side_encryption_configuration" "sse" {\n  rule { apply_server_side_encryption_by_default { sse_algorithm = "AES256" } }\n}\n'
        self.assertIn("MRDR-019", self._ids_hcl(tf2))

    def test_82_mrdr_020_tf_backend_unlocked_hcl(self) -> None:
        tf = 'terraform {\n  backend "s3" {\n    bucket = "b"\n    encrypt = false\n  }\n}\n'
        self.assertIn("MRDR-020", self._ids_hcl(tf))

    def test_83_mrdr_020_break_glass_quorum_single_approver_json(self) -> None:
        self.assertIn("MRDR-020", self._ids_json({"break_glass_quorum": {"min_approvers": 1}}))

    def test_84_mrdr_json_object_lock_rules_001_to_006(self) -> None:
        ids = self._ids_json({
            "s3_object_lock": {
                "enabled": False,
                "mode": "GOVERNANCE",
                "retention_days": 10,
                "allow_bypass_governance": True,
                "versioning_enabled": False,
                "mfa_delete_enabled": False,
            }
        })
        for r in ("MRDR-001", "MRDR-002", "MRDR-003", "MRDR-004", "MRDR-005", "MRDR-006"):
            self.assertIn(r, ids)

    def test_85_mrdr_json_crr_same_region_and_account(self) -> None:
        ids = self._ids_json({
            "cross_region_replication": {
                "source_region": "us-east-1",
                "destination_region": "us-east-1",
                "source_account_id": "111122223333",
                "destination_account_id": "111122223333",
            }
        })
        self.assertIn("MRDR-007", ids)
        self.assertIn("MRDR-008", ids)

    def test_86_mrdr_json_kms_rules_009_to_011(self) -> None:
        ids = self._ids_json({"kms_multi_region": {"multi_region": False, "auto_rotation": False, "wildcard_principal": True}})
        self.assertTrue({"MRDR-009", "MRDR-010", "MRDR-011"}.issubset(ids))

    def test_87_mrdr_json_vault_lock_and_db_rules_012_to_016(self) -> None:
        ids = self._ids_json({
            "backup_vault_lock": {"locked": False, "min_retention_days": 5, "allow_delete_recovery_point": True},
            "database_continuity": {"storage_encrypted": False, "cross_region_global_cluster": False, "dynamodb_pitr_enabled": False},
        })
        self.assertTrue({"MRDR-012", "MRDR-013", "MRDR-014", "MRDR-015", "MRDR-016"}.issubset(ids))

    def test_88_mrdr_catalog_exactly_20_rules(self) -> None:
        self.assertEqual(len(mrdr.MRDR_RULE_CATALOG), 20)
        for i in range(1, 21):
            self.assertIn(f"MRDR-{i:03d}", mrdr.MRDR_RULE_CATALOG)


class TestCrossLayerCorrelationAndUnifiedCLI(unittest.TestCase):
    """Tests 89-125: Cross-layer correlation, SARIF 2.1.0, CLI exits, reports, determinism, edge cases."""

    def _mk_finding(self, rule_id: str, pillar: str, sev: str = "HIGH") -> cli.UnifiedFinding:
        return cli.UnifiedFinding(rule_id, pillar, sev, f"Title {rule_id}", "sample.yaml", 10, "ev", "rem", "Cat")

    def test_89_cross_layer_x01_triggers(self) -> None:
        res = cli.correlate_cross_layer([self._mk_finding("ADMIT-010", "KubernetesAdmission"), self._mk_finding("OAUTH-003", "OAuth21Session")])
        self.assertIn("K8SODR-X01", {f.rule_id for f in res})

    def test_90_cross_layer_x02_triggers(self) -> None:
        res = cli.correlate_cross_layer([self._mk_finding("ADMIT-004", "KubernetesAdmission"), self._mk_finding("MRDR-002", "MultiRegionDR")])
        self.assertIn("K8SODR-X02", {f.rule_id for f in res})

    def test_91_cross_layer_x03_triggers(self) -> None:
        res = cli.correlate_cross_layer([self._mk_finding("OAUTH-005", "OAuth21Session"), self._mk_finding("MRDR-008", "MultiRegionDR")])
        self.assertIn("K8SODR-X03", {f.rule_id for f in res})

    def test_92_cross_layer_x04_triggers(self) -> None:
        res = cli.correlate_cross_layer([self._mk_finding("ADMIT-020", "KubernetesAdmission"), self._mk_finding("MRDR-018", "MultiRegionDR")])
        self.assertIn("K8SODR-X04", {f.rule_id for f in res})

    def test_93_cross_layer_x05_triggers(self) -> None:
        res = cli.correlate_cross_layer([self._mk_finding("OAUTH-013", "OAuth21Session"), self._mk_finding("MRDR-009", "MultiRegionDR")])
        self.assertIn("K8SODR-X05", {f.rule_id for f in res})

    def test_94_cross_layer_no_false_trigger_single_pillar(self) -> None:
        res = cli.correlate_cross_layer([self._mk_finding("ADMIT-010", "KubernetesAdmission"), self._mk_finding("ADMIT-004", "KubernetesAdmission")])
        self.assertEqual(res, [])

    def test_95_cross_layer_catalog_exactly_5_rules(self) -> None:
        self.assertEqual(len(cli.CROSS_LAYER_CATALOG), 5)
        for i in range(1, 6):
            self.assertIn(f"K8SODR-X0{i}", cli.CROSS_LAYER_CATALOG)

    def test_96_total_rule_count_is_65(self) -> None:
        total = len(admit.ADMIT_RULE_CATALOG) + len(oauth.OAUTH_RULE_CATALOG) + len(mrdr.MRDR_RULE_CATALOG) + len(cli.CROSS_LAYER_CATALOG)
        self.assertEqual(total, 65)

    def test_97_unified_clean_repo_passes_exit_0(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            (root / "admission.yaml").write_text(HARDENED_K8S_MANIFEST, encoding="utf-8")
            (root / "oauth21.json").write_text(json.dumps(HARDENED_OAUTH_CONFIG, indent=2), encoding="utf-8")
            (root / "dr.tf").write_text(HARDENED_DR_TERRAFORM, encoding="utf-8")
            (root / "dr_sla.json").write_text(json.dumps(HARDENED_DR_JSON, indent=2), encoding="utf-8")
            rc = cli.main(["--target", str(root), "--fail-on", "LOW", "--quiet"])
            self.assertEqual(rc, 0)

    def test_98_unified_vulnerable_repo_fails_exit_2_and_correlates_all_5_chains(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            (root / "bad_k8s.yaml").write_text(
                "apiVersion: kyverno.io/v1\nkind: ClusterPolicy\nmetadata:\n  name: bad\nspec:\n  validationFailureAction: Audit\n  rules:\n    - name: vi\n      verifyImages:\n        - verifyDigest: false\n---\n"
                "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: kyverno-admission\nspec:\n  replicas: 1\n",
                encoding="utf-8",
            )
            bad_oauth = copy.deepcopy(HARDENED_OAUTH_CONFIG)
            bad_oauth["require_pkce"] = False
            bad_oauth["dpop"] = {"enabled": False}
            bad_oauth["session_cookie"]["http_only"] = False
            (root / "bad_oauth.json").write_text(json.dumps(bad_oauth, indent=2), encoding="utf-8")
            bad_dr = copy.deepcopy(HARDENED_DR_JSON)
            bad_dr["s3_object_lock"]["mode"] = "GOVERNANCE"
            bad_dr["cross_region_replication"]["cross_account_isolated"] = False
            bad_dr["kms_multi_region"]["multi_region"] = False
            bad_dr["last_failover_drill_days"] = 200
            (root / "bad_dr.json").write_text(json.dumps(bad_dr, indent=2), encoding="utf-8")

            sarif_p = root / "out.sarif"
            json_p = root / "out.json"
            md_p = root / "out.md"
            rc = cli.main([
                "--target", str(root),
                "--fail-on", "HIGH",
                "--sarif-out", str(sarif_p),
                "--json-out", str(json_p),
                "--md-out", str(md_p),
                "--quiet",
            ])
            self.assertEqual(rc, 2)
            rep = json.loads(json_p.read_text(encoding="utf-8"))
            rids = {f["rule_id"] for f in rep["findings"]}
            for x in ("K8SODR-X01", "K8SODR-X02", "K8SODR-X03", "K8SODR-X04", "K8SODR-X05"):
                self.assertIn(x, rids)
            sarif = json.loads(sarif_p.read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(sarif["$schema"], cli.SARIF_SCHEMA)
            self.assertGreaterEqual(len(sarif["runs"][0]["results"]), len(rep["findings"]))
            self.assertIn("LS-82", md_p.read_text(encoding="utf-8"))

    def test_99_sarif_schema_required_fields(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td) / "bad.yaml"
            p.write_text("apiVersion: v1\nkind: Namespace\nmetadata:\n  name: prod\n", encoding="utf-8")
            rep = cli.run_unified_audit(p)
            sarif = cli.build_sarif_report(rep)
            run = sarif["runs"][0]
            self.assertEqual(run["tool"]["driver"]["name"], cli.TOOL_NAME)
            self.assertEqual(run["tool"]["driver"]["version"], cli.TOOL_VERSION)
            self.assertTrue(len(run["tool"]["driver"]["rules"]) >= 1)
            res0 = run["results"][0]
            self.assertIn("ruleId", res0)
            self.assertIn("level", res0)
            self.assertIn("partialFingerprints", res0)
            self.assertGreaterEqual(res0["locations"][0]["physicalLocation"]["region"]["startLine"], 1)

    def test_100_sarif_level_mapping(self) -> None:
        self.assertEqual(cli._sarif_level("CRITICAL"), "error")
        self.assertEqual(cli._sarif_level("HIGH"), "error")
        self.assertEqual(cli._sarif_level("MEDIUM"), "warning")
        self.assertEqual(cli._sarif_level("LOW"), "note")

    def test_101_cli_nonexistent_target_returns_1(self) -> None:
        err = io.StringIO()
        with redirect_stderr(err):
            rc = cli.main(["--target", "/nonexistent/book158/path"])
        self.assertEqual(rc, 1)
        self.assertIn("ERROR", err.getvalue())

    def test_102_cli_fail_on_none_returns_0_even_with_findings(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td) / "bad.yaml"
            p.write_text("apiVersion: v1\nkind: Namespace\nmetadata:\n  name: prod\n", encoding="utf-8")
            rc = cli.main(["--target", str(p), "--fail-on", "NONE", "--quiet"])
            self.assertEqual(rc, 0)

    def test_103_cli_fail_on_critical_ignores_medium_only(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td) / "med.yaml"
            p.write_text(
                "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: prod\n  labels:\n    pod-security.kubernetes.io/enforce: restricted\n    pod-security.kubernetes.io/enforce-version: latest\n",
                encoding="utf-8",
            )
            self.assertEqual(cli.main(["--target", str(p), "--fail-on", "CRITICAL", "--quiet"]), 0)
            self.assertEqual(cli.main(["--target", str(p), "--fail-on", "MEDIUM", "--quiet"]), 2)

    def test_104_deterministic_sha256_digest_stable(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            (root / "a.yaml").write_text("apiVersion: v1\nkind: Namespace\nmetadata:\n  name: n1\n", encoding="utf-8")
            r1 = cli.run_unified_audit(root)
            r2 = cli.run_unified_audit(root)
            self.assertEqual(r1["deterministic_sha256"], r2["deterministic_sha256"])
            self.assertEqual(len(r1["deterministic_sha256"]), 64)

    def test_105_standalone_admit_cli_json_and_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            clean = pathlib.Path(td) / "clean.yaml"
            clean.write_text(HARDENED_K8S_MANIFEST, encoding="utf-8")
            out = io.StringIO()
            with redirect_stdout(out):
                rc = admit.main([str(clean), "--json"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out.getvalue())["count"], 0)

    def test_106_standalone_oauth_cli_json_and_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bad = pathlib.Path(td) / "bad.json"
            c = copy.deepcopy(HARDENED_OAUTH_CONFIG)
            c["require_pkce"] = False
            bad.write_text(json.dumps(c), encoding="utf-8")
            out = io.StringIO()
            with redirect_stdout(out):
                rc = oauth.main([str(bad), "--json"])
            self.assertEqual(rc, 2)
            self.assertGreaterEqual(json.loads(out.getvalue())["count"], 1)

    def test_107_standalone_mrdr_cli_json_and_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            clean = pathlib.Path(td) / "clean.tf"
            clean.write_text(HARDENED_DR_TERRAFORM, encoding="utf-8")
            out = io.StringIO()
            with redirect_stdout(out):
                rc = mrdr.main([str(clean), "--json"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out.getvalue())["count"], 0)

    def test_108_standalone_clis_return_1_on_missing_file(self) -> None:
        err = io.StringIO()
        with redirect_stderr(err):
            self.assertEqual(admit.main(["/missing/file.yaml"]), 1)
            self.assertEqual(oauth.main(["/missing/file.json"]), 1)
            self.assertEqual(mrdr.main(["/missing/file.tf"]), 1)

    def test_109_malformed_json_gracefully_returns_empty(self) -> None:
        self.assertEqual(oauth.audit_oauth21_text("{not valid json"), [])
        self.assertEqual(mrdr.audit_multiregion_dr_text("{broken json"), [])

    def test_110_empty_and_whitespace_inputs_return_empty(self) -> None:
        self.assertEqual(admit.audit_k8s_admission_text("   \n# comment only\n---"), [])
        self.assertEqual(oauth.audit_oauth21_text(""), [])
        self.assertEqual(mrdr.audit_multiregion_dr_text("   \n"), [])

    def test_111_unrelated_json_not_falsely_audited(self) -> None:
        pkg = json.dumps({"name": "my-web-app", "version": "1.0.0", "scripts": {"build": "vite"}})
        self.assertEqual(oauth.audit_oauth21_text(pkg), [])
        self.assertEqual(mrdr.audit_multiregion_dr_text(pkg), [])

    def test_112_nested_oauth2_wrapper_supported(self) -> None:
        wrapped = json.dumps({"service": "gateway", "oauth2": {"grant_types": ["implicit"]}})
        self.assertIn("OAUTH-001", {f.rule_id for f in oauth.audit_oauth21_text(wrapped)})

    def test_113_nested_dr_policy_wrapper_supported(self) -> None:
        wrapped = json.dumps({"service": "ledger", "dr_policy": {"rpo_minutes": 60, "rto_minutes": 30}})
        self.assertIn("MRDR-017", {f.rule_id for f in mrdr.audit_multiregion_dr_text(wrapped)})

    def test_114_markdown_report_contains_clean_message_when_zero_findings(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td) / "ok.tf"
            p.write_text(HARDENED_DR_TERRAFORM, encoding="utf-8")
            rep = cli.run_unified_audit(p)
            md = cli.render_markdown_report(rep)
            self.assertIn("All 65 deterministic security controls passed", md)

    def test_115_markdown_report_renders_findings_table(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td) / "ns.yaml"
            p.write_text("apiVersion: v1\nkind: Namespace\nmetadata:\n  name: demo\n", encoding="utf-8")
            rep = cli.run_unified_audit(p)
            md = cli.render_markdown_report(rep)
            self.assertIn("ADMIT-015", md)
            self.assertIn("## Findings Detail", md)

    def test_116_system_clusterrole_exempt_from_admit_018(self) -> None:
        doc = "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: system:kyverno-controller\nrules:\n  - apiGroups: [\"admissionregistration.k8s.io\"]\n    resources: [\"validatingwebhookconfigurations\"]\n    verbs: [\"update\", \"patch\"]\n"
        self.assertNotIn("ADMIT-018", {f.rule_id for f in admit.audit_k8s_admission_text(doc)})

    def test_117_iam_explicit_deny_bypass_governance_passes_mrdr_004(self) -> None:
        tf = 'resource "aws_iam_policy" "guardrail" {\n  policy = "{\\"Effect\\":\\"Deny\\",\\"Action\\":\\"s3:BypassGovernanceRetention\\"}"\n}\n'
        self.assertNotIn("MRDR-004", {f.rule_id for f in mrdr.audit_multiregion_dr_text(tf)})

    def test_118_s3_object_lock_years_satisfies_mrdr_003(self) -> None:
        tf = 'resource "aws_s3_bucket_object_lock_configuration" "l" {\n  rule {\n    default_retention {\n      mode = "COMPLIANCE"\n      years = 1\n    }\n  }\n}\n'
        self.assertEqual(mrdr.audit_multiregion_dr_text(tf), [])

    def test_119_webhook_zero_timeout_triggers_admit_011(self) -> None:
        doc = "apiVersion: admissionregistration.k8s.io/v1\nkind: ValidatingWebhookConfiguration\nmetadata:\n  name: w\n  annotations:\n    cert-manager.io/inject-ca-from: a/b\nwebhooks:\n  - name: w.local\n    failurePolicy: Fail\n    timeoutSeconds: 0\n    sideEffects: None\n    admissionReviewVersions: [\"v1\"]\n    namespaceSelector:\n      matchExpressions:\n        - key: kubernetes.io/metadata.name\n          operator: NotIn\n          values: [\"kube-system\"]\n"
        self.assertIn("ADMIT-011", {f.rule_id for f in admit.audit_k8s_admission_text(doc)})

    def test_120_oauth_fragment_in_redirect_uri_triggers_oauth_004(self) -> None:
        cfg = copy.deepcopy(HARDENED_OAUTH_CONFIG)
        cfg["redirect_uris"] = ["https://app.example.com/cb#frag"]
        self.assertIn("OAUTH-004", {f.rule_id for f in oauth.audit_oauth21_text(json.dumps(cfg))})

    def test_121_oauth_wildcard_expected_audience_triggers_oauth_012(self) -> None:
        cfg = copy.deepcopy(HARDENED_OAUTH_CONFIG)
        cfg["jwt_validation"]["expected_audience"] = "*"
        self.assertIn("OAUTH-012", {f.rule_id for f in oauth.audit_oauth21_text(json.dumps(cfg))})

    def test_122_oauth_jwks_cache_ttl_excessive_triggers_oauth_016(self) -> None:
        cfg = copy.deepcopy(HARDENED_OAUTH_CONFIG)
        cfg["jwks_cache_ttl_seconds"] = 172800
        self.assertIn("OAUTH-016", {f.rule_id for f in oauth.audit_oauth21_text(json.dumps(cfg))})

    def test_123_oauth_env_placeholder_secret_not_flagged_with_private_key_jwt(self) -> None:
        cfg = copy.deepcopy(HARDENED_OAUTH_CONFIG)
        cfg["client_secret"] = "${VAULT_CLIENT_SECRET}"
        self.assertNotIn("OAUTH-017", {f.rule_id for f in oauth.audit_oauth21_text(json.dumps(cfg))})

    def test_124_mrdr_backup_vault_lock_short_grace_period_triggers_mrdr_012(self) -> None:
        tf = 'resource "aws_backup_vault_lock_configuration" "vl" {\n  min_retention_days = 90\n  changeable_for_days = 1\n}\n'
        self.assertIn("MRDR-012", {f.rule_id for f in mrdr.audit_multiregion_dr_text(tf)})

    def test_125_findings_sorted_by_severity_descending(self) -> None:
        items = [
            self._mk_finding("ADMIT-002", "KubernetesAdmission", "MEDIUM"),
            self._mk_finding("ADMIT-010", "KubernetesAdmission", "CRITICAL"),
            self._mk_finding("ADMIT-001", "KubernetesAdmission", "HIGH"),
        ]
        ordered = cli._sort_findings(items)
        self.assertEqual([f.severity for f in ordered], ["CRITICAL", "HIGH", "MEDIUM"])


if __name__ == "__main__":
    unittest.main()
