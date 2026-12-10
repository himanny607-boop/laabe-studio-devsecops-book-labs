#!/usr/bin/env python3
"""
test_cicd_k8s_zerotrust_suite.py — Comprehensive 160+ Unit Test Suite
Verifies all 45 zero-trust rules (CICD-001..020, KNET-001..020, ZTX-001..005),
clean vs vulnerable baselines, boundary conditions, YAML/JSON parser edge cases,
OASIS SARIF 2.1.0 output validation, CLI exit codes (0/1/2), and zero-bytecode hygiene.
"""

from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

CODE_DIR = Path(__file__).resolve().parent
if str(CODE_DIR) not in sys.path:
    sys.path.insert(0, str(CODE_DIR))

import cicd_runner_auditor as cicd
import k8s_netpol_auditor as knet
import zerotrust_gate_cli as cli


CLEAN_WORKFLOW = """\
name: Hardened Build and Release
on:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  build-and-release:
    runs-on: ubuntu-latest
    timeout-minutes: 20
    environment: production
    permissions:
      contents: read
      id-token: write
      attestations: write
      packages: write
    steps:
      - name: Harden Runner Egress
        uses: step-security/harden-runner@f4a75cfd619ee5ce8d5b864b0d183aff3c69b55a # v2.13.0
        with:
          egress-policy: block
          allowed-endpoints: >
            github.com:443
            ghcr.io:443
            fulcio.sigstore.dev:443
      - name: Checkout
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with:
          persist-credentials: false
      - name: Build and Push Image
        run: echo "docker push ghcr.io/acme/app:v1.0.0"
      - name: Attest SLSA Level 3 Provenance
        uses: actions/attest-build-provenance@1c608d11d69870c2092266b3f9a6f3abbf17002c # v2.2.0
        with:
          subject-name: ghcr.io/acme/app
      - name: Install Cosign
        uses: sigstore/cosign-installer@d7d6bc7722e3daa8354c50bcb52f4837da5e9b6a # v3.8.0
      - name: Sign Image Keyless
        run: cosign sign --yes ghcr.io/acme/app@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
      - name: Upload Build Metadata
        uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4.6.2
        with:
          name: release-meta
          path: dist/meta.json
          retention-days: 7
"""

CLEAN_OIDC_AWS = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Federated": "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"},
            "Action": "sts:AssumeRoleWithWebIdentity",
            "Condition": {
                "StringEquals": {
                    "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
                    "token.actions.githubusercontent.com:sub": "repo:acme/payments:environment:production",
                }
            },
        }
    ],
}

CLEAN_RUNNER_CONFIG = {
    "runner_group": "prod-ephemeral-arc",
    "ephemeral": True,
    "egress_policy": "block",
}

CLEAN_K8S_BUNDLE = """\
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
  name: allow-dns-coredns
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
apiVersion: projectcalico.org/v3
kind: GlobalNetworkPolicy
metadata:
  name: deny-cloud-imds
spec:
  tier: security
  order: 100
  selector: all()
  types:
    - Egress
  egress:
    - action: Deny
      destination:
        nets:
          - 169.254.169.254/32
---
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: payments-l7-fqdn
  namespace: payments
spec:
  endpointSelector:
    matchLabels:
      app: checkout-api
  ingress:
    - fromEndpoints:
        - matchLabels:
            app: api-gateway
      toPorts:
        - ports:
            - port: "8443"
              protocol: TCP
          rules:
            http:
              - method: "POST"
                path: "/v1/charges"
  egress:
    - toEndpoints:
        - matchLabels:
            k8s:io.kubernetes.pod.namespace: kube-system
            k8s-app: kube-dns
      toPorts:
        - ports:
            - port: "53"
              protocol: UDP
          rules:
            dns:
              - matchPattern: "api.stripe.com"
    - toFQDNs:
        - matchName: "api.stripe.com"
      toPorts:
        - ports:
            - port: "443"
              protocol: TCP
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: checkout-api
  namespace: payments
spec:
  template:
    spec:
      hostNetwork: false
      hostPID: false
      hostIPC: false
      containers:
        - name: api
          image: ghcr.io/acme/checkout@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
---
apiVersion: v1
kind: Service
metadata:
  name: checkout-api
  namespace: payments
spec:
  type: ClusterIP
  ports:
    - port: 8443
---
apiVersion: v1
kind: CiliumConfig
metadata:
  name: cilium-prod-config
encryption:
  enabled: true
  type: wireguard
hubble:
  enabled: true
"""


def _rule_ids(findings: list) -> set[str]:
    return {f.rule_id for f in findings}


class TestCICDRulesCICD001To010(unittest.TestCase):
    """Tests covering CICD-001 through CICD-010 (Pinning, Permissions, Fork-PR, Injection)."""

    def test_clean_workflow_passes_all_20_rules(self) -> None:
        findings = cicd.audit_workflow_text(CLEAN_WORKFLOW, "clean.yml")
        self.assertEqual(findings, [])

    def test_cicd001_detects_mutable_version_tag(self) -> None:
        wf = CLEAN_WORKFLOW.replace(
            "actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683",
            "actions/checkout@v4",
        )
        self.assertIn("CICD-001", _rule_ids(cicd.audit_workflow_text(wf)))

    def test_cicd001_detects_branch_ref_main(self) -> None:
        wf = CLEAN_WORKFLOW.replace(
            "sigstore/cosign-installer@d7d6bc7722e3daa8354c50bcb52f4837da5e9b6a",
            "sigstore/cosign-installer@main",
        )
        self.assertIn("CICD-001", _rule_ids(cicd.audit_workflow_text(wf)))

    def test_cicd001_detects_short_sha_ref(self) -> None:
        wf = CLEAN_WORKFLOW.replace(
            "actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683",
            "actions/checkout@11bd71901b",
        )
        self.assertIn("CICD-001", _rule_ids(cicd.audit_workflow_text(wf)))

    def test_cicd001_allows_local_relative_action(self) -> None:
        wf = """\
on: push
permissions: {}
jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: step-security/harden-runner@f4a75cfd619ee5ce8d5b864b0d183aff3c69b55a
        with:
          egress-policy: block
      - uses: ./.github/actions/local-helper
"""
        self.assertNotIn("CICD-001", _rule_ids(cicd.audit_workflow_text(wf)))

    def test_cicd002_detects_missing_top_level_permissions(self) -> None:
        wf = """\
on: push
jobs:
  lint:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: step-security/harden-runner@f4a75cfd619ee5ce8d5b864b0d183aff3c69b55a
        with:
          egress-policy: block
      - run: echo ok
"""
        self.assertIn("CICD-002", _rule_ids(cicd.audit_workflow_text(wf)))

    def test_cicd002_accepts_empty_top_level_permissions(self) -> None:
        wf = """\
on: push
permissions: {}
jobs:
  lint:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: step-security/harden-runner@f4a75cfd619ee5ce8d5b864b0d183aff3c69b55a
        with:
          egress-policy: block
      - run: echo ok
"""
        self.assertNotIn("CICD-002", _rule_ids(cicd.audit_workflow_text(wf)))

    def test_cicd003_detects_permissions_write_all(self) -> None:
        wf = CLEAN_WORKFLOW.replace("permissions:\n  contents: read", "permissions: write-all")
        self.assertIn("CICD-003", _rule_ids(cicd.audit_workflow_text(wf)))

    def test_cicd003_detects_broad_top_level_writes(self) -> None:
        wf = CLEAN_WORKFLOW.replace(
            "permissions:\n  contents: read",
            "permissions:\n  contents: write\n  packages: write\n  issues: write",
        )
        self.assertIn("CICD-003", _rule_ids(cicd.audit_workflow_text(wf)))

    def test_cicd003_detects_actions_write_at_top_level(self) -> None:
        wf = CLEAN_WORKFLOW.replace(
            "permissions:\n  contents: read",
            "permissions:\n  actions: write",
        )
        self.assertIn("CICD-003", _rule_ids(cicd.audit_workflow_text(wf)))

    def test_cicd004_detects_checkout_without_persist_credentials_false(self) -> None:
        wf = CLEAN_WORKFLOW.replace("          persist-credentials: false\n", "")
        self.assertIn("CICD-004", _rule_ids(cicd.audit_workflow_text(wf)))

    def test_cicd004_detects_checkout_with_persist_credentials_true(self) -> None:
        wf = CLEAN_WORKFLOW.replace("persist-credentials: false", "persist-credentials: true")
        self.assertIn("CICD-004", _rule_ids(cicd.audit_workflow_text(wf)))

    def test_cicd005_detects_unpinned_docker_action(self) -> None:
        wf = """\
on: push
permissions: {}
jobs:
  scan:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: step-security/harden-runner@f4a75cfd619ee5ce8d5b864b0d183aff3c69b55a
        with:
          egress-policy: block
      - uses: docker://alpine:3.20
"""
        self.assertIn("CICD-005", _rule_ids(cicd.audit_workflow_text(wf)))

    def test_cicd005_allows_digest_pinned_docker_action(self) -> None:
        wf = """\
on: push
permissions: {}
jobs:
  scan:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: step-security/harden-runner@f4a75cfd619ee5ce8d5b864b0d183aff3c69b55a
        with:
          egress-policy: block
      - uses: docker://alpine@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
"""
        self.assertNotIn("CICD-005", _rule_ids(cicd.audit_workflow_text(wf)))

    def test_cicd005_detects_unpinned_job_container(self) -> None:
        wf = """\
on: push
permissions: {}
jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    container: python:3.12-slim
    steps:
      - uses: step-security/harden-runner@f4a75cfd619ee5ce8d5b864b0d183aff3c69b55a
        with:
          egress-policy: block
      - run: python3 --version
"""
        self.assertIn("CICD-005", _rule_ids(cicd.audit_workflow_text(wf)))

    def test_cicd005_detects_unpinned_service_image(self) -> None:
        wf = """\
on: push
permissions: {}
jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    services:
      postgres:
        image: postgres:16
    steps:
      - uses: step-security/harden-runner@f4a75cfd619ee5ce8d5b864b0d183aff3c69b55a
        with:
          egress-policy: block
      - run: echo ok
"""
        self.assertIn("CICD-005", _rule_ids(cicd.audit_workflow_text(wf)))

    def test_cicd006_detects_missing_timeout_minutes(self) -> None:
        wf = CLEAN_WORKFLOW.replace("    timeout-minutes: 20\n", "")
        self.assertIn("CICD-006", _rule_ids(cicd.audit_workflow_text(wf)))

    def test_cicd006_skips_reusable_workflow_caller_job(self) -> None:
        wf = """\
on: push
permissions: {}
jobs:
  call-reusable:
    uses: acme/shared/.github/workflows/ci.yml@11bd71901bbe5b1630ceea73d27597364c9af683
"""
        self.assertNotIn("CICD-006", _rule_ids(cicd.audit_workflow_text(wf)))

    def test_cicd007_detects_pull_request_target_with_head_sha_checkout(self) -> None:
        wf = """\
on:
  pull_request_target:
    types: [opened]
permissions:
  contents: read
jobs:
  pr:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: step-security/harden-runner@f4a75cfd619ee5ce8d5b864b0d183aff3c69b55a
        with:
          egress-policy: block
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          ref: ${{ github.event.pull_request.head.sha }}
          persist-credentials: false
"""
        self.assertIn("CICD-007", _rule_ids(cicd.audit_workflow_text(wf)))

    def test_cicd007_detects_pull_request_target_with_head_ref(self) -> None:
        wf = """\
on: [pull_request_target]
permissions: {}
jobs:
  pr:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: step-security/harden-runner@f4a75cfd619ee5ce8d5b864b0d183aff3c69b55a
        with:
          egress-policy: block
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          ref: ${{ github.head_ref }}
          persist-credentials: false
"""
        self.assertIn("CICD-007", _rule_ids(cicd.audit_workflow_text(wf)))

    def test_cicd007_allows_pull_request_target_without_untrusted_checkout(self) -> None:
        wf = """\
on:
  pull_request_target:
    types: [opened]
permissions:
  pull-requests: write
jobs:
  label:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - uses: step-security/harden-runner@f4a75cfd619ee5ce8d5b864b0d183aff3c69b55a
        with:
          egress-policy: block
      - run: echo "labeling PR metadata only"
"""
        self.assertNotIn("CICD-007", _rule_ids(cicd.audit_workflow_text(wf)))

    def test_cicd008_detects_issue_title_interpolation_in_run(self) -> None:
        wf = """\
on: issues
permissions: {}
jobs:
  triage:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - uses: step-security/harden-runner@f4a75cfd619ee5ce8d5b864b0d183aff3c69b55a
        with:
          egress-policy: block
      - run: echo "${{ github.event.issue.title }}"
"""
        self.assertIn("CICD-008", _rule_ids(cicd.audit_workflow_text(wf)))

    def test_cicd008_detects_comment_body_interpolation(self) -> None:
        wf = """\
on: issue_comment
permissions: {}
jobs:
  triage:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - uses: step-security/harden-runner@f4a75cfd619ee5ce8d5b864b0d183aff3c69b55a
        with:
          egress-policy: block
      - run: |
          python3 -c 'print("${{ github.event.comment.body }}")'
"""
        self.assertIn("CICD-008", _rule_ids(cicd.audit_workflow_text(wf)))

    def test_cicd008_allows_safe_env_var_binding(self) -> None:
        wf = """\
on: issues
permissions: {}
jobs:
  triage:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - uses: step-security/harden-runner@f4a75cfd619ee5ce8d5b864b0d183aff3c69b55a
        with:
          egress-policy: block
      - name: Safe Env Binding
        env:
          ISSUE_TITLE: ${{ github.event.issue.title }}
        run: printf '%s\\n' "$ISSUE_TITLE"
"""
        self.assertNotIn("CICD-008", _rule_ids(cicd.audit_workflow_text(wf)))

    def test_cicd009_detects_unverified_workflow_run_download(self) -> None:
        wf = """\
on:
  workflow_run:
    workflows: ["PR Build"]
    types: [completed]
permissions: {}
jobs:
  process:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: step-security/harden-runner@f4a75cfd619ee5ce8d5b864b0d183aff3c69b55a
        with:
          egress-policy: block
      - uses: actions/download-artifact@fa0a91b85d4f404e444e00e005971372dc801d16
"""
        self.assertIn("CICD-009", _rule_ids(cicd.audit_workflow_text(wf)))

    def test_cicd009_allows_workflow_run_with_sha256_verification(self) -> None:
        wf = """\
on:
  workflow_run:
    workflows: ["PR Build"]
    types: [completed]
permissions: {}
jobs:
  process:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: step-security/harden-runner@f4a75cfd619ee5ce8d5b864b0d183aff3c69b55a
        with:
          egress-policy: block
      - uses: actions/download-artifact@fa0a91b85d4f404e444e00e005971372dc801d16
      - run: sha256sum -c checksums.txt
"""
        self.assertNotIn("CICD-009", _rule_ids(cicd.audit_workflow_text(wf)))

    def test_cicd010_detects_secrets_inherit(self) -> None:
        wf = """\
on: push
permissions: {}
jobs:
  call-ci:
    uses: acme/shared/.github/workflows/build.yml@11bd71901bbe5b1630ceea73d27597364c9af683
    secrets: inherit
"""
        self.assertIn("CICD-010", _rule_ids(cicd.audit_workflow_text(wf)))

    def test_cicd010_allows_explicit_secrets_mapping(self) -> None:
        wf = """\
on: push
permissions: {}
jobs:
  call-ci:
    uses: acme/shared/.github/workflows/build.yml@11bd71901bbe5b1630ceea73d27597364c9af683
    secrets:
      DEPLOY_TOKEN: ${{ secrets.DEPLOY_TOKEN }}
"""
        self.assertNotIn("CICD-010", _rule_ids(cicd.audit_workflow_text(wf)))


class TestCICDRulesCICD011To020(unittest.TestCase):
    """Tests covering CICD-011 through CICD-020 (Env Injection, Secrets, OIDC, Runners, SLSA/Cosign)."""

    def test_cicd011_detects_github_env_injection(self) -> None:
        wf = """\
on: pull_request
permissions: {}
jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: step-security/harden-runner@f4a75cfd619ee5ce8d5b864b0d183aff3c69b55a
        with:
          egress-policy: block
      - run: echo "BRANCH=${{ github.head_ref }}" >> $GITHUB_ENV
"""
        self.assertIn("CICD-011", _rule_ids(cicd.audit_workflow_text(wf)))

    def test_cicd011_detects_github_path_injection(self) -> None:
        wf = """\
on: workflow_dispatch
permissions: {}
jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: step-security/harden-runner@f4a75cfd619ee5ce8d5b864b0d183aff3c69b55a
        with:
          egress-policy: block
      - run: echo "${{ inputs.bin_dir }}" >> "$GITHUB_PATH"
"""
        self.assertIn("CICD-011", _rule_ids(cicd.audit_workflow_text(wf)))

    def test_cicd012_detects_aws_akia_hardcoded_key(self) -> None:
        wf = CLEAN_WORKFLOW + "\n      - run: export KEY=" + "AKIA" + "IOSFODNN7EXAMPLE\n"
        self.assertIn("CICD-012", _rule_ids(cicd.audit_workflow_text(wf)))

    def test_cicd012_detects_github_pat_literal(self) -> None:
        wf = CLEAN_WORKFLOW + "\n      - run: export TOK=" + "ghp_" + "1234567890abcdef1234567890abcdef1234\n"
        self.assertIn("CICD-012", _rule_ids(cicd.audit_workflow_text(wf)))

    def test_cicd012_detects_secret_echo_leak(self) -> None:
        wf = CLEAN_WORKFLOW + "\n      - run: echo ${{ secrets.PROD_DB_PASS }}\n"
        self.assertIn("CICD-012", _rule_ids(cicd.audit_workflow_text(wf)))

    def test_cicd013_detects_static_aws_keys(self) -> None:
        wf = """\
on: push
permissions: {}
jobs:
  deploy:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    environment: prod
    steps:
      - uses: step-security/harden-runner@f4a75cfd619ee5ce8d5b864b0d183aff3c69b55a
        with:
          egress-policy: block
      - env:
          AWS_SECRET_ACCESS_KEY: ${{ secrets.AWS_SECRET_ACCESS_KEY }}
        run: echo ok
"""
        self.assertIn("CICD-013", _rule_ids(cicd.audit_workflow_text(wf)))

    def test_cicd013_detects_static_gcp_sa_key(self) -> None:
        wf = """\
on: push
permissions: {}
jobs:
  deploy:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    environment: prod
    steps:
      - uses: step-security/harden-runner@f4a75cfd619ee5ce8d5b864b0d183aff3c69b55a
        with:
          egress-policy: block
      - env:
          GCP_SA_KEY: ${{ secrets.GCP_SA_KEY }}
        run: echo ok
"""
        self.assertIn("CICD-013", _rule_ids(cicd.audit_workflow_text(wf)))

    def test_cicd014_clean_aws_oidc_trust_policy_passes(self) -> None:
        findings = cicd.audit_oidc_trust_policy(CLEAN_OIDC_AWS, "aws-oidc.json")
        self.assertEqual(findings, [])

    def test_cicd014_detects_wildcard_sub_claim(self) -> None:
        bad = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Condition": {
                        "StringLike": {
                            "token.actions.githubusercontent.com:sub": "repo:acme/*:*",
                            "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
                        }
                    },
                }
            ],
        }
        self.assertIn("CICD-014", _rule_ids(cicd.audit_oidc_trust_policy(bad)))

    def test_cicd014_detects_missing_aud_claim(self) -> None:
        bad = {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Condition": {
                        "StringEquals": {
                            "token.actions.githubusercontent.com:sub": "repo:acme/app:ref:refs/heads/main"
                        }
                    },
                }
            ]
        }
        self.assertIn("CICD-014", _rule_ids(cicd.audit_oidc_trust_policy(bad)))

    def test_cicd014_detects_missing_condition_block(self) -> None:
        bad = {"Statement": [{"Effect": "Allow", "Action": "sts:AssumeRoleWithWebIdentity"}]}
        self.assertIn("CICD-014", _rule_ids(cicd.audit_oidc_trust_policy(bad)))

    def test_cicd014_detects_sub_missing_ref_or_env(self) -> None:
        bad = {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Condition": {
                        "StringEquals": {
                            "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
                            "token.actions.githubusercontent.com:sub": "repo:acme/app",
                        }
                    },
                }
            ]
        }
        self.assertIn("CICD-014", _rule_ids(cicd.audit_oidc_trust_policy(bad)))

    def test_cicd014_detects_weak_gcp_attribute_condition(self) -> None:
        gcp_bad = {"attribute_condition": "assertion.repository == 'acme/payments'"}
        self.assertIn("CICD-014", _rule_ids(cicd.audit_oidc_trust_policy(gcp_bad)))

    def test_cicd014_accepts_strong_gcp_attribute_condition(self) -> None:
        gcp_ok = {
            "attribute_condition": "assertion.repository == 'acme/payments' && assertion.ref == 'refs/heads/main'"
        }
        self.assertEqual(cicd.audit_oidc_trust_policy(gcp_ok), [])

    def test_cicd015_detects_self_hosted_runner_on_pr(self) -> None:
        wf = """\
on: pull_request
permissions: {}
jobs:
  test:
    runs-on: self-hosted
    timeout-minutes: 10
    steps:
      - uses: step-security/harden-runner@f4a75cfd619ee5ce8d5b864b0d183aff3c69b55a
        with:
          egress-policy: block
      - run: echo ok
"""
        self.assertIn("CICD-015", _rule_ids(cicd.audit_workflow_text(wf)))

    def test_cicd015_allows_ephemeral_self_hosted_on_push(self) -> None:
        wf = """\
on: push
permissions: {}
jobs:
  test:
    runs-on: [self-hosted, linux, arc-ephemeral]
    timeout-minutes: 10
    steps:
      - uses: step-security/harden-runner@f4a75cfd619ee5ce8d5b864b0d183aff3c69b55a
        with:
          egress-policy: block
      - run: echo ok
"""
        self.assertNotIn("CICD-015", _rule_ids(cicd.audit_workflow_text(wf)))

    def test_cicd015_detects_persistent_runner_config_json(self) -> None:
        bad = {"runner_group": "legacy", "ephemeral": False, "egress_policy": "block"}
        self.assertIn("CICD-015", _rule_ids(cicd.audit_runner_config(bad)))

    def test_cicd016_detects_missing_egress_firewall_in_workflow(self) -> None:
        wf = """\
on: push
permissions: {}
jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - run: pytest
"""
        self.assertIn("CICD-016", _rule_ids(cicd.audit_workflow_text(wf)))

    def test_cicd016_detects_missing_egress_policy_in_runner_config(self) -> None:
        bad = {"runner_group": "prod", "ephemeral": True, "egress_policy": "audit"}
        self.assertIn("CICD-016", _rule_ids(cicd.audit_runner_config(bad)))

    def test_cicd016_clean_runner_config_passes(self) -> None:
        self.assertEqual(cicd.audit_runner_config(CLEAN_RUNNER_CONFIG), [])

    def test_cicd017_detects_oidc_job_missing_environment(self) -> None:
        wf = CLEAN_WORKFLOW.replace("    environment: production\n", "")
        self.assertIn("CICD-017", _rule_ids(cicd.audit_workflow_text(wf)))

    def test_cicd018_detects_missing_retention_days(self) -> None:
        wf = CLEAN_WORKFLOW.replace("          retention-days: 7\n", "")
        self.assertIn("CICD-018", _rule_ids(cicd.audit_workflow_text(wf)))

    def test_cicd018_detects_excessive_retention_days(self) -> None:
        wf = CLEAN_WORKFLOW.replace("retention-days: 7", "retention-days: 45")
        self.assertIn("CICD-018", _rule_ids(cicd.audit_workflow_text(wf)))

    def test_cicd018_boundary_14_days_allowed(self) -> None:
        wf = CLEAN_WORKFLOW.replace("retention-days: 7", "retention-days: 14")
        self.assertNotIn("CICD-018", _rule_ids(cicd.audit_workflow_text(wf)))

    def test_cicd018_boundary_15_days_flagged(self) -> None:
        wf = CLEAN_WORKFLOW.replace("retention-days: 7", "retention-days: 15")
        self.assertIn("CICD-018", _rule_ids(cicd.audit_workflow_text(wf)))

    def test_cicd019_detects_missing_slsa_provenance_on_release(self) -> None:
        wf = CLEAN_WORKFLOW.replace(
            "uses: actions/attest-build-provenance@1c608d11d69870c2092266b3f9a6f3abbf17002c # v2.2.0",
            "run: echo skipping attestation",
        )
        self.assertIn("CICD-019", _rule_ids(cicd.audit_workflow_text(wf)))

    def test_cicd020_detects_missing_cosign_signing_on_release(self) -> None:
        wf = CLEAN_WORKFLOW.replace("sigstore/cosign-installer", "acme/noop").replace("cosign sign", "echo nosign")
        self.assertIn("CICD-020", _rule_ids(cicd.audit_workflow_text(wf)))

    def test_cicd_scoring_grade_boundaries(self) -> None:
        self.assertEqual(cicd.compute_score_and_grade([]), (100, "A"))
        low_f = [cicd._make_finding("CICD-006", "a.yml", 1, "m")]
        self.assertEqual(cicd.compute_score_and_grade(low_f), (97, "A"))
        crit_f = [
            cicd._make_finding("CICD-007", "a.yml", 1, "m"),
            cicd._make_finding("CICD-008", "a.yml", 2, "m"),
            cicd._make_finding("CICD-012", "a.yml", 3, "m"),
        ]
        score, grade = cicd.compute_score_and_grade(crit_f)
        self.assertEqual(score, 46)
        self.assertEqual(grade, "F")

    def test_cicd_rule_catalog_has_exact_20_rules(self) -> None:
        self.assertEqual(len(cicd.RULE_CATALOG), 20)
        for i in range(1, 21):
            self.assertIn(f"CICD-{i:03d}", cicd.RULE_CATALOG)


class TestK8sYAMLParser(unittest.TestCase):
    """Tests for the zero-dependency YAML/JSON multi-document parser."""

    def test_parse_multi_document_yaml(self) -> None:
        docs = knet.parse_yaml_documents(CLEAN_K8S_BUNDLE)
        self.assertEqual(len(docs), 7)
        kinds = [d["kind"] for _, d in docs]
        self.assertEqual(
            kinds,
            [
                "NetworkPolicy",
                "NetworkPolicy",
                "GlobalNetworkPolicy",
                "CiliumNetworkPolicy",
                "Deployment",
                "Service",
                "CiliumConfig",
            ],
        )

    def test_parse_json_manifest_object(self) -> None:
        payload = json.dumps({"apiVersion": "v1", "kind": "Service", "metadata": {"name": "s"}, "spec": {"type": "NodePort"}})
        docs = knet.parse_yaml_documents(payload)
        self.assertEqual(len(docs), 1)
        self.assertEqual(docs[0][1]["spec"]["type"], "NodePort")

    def test_parse_json_manifest_array(self) -> None:
        payload = json.dumps([{"kind": "Pod", "metadata": {"name": "a"}}, {"kind": "Pod", "metadata": {"name": "b"}}])
        docs = knet.parse_yaml_documents(payload)
        self.assertEqual(len(docs), 2)

    def test_parse_flow_empty_dict_and_list(self) -> None:
        yaml_txt = "spec:\n  podSelector: {}\n  ingress: []\n  policyTypes: [Ingress, Egress]\n"
        docs = knet.parse_yaml_documents(yaml_txt)
        spec = docs[0][1]["spec"]
        self.assertEqual(spec["podSelector"], {})
        self.assertEqual(spec["ingress"], [])
        self.assertEqual(spec["policyTypes"], ["Ingress", "Egress"])

    def test_parse_booleans_and_numbers(self) -> None:
        yaml_txt = "a: true\nb: false\nc: 443\nd: 100.5\ne: null\n"
        doc = knet.parse_yaml_documents(yaml_txt)[0][1]
        self.assertIs(doc["a"], True)
        self.assertIs(doc["b"], False)
        self.assertEqual(doc["c"], 443)
        self.assertEqual(doc["d"], 100.5)
        self.assertIsNone(doc["e"])

    def test_parse_inline_comments_respecting_quotes(self) -> None:
        yaml_txt = 'name: "api#1" # trailing comment\nport: 8080 # port comment\n'
        doc = knet.parse_yaml_documents(yaml_txt)[0][1]
        self.assertEqual(doc["name"], "api#1")
        self.assertEqual(doc["port"], 8080)

    def test_parse_empty_document_returns_empty_list(self) -> None:
        self.assertEqual(knet.parse_yaml_documents("   \n# comment only\n"), [])

    def test_parse_nested_flow_mapping(self) -> None:
        yaml_txt = "matchLabels: {app: web, tier: frontend}\n"
        doc = knet.parse_yaml_documents(yaml_txt)[0][1]
        self.assertEqual(doc["matchLabels"], {"app": "web", "tier": "frontend"})

    def test_parse_block_scalar_literal(self) -> None:
        yaml_txt = "data:\n  script: |\n    line1\n    line2\n"
        doc = knet.parse_yaml_documents(yaml_txt)[0][1]
        self.assertIn("line1", doc["data"]["script"])

    def test_parse_document_end_marker(self) -> None:
        yaml_txt = "kind: Pod\nmetadata:\n  name: p1\n...\n---\nkind: Pod\nmetadata:\n  name: p2\n"
        docs = knet.parse_yaml_documents(yaml_txt)
        self.assertEqual(len(docs), 2)


class TestKNetRulesKNET001To010(unittest.TestCase):
    """Tests covering KNET-001 through KNET-010 (Default-Deny, IMDS, Egress, DNS, Namespace Isolation)."""

    def test_clean_k8s_bundle_passes_all_20_rules(self) -> None:
        findings = knet.audit_k8s_manifests_text(CLEAN_K8S_BUNDLE, "clean-k8s.yaml")
        self.assertEqual(findings, [])

    def test_knet001_detects_missing_default_deny_ingress(self) -> None:
        yaml_txt = """\
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
  namespace: billing
spec:
  template:
    spec:
      containers:
        - name: api
          image: app:1
"""
        self.assertIn("KNET-001", _rule_ids(knet.audit_k8s_manifests_text(yaml_txt)))

    def test_knet002_detects_missing_default_deny_egress(self) -> None:
        yaml_txt = """\
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: deny-ingress-only
  namespace: billing
spec:
  podSelector: {}
  policyTypes:
    - Ingress
"""
        ids = _rule_ids(knet.audit_k8s_manifests_text(yaml_txt))
        self.assertNotIn("KNET-001", ids)
        self.assertIn("KNET-002", ids)

    def test_knet003_detects_missing_policy_types(self) -> None:
        yaml_txt = """\
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: implicit-policy
  namespace: billing
spec:
  podSelector:
    matchLabels:
      app: web
  ingress:
    - from:
        - podSelector:
            matchLabels:
              app: gw
      ports:
        - port: 8080
          protocol: TCP
"""
        self.assertIn("KNET-003", _rule_ids(knet.audit_k8s_manifests_text(yaml_txt, check_namespace_baselines=False)))

    def test_knet004_detects_empty_ingress_wildcard(self) -> None:
        yaml_txt = """\
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-all-in
  namespace: billing
spec:
  podSelector: {}
  policyTypes: [Ingress]
  ingress:
    - {}
"""
        self.assertIn("KNET-004", _rule_ids(knet.audit_k8s_manifests_text(yaml_txt, check_namespace_baselines=False)))

    def test_knet004_detects_empty_egress_wildcard(self) -> None:
        yaml_txt = """\
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-all-out
  namespace: billing
spec:
  podSelector: {}
  policyTypes: [Egress]
  egress:
    - {}
"""
        self.assertIn("KNET-004", _rule_ids(knet.audit_k8s_manifests_text(yaml_txt, check_namespace_baselines=False)))

    def test_knet004_detects_empty_from_peer_wildcard(self) -> None:
        yaml_txt = """\
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: open-from
  namespace: billing
spec:
  podSelector: {}
  policyTypes: [Ingress]
  ingress:
    - from:
        - {}
      ports:
        - port: 443
"""
        self.assertIn("KNET-004", _rule_ids(knet.audit_k8s_manifests_text(yaml_txt, check_namespace_baselines=False)))

    def test_knet004_detects_omitted_to_field_in_egress(self) -> None:
        yaml_txt = """\
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: open-to
  namespace: billing
spec:
  podSelector: {}
  policyTypes: [Egress]
  egress:
    - ports:
        - port: 443
"""
        self.assertIn("KNET-004", _rule_ids(knet.audit_k8s_manifests_text(yaml_txt, check_namespace_baselines=False)))

    def test_knet005_detects_missing_ports_in_ingress(self) -> None:
        yaml_txt = """\
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: no-ports-in
  namespace: billing
spec:
  podSelector:
    matchLabels:
      app: db
  policyTypes: [Ingress]
  ingress:
    - from:
        - podSelector:
            matchLabels:
              app: api
"""
        self.assertIn("KNET-005", _rule_ids(knet.audit_k8s_manifests_text(yaml_txt, check_namespace_baselines=False)))

    def test_knet005_detects_missing_ports_in_egress(self) -> None:
        yaml_txt = """\
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: no-ports-out
  namespace: billing
spec:
  podSelector:
    matchLabels:
      app: api
  policyTypes: [Egress]
  egress:
    - to:
        - podSelector:
            matchLabels:
              app: db
"""
        self.assertIn("KNET-005", _rule_ids(knet.audit_k8s_manifests_text(yaml_txt, check_namespace_baselines=False)))

    def test_knet006_detects_0_0_0_0_without_imds_except(self) -> None:
        yaml_txt = """\
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: open-cidr
  namespace: billing
spec:
  podSelector: {}
  policyTypes: [Egress]
  egress:
    - to:
        - ipBlock:
            cidr: 0.0.0.0/0
      ports:
        - port: 443
"""
        ids = _rule_ids(knet.audit_k8s_manifests_text(yaml_txt, check_namespace_baselines=False))
        self.assertIn("KNET-006", ids)
        self.assertIn("KNET-007", ids)

    def test_knet006_accepts_imds_excluded_in_ipblock(self) -> None:
        yaml_txt = """\
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: except-imds
  namespace: billing
spec:
  podSelector: {}
  policyTypes: [Egress]
  egress:
    - to:
        - ipBlock:
            cidr: 0.0.0.0/0
            except:
              - 169.254.169.254/32
      ports:
        - port: 443
"""
        ids = _rule_ids(knet.audit_k8s_manifests_text(yaml_txt, check_namespace_baselines=False))
        self.assertNotIn("KNET-006", ids)
        self.assertIn("KNET-007", ids)

    def test_knet006_detects_explicit_imds_cidr_allow(self) -> None:
        yaml_txt = """\
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-imds
  namespace: billing
spec:
  podSelector: {}
  policyTypes: [Egress]
  egress:
    - to:
        - ipBlock:
            cidr: 169.254.169.254/32
      ports:
        - port: 80
"""
        self.assertIn("KNET-006", _rule_ids(knet.audit_k8s_manifests_text(yaml_txt, check_namespace_baselines=False)))

    def test_knet006_detects_missing_global_imds_block_in_bundle(self) -> None:
        yaml_txt = CLEAN_K8S_BUNDLE.replace("169.254.169.254/32", "198.51.100.1/32")
        self.assertIn("KNET-006", _rule_ids(knet.audit_k8s_manifests_text(yaml_txt)))

    def test_knet007_detects_ipv6_unrestricted_egress(self) -> None:
        yaml_txt = """\
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: open-v6
  namespace: billing
spec:
  podSelector: {}
  policyTypes: [Egress]
  egress:
    - to:
        - ipBlock:
            cidr: "::/0"
            except:
              - 169.254.169.254/32
      ports:
        - port: 443
"""
        self.assertIn("KNET-007", _rule_ids(knet.audit_k8s_manifests_text(yaml_txt, check_namespace_baselines=False)))

    def test_knet008_detects_unscoped_dns_port_53(self) -> None:
        yaml_txt = """\
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: broad-dns
  namespace: billing
spec:
  podSelector: {}
  policyTypes: [Egress]
  egress:
    - to:
        - ipBlock:
            cidr: 8.8.8.8/32
      ports:
        - protocol: UDP
          port: 53
"""
        self.assertIn("KNET-008", _rule_ids(knet.audit_k8s_manifests_text(yaml_txt, check_namespace_baselines=False)))

    def test_knet008_allows_kube_system_coredns_scoped_dns(self) -> None:
        yaml_txt = """\
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: scoped-dns
  namespace: billing
spec:
  podSelector: {}
  policyTypes: [Egress]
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
"""
        self.assertNotIn("KNET-008", _rule_ids(knet.audit_k8s_manifests_text(yaml_txt, check_namespace_baselines=False)))

    def test_knet009_detects_empty_namespace_selector_ingress(self) -> None:
        yaml_txt = """\
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: all-ns-in
  namespace: billing
spec:
  podSelector: {}
  policyTypes: [Ingress]
  ingress:
    - from:
        - namespaceSelector: {}
      ports:
        - port: 8080
"""
        self.assertIn("KNET-009", _rule_ids(knet.audit_k8s_manifests_text(yaml_txt, check_namespace_baselines=False)))

    def test_knet009_detects_empty_namespace_selector_egress(self) -> None:
        yaml_txt = """\
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: all-ns-out
  namespace: billing
spec:
  podSelector: {}
  policyTypes: [Egress]
  egress:
    - to:
        - namespaceSelector: {}
      ports:
        - port: 8080
"""
        self.assertIn("KNET-009", _rule_ids(knet.audit_k8s_manifests_text(yaml_txt, check_namespace_baselines=False)))

    def test_knet010_detects_default_namespace_ingress(self) -> None:
        yaml_txt = """\
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: from-default
  namespace: billing
spec:
  podSelector: {}
  policyTypes: [Ingress]
  ingress:
    - from:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: default
      ports:
        - port: 8080
"""
        self.assertIn("KNET-010", _rule_ids(knet.audit_k8s_manifests_text(yaml_txt, check_namespace_baselines=False)))

    def test_knet010_detects_default_namespace_egress(self) -> None:
        yaml_txt = """\
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: to-default
  namespace: billing
spec:
  podSelector: {}
  policyTypes: [Egress]
  egress:
    - to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: default
      ports:
        - port: 8080
"""
        self.assertIn("KNET-010", _rule_ids(knet.audit_k8s_manifests_text(yaml_txt, check_namespace_baselines=False)))


class TestKNetRulesKNET011To020(unittest.TestCase):
    """Tests covering KNET-011 through KNET-020 (Cilium L7/FQDN, Calico, Control Plane, Host/WireGuard/Hubble)."""

    def test_knet011_detects_wildcard_cilium_http_rule(self) -> None:
        yaml_txt = """\
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: weak-l7
  namespace: payments
spec:
  endpointSelector:
    matchLabels:
      app: api
  ingress:
    - toPorts:
        - ports:
            - port: "8080"
              protocol: TCP
          rules:
            http:
              - path: ".*"
"""
        self.assertIn("KNET-011", _rule_ids(knet.audit_k8s_manifests_text(yaml_txt, check_namespace_baselines=False)))

    def test_knet011_detects_namespace_missing_l7_policy(self) -> None:
        yaml_txt = """\
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: dd
  namespace: orders
spec:
  podSelector: {}
  policyTypes: [Ingress, Egress]
"""
        self.assertIn("KNET-011", _rule_ids(knet.audit_k8s_manifests_text(yaml_txt)))

    def test_knet012_detects_wildcard_tofqdns_pattern(self) -> None:
        yaml_txt = """\
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: bad-fqdn
  namespace: payments
spec:
  egress:
    - toPorts:
        - ports:
            - port: "53"
              protocol: UDP
          rules:
            dns:
              - matchPattern: "*"
    - toFQDNs:
        - matchPattern: "*"
"""
        self.assertIn("KNET-012", _rule_ids(knet.audit_k8s_manifests_text(yaml_txt, check_namespace_baselines=False)))

    def test_knet012_detects_external_egress_missing_fqdn_policy(self) -> None:
        yaml_txt = """\
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: open-ext
  namespace: orders
spec:
  podSelector: {}
  policyTypes: [Egress]
  egress:
    - to:
        - ipBlock:
            cidr: 0.0.0.0/0
            except: [169.254.169.254/32]
      ports:
        - port: 443
"""
        self.assertIn("KNET-012", _rule_ids(knet.audit_k8s_manifests_text(yaml_txt)))

    def test_knet013_detects_calico_missing_order(self) -> None:
        yaml_txt = """\
apiVersion: projectcalico.org/v3
kind: GlobalNetworkPolicy
metadata:
  name: no-order
spec:
  tier: security
  selector: all()
  egress:
    - action: Deny
      destination:
        nets: [169.254.169.254/32]
"""
        self.assertIn("KNET-013", _rule_ids(knet.audit_k8s_manifests_text(yaml_txt, check_namespace_baselines=False)))

    def test_knet014_detects_calico_missing_tier(self) -> None:
        yaml_txt = """\
apiVersion: projectcalico.org/v3
kind: GlobalNetworkPolicy
metadata:
  name: no-tier
spec:
  order: 200
  selector: app == 'web'
  egress:
    - action: Deny
      destination:
        nets: [169.254.169.254/32]
"""
        self.assertIn("KNET-014", _rule_ids(knet.audit_k8s_manifests_text(yaml_txt, check_namespace_baselines=False)))

    def test_knet014_detects_calico_selector_all_allow(self) -> None:
        yaml_txt = """\
apiVersion: projectcalico.org/v3
kind: GlobalNetworkPolicy
metadata:
  name: allow-everything
spec:
  tier: platform
  order: 500
  selector: all()
  ingress:
    - action: Allow
"""
        self.assertIn("KNET-014", _rule_ids(knet.audit_k8s_manifests_text(yaml_txt, check_namespace_baselines=False)))

    def test_knet015_detects_cilium_tofqdns_without_dns_rules(self) -> None:
        yaml_txt = """\
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: fqdn-no-dns
  namespace: payments
spec:
  egress:
    - toFQDNs:
        - matchName: "api.github.com"
      toPorts:
        - ports:
            - port: "443"
              protocol: TCP
"""
        self.assertIn("KNET-015", _rule_ids(knet.audit_k8s_manifests_text(yaml_txt, check_namespace_baselines=False)))

    def test_knet016_detects_control_plane_port_6443_egress(self) -> None:
        yaml_txt = """\
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-apiserver
  namespace: payments
spec:
  podSelector: {}
  policyTypes: [Egress]
  egress:
    - to:
        - ipBlock:
            cidr: 10.96.0.1/32
      ports:
        - port: 6443
          protocol: TCP
"""
        self.assertIn("KNET-016", _rule_ids(knet.audit_k8s_manifests_text(yaml_txt, check_namespace_baselines=False)))

    def test_knet016_detects_etcd_port_2379_in_cilium(self) -> None:
        yaml_txt = """\
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: etcd-leak
  namespace: payments
spec:
  egress:
    - toCIDR:
        - 10.0.0.10/32
      toPorts:
        - ports:
            - port: "2379"
              protocol: TCP
"""
        self.assertIn("KNET-016", _rule_ids(knet.audit_k8s_manifests_text(yaml_txt, check_namespace_baselines=False)))

    def test_knet016_detects_calico_pass_without_deny(self) -> None:
        yaml_txt = """\
apiVersion: projectcalico.org/v3
kind: GlobalNetworkPolicy
metadata:
  name: unbounded-pass
spec:
  tier: security
  order: 150
  selector: env == 'prod'
  egress:
    - action: Pass
"""
        self.assertIn("KNET-016", _rule_ids(knet.audit_k8s_manifests_text(yaml_txt, check_namespace_baselines=False)))

    def test_knet017_detects_deployment_host_network_true(self) -> None:
        yaml_txt = """\
apiVersion: apps/v1
kind: Deployment
metadata:
  name: legacy-agent
  namespace: payments
spec:
  template:
    spec:
      hostNetwork: true
      containers:
        - name: agent
          image: agent:1
"""
        self.assertIn("KNET-017", _rule_ids(knet.audit_k8s_manifests_text(yaml_txt, check_namespace_baselines=False)))

    def test_knet017_detects_pod_host_pid_and_ipc(self) -> None:
        yaml_txt = """\
apiVersion: v1
kind: Pod
metadata:
  name: debug-pod
  namespace: payments
spec:
  hostPID: true
  hostIPC: true
  containers:
    - name: dbg
      image: alpine
"""
        self.assertIn("KNET-017", _rule_ids(knet.audit_k8s_manifests_text(yaml_txt, check_namespace_baselines=False)))

    def test_knet017_detects_cronjob_host_network(self) -> None:
        yaml_txt = """\
apiVersion: batch/v1
kind: CronJob
metadata:
  name: night-sync
  namespace: payments
spec:
  jobTemplate:
    spec:
      template:
        spec:
          hostNetwork: true
          containers:
            - name: sync
              image: sync:1
"""
        self.assertIn("KNET-017", _rule_ids(knet.audit_k8s_manifests_text(yaml_txt, check_namespace_baselines=False)))

    def test_knet018_detects_nodeport_service(self) -> None:
        yaml_txt = """\
apiVersion: v1
kind: Service
metadata:
  name: exposed-api
  namespace: payments
spec:
  type: NodePort
  ports:
    - port: 8080
      nodePort: 30080
"""
        self.assertIn("KNET-018", _rule_ids(knet.audit_k8s_manifests_text(yaml_txt, check_namespace_baselines=False)))

    def test_knet018_detects_external_ips_service(self) -> None:
        yaml_txt = """\
apiVersion: v1
kind: Service
metadata:
  name: ext-ip-svc
  namespace: payments
spec:
  type: ClusterIP
  externalIPs:
    - 203.0.113.10
  ports:
    - port: 443
"""
        self.assertIn("KNET-018", _rule_ids(knet.audit_k8s_manifests_text(yaml_txt, check_namespace_baselines=False)))

    def test_knet019_detects_disabled_wireguard_encryption(self) -> None:
        yaml_txt = """\
apiVersion: v1
kind: CiliumConfig
metadata:
  name: unencrypted-cilium
encryption:
  enabled: false
  type: none
hubble:
  enabled: true
"""
        ids = _rule_ids(knet.audit_k8s_manifests_text(yaml_txt, check_namespace_baselines=False))
        self.assertIn("KNET-019", ids)
        self.assertNotIn("KNET-020", ids)

    def test_knet019_accepts_calico_wireguard_enabled(self) -> None:
        yaml_txt = """\
apiVersion: operator.tigera.io/v1
kind: Installation
metadata:
  name: default
wireguardEnabled: true
flowLogsEnabled: true
"""
        self.assertEqual(knet.audit_k8s_manifests_text(yaml_txt, check_namespace_baselines=False), [])

    def test_knet019_accepts_cilium_configmap_enable_wireguard(self) -> None:
        yaml_txt = """\
apiVersion: v1
kind: ConfigMap
metadata:
  name: cilium-config
data:
  enable-wireguard: "true"
  enable-hubble: "true"
"""
        self.assertEqual(knet.audit_k8s_manifests_text(yaml_txt, check_namespace_baselines=False), [])

    def test_knet020_detects_disabled_hubble_observability(self) -> None:
        yaml_txt = """\
apiVersion: v1
kind: CiliumConfig
metadata:
  name: no-hubble
encryption:
  enabled: true
  type: wireguard
hubble:
  enabled: false
"""
        ids = _rule_ids(knet.audit_k8s_manifests_text(yaml_txt, check_namespace_baselines=False))
        self.assertNotIn("KNET-019", ids)
        self.assertIn("KNET-020", ids)

    def test_cilium_clusterwide_imds_deny_satisfies_knet006(self) -> None:
        yaml_txt = """\
apiVersion: cilium.io/v2
kind: CiliumClusterwideNetworkPolicy
metadata:
  name: block-imds
spec:
  endpointSelector: {}
  egressDeny:
    - toCIDR:
        - 169.254.169.254/32
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: dd
  namespace: svc
spec:
  podSelector: {}
  policyTypes: [Ingress, Egress]
"""
        ids = _rule_ids(knet.audit_k8s_manifests_text(yaml_txt))
        self.assertNotIn("KNET-006", ids)

    def test_calico_egress_0_0_0_0_without_notnets_triggers_knet006_and_knet007(self) -> None:
        yaml_txt = """\
apiVersion: projectcalico.org/v3
kind: GlobalNetworkPolicy
metadata:
  name: open-calico
spec:
  tier: platform
  order: 200
  selector: app == 'worker'
  egress:
    - action: Allow
      destination:
        nets:
          - 0.0.0.0/0
"""
        ids = _rule_ids(knet.audit_k8s_manifests_text(yaml_txt, check_namespace_baselines=False))
        self.assertIn("KNET-006", ids)
        self.assertIn("KNET-007", ids)

    def test_cilium_tocidr_0_0_0_0_triggers_knet007(self) -> None:
        yaml_txt = """\
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: open-cilium
  namespace: app
spec:
  egress:
    - toCIDR:
        - 0.0.0.0/0
"""
        self.assertIn("KNET-007", _rule_ids(knet.audit_k8s_manifests_text(yaml_txt, check_namespace_baselines=False)))

    def test_cilium_tocidr_imds_triggers_knet006(self) -> None:
        yaml_txt = """\
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: imds-cilium
  namespace: app
spec:
  egress:
    - toCIDR:
        - 169.254.169.254/32
"""
        self.assertIn("KNET-006", _rule_ids(knet.audit_k8s_manifests_text(yaml_txt, check_namespace_baselines=False)))

    def test_knet_rule_catalog_has_exact_20_rules(self) -> None:
        self.assertEqual(len(knet.RULE_CATALOG), 20)
        for i in range(1, 21):
            self.assertIn(f"KNET-{i:03d}", knet.RULE_CATALOG)

    def test_knet_scoring_deterministic_grades(self) -> None:
        self.assertEqual(knet.compute_score_and_grade([]), (100, "A"))
        med = [knet._make_finding("KNET-003", "a.yaml", 1, "m")]
        self.assertEqual(knet.compute_score_and_grade(med), (93, "A"))
        high2 = [
            knet._make_finding("KNET-001", "a.yaml", 1, "m"),
            knet._make_finding("KNET-002", "a.yaml", 2, "m"),
        ]
        self.assertEqual(knet.compute_score_and_grade(high2), (76, "C"))


class TestCrossPillarCorrelations(unittest.TestCase):
    """Tests covering ZTX-001 through ZTX-005 cross-pillar attack-path correlations."""

    def test_ztx_catalog_has_exact_5_rules(self) -> None:
        self.assertEqual(len(cli.ZTX_RULE_CATALOG), 5)
        for i in range(1, 6):
            self.assertIn(f"ZTX-{i:03d}", cli.ZTX_RULE_CATALOG)

    def test_ztx001_triggers_on_unpinned_runner_plus_open_egress(self) -> None:
        cf = [cicd._make_finding("CICD-007", "pr.yml", 10, "pr_target")]
        kf = [knet._make_finding("KNET-007", "netpol.yaml", 5, "open egress")]
        corrs = cli.correlate_pillars(cf, kf)
        self.assertEqual(_rule_ids(corrs), {"ZTX-001"})

    def test_ztx001_does_not_trigger_when_only_cicd_fails(self) -> None:
        cf = [cicd._make_finding("CICD-001", "ci.yml", 10, "unpinned")]
        self.assertEqual(cli.correlate_pillars(cf, []), [])

    def test_ztx002_triggers_on_broad_oidc_plus_unblocked_imds(self) -> None:
        cf = [cicd._make_finding("CICD-014", "oidc.json", 1, "wildcard sub")]
        kf = [knet._make_finding("KNET-006", "netpol.yaml", 1, "imds open")]
        corrs = cli.correlate_pillars(cf, kf)
        self.assertEqual(_rule_ids(corrs), {"ZTX-002"})

    def test_ztx002_triggers_on_static_cloud_key_plus_unblocked_imds(self) -> None:
        cf = [cicd._make_finding("CICD-013", "deploy.yml", 12, "static aws key")]
        kf = [knet._make_finding("KNET-006", "netpol.yaml", 1, "imds open")]
        self.assertIn("ZTX-002", _rule_ids(cli.correlate_pillars(cf, kf)))

    def test_ztx003_triggers_on_self_hosted_runner_plus_missing_default_deny(self) -> None:
        cf = [cicd._make_finding("CICD-015", "ci.yml", 5, "persistent self-hosted")]
        kf = [knet._make_finding("KNET-001", "ns.yaml", 1, "no default deny ingress")]
        self.assertIn("ZTX-003", _rule_ids(cli.correlate_pillars(cf, kf)))

    def test_ztx004_triggers_on_unsigned_artifact_plus_missing_l7_fqdn(self) -> None:
        cf = [cicd._make_finding("CICD-020", "release.yml", 1, "no cosign")]
        kf = [knet._make_finding("KNET-011", "cilium.yaml", 1, "no l7")]
        self.assertIn("ZTX-004", _rule_ids(cli.correlate_pillars(cf, kf)))

    def test_ztx005_triggers_on_missing_env_gate_plus_host_network(self) -> None:
        cf = [cicd._make_finding("CICD-017", "deploy.yml", 10, "no env gate")]
        kf = [knet._make_finding("KNET-017", "deploy.yaml", 8, "hostNetwork true")]
        self.assertIn("ZTX-005", _rule_ids(cli.correlate_pillars(cf, kf)))

    def test_ztx005_triggers_on_write_all_plus_unencrypted_cni(self) -> None:
        cf = [cicd._make_finding("CICD-003", "deploy.yml", 3, "write-all")]
        kf = [knet._make_finding("KNET-019", "cilium-cfg.yaml", 1, "no wireguard")]
        self.assertIn("ZTX-005", _rule_ids(cli.correlate_pillars(cf, kf)))

    def test_all_5_ztx_correlations_trigger_simultaneously(self) -> None:
        cf = [
            cicd._make_finding("CICD-007", "a.yml", 1, "x"),
            cicd._make_finding("CICD-014", "b.json", 1, "x"),
            cicd._make_finding("CICD-015", "a.yml", 2, "x"),
            cicd._make_finding("CICD-020", "a.yml", 3, "x"),
            cicd._make_finding("CICD-003", "a.yml", 4, "x"),
        ]
        kf = [
            knet._make_finding("KNET-007", "k.yaml", 1, "x"),
            knet._make_finding("KNET-006", "k.yaml", 2, "x"),
            knet._make_finding("KNET-001", "k.yaml", 3, "x"),
            knet._make_finding("KNET-012", "k.yaml", 4, "x"),
            knet._make_finding("KNET-017", "k.yaml", 5, "x"),
        ]
        corrs = cli.correlate_pillars(cf, kf)
        self.assertEqual(_rule_ids(corrs), {"ZTX-001", "ZTX-002", "ZTX-003", "ZTX-004", "ZTX-005"})

    def test_correlation_evidence_lists_populated(self) -> None:
        cf = [cicd._make_finding("CICD-008", "pr.yml", 15, "inj")]
        kf = [knet._make_finding("KNET-002", "ns.yaml", 1, "no deny egress")]
        corr = cli.correlate_pillars(cf, kf)[0]
        self.assertEqual(corr.cicd_evidence, ["CICD-008"])
        self.assertEqual(corr.knet_evidence, ["KNET-002"])
        self.assertEqual(corr.line, 15)


class TestUnifiedCLISarifAndFilesystem(unittest.TestCase):
    """End-to-end filesystem, CLI exit code (0/1/2), SARIF 2.1.0, Markdown, and bytecode hygiene tests."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _write_clean_fixture(self) -> tuple[Path, Path]:
        cicd_dir = self.root / "clean_cicd"
        k8s_dir = self.root / "clean_k8s"
        cicd_dir.mkdir()
        k8s_dir.mkdir()
        (cicd_dir / "release.yml").write_text(CLEAN_WORKFLOW, encoding="utf-8")
        (cicd_dir / "oidc-trust.json").write_text(json.dumps(CLEAN_OIDC_AWS), encoding="utf-8")
        (cicd_dir / "runner.json").write_text(json.dumps(CLEAN_RUNNER_CONFIG), encoding="utf-8")
        (k8s_dir / "zero-trust.yaml").write_text(CLEAN_K8S_BUNDLE, encoding="utf-8")
        return cicd_dir, k8s_dir

    def _write_vulnerable_fixture(self) -> tuple[Path, Path]:
        cicd_dir = self.root / "vuln_cicd"
        k8s_dir = self.root / "vuln_k8s"
        cicd_dir.mkdir()
        k8s_dir.mkdir()
        vuln_wf = """\
on:
  pull_request_target:
    types: [opened]
permissions: write-all
jobs:
  pwn:
    runs-on: self-hosted
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: echo "${{ github.event.pull_request.title }}" && docker push ghcr.io/acme/app:latest
      - env:
          AWS_SECRET_ACCESS_KEY: ${{ secrets.AWS_SECRET_ACCESS_KEY }}
        run: echo "deploy"
"""
        vuln_oidc = {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Condition": {"StringLike": {"token.actions.githubusercontent.com:sub": "repo:acme/*:*"}},
                }
            ]
        }
        vuln_k8s = """\
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: open-egress
  namespace: prod
spec:
  podSelector: {}
  egress:
    - to:
        - ipBlock:
            cidr: 0.0.0.0/0
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
  namespace: prod
spec:
  template:
    spec:
      hostNetwork: true
      containers:
        - name: api
          image: app:latest
---
apiVersion: v1
kind: CiliumConfig
metadata:
  name: weak-cni
encryption:
  enabled: false
hubble:
  enabled: false
"""
        (cicd_dir / "vuln.yml").write_text(vuln_wf, encoding="utf-8")
        (cicd_dir / "oidc.json").write_text(json.dumps(vuln_oidc), encoding="utf-8")
        (k8s_dir / "vuln.yaml").write_text(vuln_k8s, encoding="utf-8")
        return cicd_dir, k8s_dir

    def test_clean_baseline_exits_0_with_score_100(self) -> None:
        cicd_dir, k8s_dir = self._write_clean_fixture()
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli.main(["--cicd-path", str(cicd_dir), "--k8s-path", str(k8s_dir), "--format", "json"])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertEqual(data["composite_score"], 100)
        self.assertEqual(data["grade"], "A")
        self.assertTrue(data["passed"])
        self.assertEqual(data["summary"]["total_findings"], 0)

    def test_vulnerable_baseline_exits_2_with_all_5_correlations(self) -> None:
        cicd_dir, k8s_dir = self._write_vulnerable_fixture()
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli.main(["--cicd-path", str(cicd_dir), "--k8s-path", str(k8s_dir), "--format", "json"])
        self.assertEqual(rc, 2)
        data = json.loads(buf.getvalue())
        self.assertFalse(data["passed"])
        self.assertEqual(data["grade"], "F")
        corr_ids = {c["rule_id"] for c in data["correlations"]}
        self.assertEqual(corr_ids, {"ZTX-001", "ZTX-002", "ZTX-003", "ZTX-004", "ZTX-005"})

    def test_cli_exit_1_when_no_paths_given(self) -> None:
        err = io.StringIO()
        with redirect_stderr(err):
            rc = cli.main([])
        self.assertEqual(rc, 1)
        self.assertIn("specify at least one", err.getvalue())

    def test_cli_exit_1_when_target_path_missing(self) -> None:
        err = io.StringIO()
        with redirect_stderr(err):
            rc = cli.main(["--cicd-path", str(self.root / "does_not_exist")])
        self.assertEqual(rc, 1)

    def test_cli_exit_1_when_min_score_out_of_range(self) -> None:
        cicd_dir, _ = self._write_clean_fixture()
        err = io.StringIO()
        with redirect_stderr(err):
            rc = cli.main(["--cicd-path", str(cicd_dir), "--min-score", "105"])
        self.assertEqual(rc, 1)

    def test_cli_exit_1_on_invalid_format_argument(self) -> None:
        err = io.StringIO()
        with redirect_stderr(err):
            rc = cli.main(["--format", "xml"])
        self.assertEqual(rc, 1)

    def test_cli_single_pillar_cicd_only(self) -> None:
        cicd_dir, _ = self._write_clean_fixture()
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli.main(["--cicd-path", str(cicd_dir)])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertIsNotNone(data["cicd"])
        self.assertIsNone(data["k8s_netpol"])

    def test_cli_single_pillar_k8s_only(self) -> None:
        _, k8s_dir = self._write_clean_fixture()
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli.main(["--k8s-path", str(k8s_dir)])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertIsNone(data["cicd"])
        self.assertIsNotNone(data["k8s_netpol"])

    def test_cli_fail_on_severity_blocks_even_with_high_score(self) -> None:
        wf_path = self.root / "minor.yml"
        wf_path.write_text(CLEAN_WORKFLOW.replace("    timeout-minutes: 20\n", ""), encoding="utf-8")
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli.main(["--cicd-path", str(wf_path), "--min-score", "80", "--fail-on-severity", "LOW"])
        self.assertEqual(rc, 2)
        data = json.loads(buf.getvalue())
        self.assertGreaterEqual(data["composite_score"], 90)
        self.assertFalse(data["passed"])

    def test_cli_min_score_boundary_exact_match_passes(self) -> None:
        wf_path = self.root / "boundary.yml"
        wf_path.write_text(CLEAN_WORKFLOW.replace("    timeout-minutes: 20\n", ""), encoding="utf-8")
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli.main(["--cicd-path", str(wf_path), "--min-score", "97"])
        self.assertEqual(rc, 0)

    def test_cli_min_score_boundary_one_below_blocks(self) -> None:
        wf_path = self.root / "boundary2.yml"
        wf_path.write_text(CLEAN_WORKFLOW.replace("    timeout-minutes: 20\n", ""), encoding="utf-8")
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli.main(["--cicd-path", str(wf_path), "--min-score", "98"])
        self.assertEqual(rc, 2)

    def test_sarif_210_structure_and_45_rules_catalog(self) -> None:
        cicd_dir, k8s_dir = self._write_vulnerable_fixture()
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli.main(["--cicd-path", str(cicd_dir), "--k8s-path", str(k8s_dir), "--format", "sarif"])
        self.assertEqual(rc, 2)
        sarif = json.loads(buf.getvalue())
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertIn("sarif-2.1.0", sarif["$schema"])
        self.assertEqual(len(sarif["runs"]), 1)
        run = sarif["runs"][0]
        driver = run["tool"]["driver"]
        self.assertEqual(len(driver["rules"]), 45)
        self.assertGreater(len(run["results"]), 10)
        for res in run["results"]:
            self.assertIn("ruleId", res)
            self.assertIn(res["level"], {"error", "warning", "note"})
            loc = res["locations"][0]["physicalLocation"]
            self.assertGreaterEqual(loc["region"]["startLine"], 1)
            self.assertTrue(loc["artifactLocation"]["uri"])

    def test_markdown_executive_brief_clean_and_vulnerable(self) -> None:
        cicd_dir, k8s_dir = self._write_clean_fixture()
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli.main(["--cicd-path", str(cicd_dir), "--k8s-path", str(k8s_dir), "--format", "markdown"])
        self.assertEqual(rc, 0)
        md = buf.getvalue()
        self.assertIn("PASS (Healthy)", md)
        self.assertIn("LS-104", md)
        self.assertIn("LS-105", md)
        self.assertIn("No policy violations detected", md)

        vc, vk = self._write_vulnerable_fixture()
        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            rc2 = cli.main(["--cicd-path", str(vc), "--k8s-path", str(vk), "--format", "markdown"])
        self.assertEqual(rc2, 2)
        md2 = buf2.getvalue()
        self.assertIn("BLOCKED (Policy Violation)", md2)
        self.assertIn("Cross-Pillar Kill-Chain Alerts", md2)
        self.assertIn("ZTX-001", md2)

    def test_cli_multi_file_export_json_md_sarif(self) -> None:
        cicd_dir, k8s_dir = self._write_vulnerable_fixture()
        out_json = self.root / "out.json"
        out_md = self.root / "out.md"
        out_sarif = self.root / "out.sarif"
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli.main(
                [
                    "--cicd-path",
                    str(cicd_dir),
                    "--k8s-path",
                    str(k8s_dir),
                    "--out-json",
                    str(out_json),
                    "--out-md",
                    str(out_md),
                    "--out-sarif",
                    str(out_sarif),
                ]
            )
        self.assertEqual(rc, 2)
        self.assertTrue(out_json.is_file())
        self.assertTrue(out_md.is_file())
        self.assertTrue(out_sarif.is_file())
        self.assertEqual(json.loads(out_sarif.read_text(encoding="utf-8"))["version"], "2.1.0")
        self.assertIn("Composite Zero-Trust Score", out_md.read_text(encoding="utf-8"))
        self.assertEqual(json.loads(out_json.read_text(encoding="utf-8"))["exit_code"], 2)

    def test_zero_bytecode_pyc_hygiene(self) -> None:
        pyc_files = list(CODE_DIR.rglob("*.pyc"))
        self.assertEqual(pyc_files, [], f"Found stray bytecode files: {pyc_files}")


class TestDeepRuleGranularityAndEdgeCases(unittest.TestCase):
    """Additional granular regression tests to verify subtle edge cases across all 45 rules."""

    def test_cicd001_uppercase_hex_sha_rejected(self) -> None:
        wf = CLEAN_WORKFLOW.replace(
            "11bd71901bbe5b1630ceea73d27597364c9af683",
            "11BD71901BBE5B1630CEEA73D27597364C9AF683",
        )
        self.assertIn("CICD-001", _rule_ids(cicd.audit_workflow_text(wf)))

    def test_cicd001_multiple_unpinned_actions_diminishing_penalty(self) -> None:
        wf = """\
on: push
permissions: {}
jobs:
  a:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: step-security/harden-runner@v2
        with:
          egress-policy: block
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
      - uses: actions/setup-python@v5
      - uses: actions/cache@v4
"""
        findings = [f for f in cicd.audit_workflow_text(wf) if f.rule_id == "CICD-001"]
        self.assertEqual(len(findings), 4)
        score, _ = cicd.compute_score_and_grade(findings)
        # First HIGH = 12, 2nd & 3rd = 4 each, 4th capped at 0 => 100 - 20 = 80
        self.assertEqual(score, 80)

    def test_cicd003_read_only_top_level_permissions_clean(self) -> None:
        wf = """\
on: push
permissions:
  contents: read
  issues: read
  pull-requests: read
jobs:
  check:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - uses: step-security/harden-runner@f4a75cfd619ee5ce8d5b864b0d183aff3c69b55a
        with:
          egress-policy: block
      - run: echo ok
"""
        self.assertNotIn("CICD-003", _rule_ids(cicd.audit_workflow_text(wf)))

    def test_cicd005_allows_dynamic_expression_image_ref(self) -> None:
        wf = """\
on: push
permissions: {}
jobs:
  run-img:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    container: ${{ vars.PINNED_BASE_IMAGE }}
    steps:
      - uses: step-security/harden-runner@f4a75cfd619ee5ce8d5b864b0d183aff3c69b55a
        with:
          egress-policy: block
      - run: echo ok
"""
        self.assertNotIn("CICD-005", _rule_ids(cicd.audit_workflow_text(wf)))

    def test_cicd008_detects_commit_message_injection(self) -> None:
        wf = """\
on: push
permissions: {}
jobs:
  notify:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - uses: step-security/harden-runner@f4a75cfd619ee5ce8d5b864b0d183aff3c69b55a
        with:
          egress-policy: block
      - run: echo ${{ github.event.head_commit.message }}
"""
        self.assertIn("CICD-008", _rule_ids(cicd.audit_workflow_text(wf)))

    def test_cicd008_detects_discussion_body_injection(self) -> None:
        wf = """\
on: discussion
permissions: {}
jobs:
  notify:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - uses: step-security/harden-runner@f4a75cfd619ee5ce8d5b864b0d183aff3c69b55a
        with:
          egress-policy: block
      - run: echo "${{ github.event.discussion.body }}"
"""
        self.assertIn("CICD-008", _rule_ids(cicd.audit_workflow_text(wf)))

    def test_cicd009_allows_cosign_verify_in_workflow_run(self) -> None:
        wf = """\
on:
  workflow_run:
    workflows: ["Build"]
    types: [completed]
permissions: {}
jobs:
  verify:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: step-security/harden-runner@f4a75cfd619ee5ce8d5b864b0d183aff3c69b55a
        with:
          egress-policy: block
      - uses: actions/download-artifact@fa0a91b85d4f404e444e00e005971372dc801d16
      - run: cosign verify-blob --signature sig.bin artifact.tar.gz
"""
        self.assertNotIn("CICD-009", _rule_ids(cicd.audit_workflow_text(wf)))

    def test_cicd012_detects_private_key_header_in_workflow(self) -> None:
        wf = CLEAN_WORKFLOW + "\n# -----BEGIN " + "OPENSSH PRIVATE KEY-----\n"
        self.assertIn("CICD-012", _rule_ids(cicd.audit_workflow_text(wf)))

    def test_cicd012_detects_fine_grained_github_pat(self) -> None:
        wf = CLEAN_WORKFLOW + "\n      - run: export T=" + "github_pat_" + "11ABCDEFG_0123456789abcdef0123456789\n"
        self.assertIn("CICD-012", _rule_ids(cicd.audit_workflow_text(wf)))

    def test_cicd013_detects_azure_credentials(self) -> None:
        wf = CLEAN_WORKFLOW + "\n      - env:\n          AZURE_CREDENTIALS: ${{ secrets.AZURE_CREDENTIALS }}\n        run: echo ok\n"
        self.assertIn("CICD-013", _rule_ids(cicd.audit_workflow_text(wf)))

    def test_cicd014_allows_branch_ref_oidc_claim(self) -> None:
        policy = {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Condition": {
                        "StringEquals": {
                            "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
                            "token.actions.githubusercontent.com:sub": "repo:acme/api:ref:refs/heads/main",
                        }
                    },
                }
            ]
        }
        self.assertEqual(cicd.audit_oidc_trust_policy(policy), [])

    def test_cicd014_ignores_explicit_deny_statement(self) -> None:
        policy = {
            "Statement": [
                {"Effect": "Deny", "Action": "*"},
                CLEAN_OIDC_AWS["Statement"][0],
            ]
        }
        self.assertEqual(cicd.audit_oidc_trust_policy(policy), [])

    def test_cicd014_detects_missing_sub_claim_when_only_aud_present(self) -> None:
        policy = {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Condition": {
                        "StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"}
                    },
                }
            ]
        }
        self.assertIn("CICD-014", _rule_ids(cicd.audit_oidc_trust_policy(policy)))

    def test_cicd014_detects_gcp_missing_repository_clause(self) -> None:
        gcp = {"attribute_condition": "assertion.aud == 'https://iam.googleapis.com'"}
        self.assertIn("CICD-014", _rule_ids(cicd.audit_oidc_trust_policy(gcp)))

    def test_cicd015_runner_mode_persistent_flagged(self) -> None:
        cfg = {"runner_mode": "persistent", "egress_policy": "allowlist"}
        self.assertIn("CICD-015", _rule_ids(cicd.audit_runner_config(cfg)))

    def test_cicd019_accepts_slsa_github_generator(self) -> None:
        wf = CLEAN_WORKFLOW.replace(
            "actions/attest-build-provenance@1c608d11d69870c2092266b3f9a6f3abbf17002c",
            "slsa-framework/slsa-github-generator/.github/workflows/generator_container_slsa3.yml@1c608d11d69870c2092266b3f9a6f3abbf17002c",
        )
        self.assertNotIn("CICD-019", _rule_ids(cicd.audit_workflow_text(wf)))

    def test_cicd019_and_020_not_required_for_ci_test_only_workflow(self) -> None:
        wf = """\
on: pull_request
permissions: {}
jobs:
  unit-tests:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: step-security/harden-runner@f4a75cfd619ee5ce8d5b864b0d183aff3c69b55a
        with:
          egress-policy: block
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          persist-credentials: false
      - run: python3 -m unittest
"""
        ids = _rule_ids(cicd.audit_workflow_text(wf))
        self.assertNotIn("CICD-019", ids)
        self.assertNotIn("CICD-020", ids)
        self.assertEqual(ids, set())

    def test_cicd_audit_path_ignores_non_workflow_yaml(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "k8s-pod.yaml"
            p.write_text("apiVersion: v1\nkind: Pod\nmetadata:\n  name: demo\n", encoding="utf-8")
            rep = cicd.audit_cicd_path(td)
            self.assertEqual(rep.files_scanned, 0)
            self.assertEqual(rep.score, 100)

    def test_cicd_audit_path_ignores_malformed_json(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "broken.json").write_text("{not valid json", encoding="utf-8")
            rep = cicd.audit_cicd_path(td)
            self.assertEqual(rep.files_scanned, 0)

    def test_cicd_report_serialization_fields(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "ci.yml").write_text(CLEAN_WORKFLOW, encoding="utf-8")
            d = cicd.audit_cicd_path(td).to_dict()
            self.assertEqual(d["pillar"], "CICD")
            self.assertEqual(d["tool_id"], "LS-104 / tool_214")
            self.assertEqual(d["files_scanned"], 1)

    def test_knet_report_serialization_fields(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "net.yaml").write_text(CLEAN_K8S_BUNDLE, encoding="utf-8")
            d = knet.audit_k8s_path(td).to_dict()
            self.assertEqual(d["pillar"], "K8S_NETPOL")
            self.assertEqual(d["tool_id"], "LS-105 / tool_215")
            self.assertEqual(d["documents_scanned"], 7)
            self.assertEqual(d["namespaces_evaluated"], ["payments"])

    def test_knet_calico_namespaced_default_deny_satisfies_knet001_and_002(self) -> None:
        yaml_txt = """\
apiVersion: projectcalico.org/v3
kind: NetworkPolicy
metadata:
  name: calico-default-deny
  namespace: ledger
spec:
  order: 1000
  selector: all()
  types:
    - Ingress
    - Egress
"""
        ids = _rule_ids(knet.audit_k8s_manifests_text(yaml_txt))
        self.assertNotIn("KNET-001", ids)
        self.assertNotIn("KNET-002", ids)

    def test_knet_calico_allows_control_plane_port_10250_flagged(self) -> None:
        yaml_txt = """\
apiVersion: projectcalico.org/v3
kind: GlobalNetworkPolicy
metadata:
  name: kubelet-allow
spec:
  tier: platform
  order: 300
  selector: app == 'metrics'
  egress:
    - action: Allow
      destination:
        ports:
          - 10250
"""
        self.assertIn("KNET-016", _rule_ids(knet.audit_k8s_manifests_text(yaml_txt, check_namespace_baselines=False)))

    def test_knet_daemonset_host_network_flagged(self) -> None:
        yaml_txt = """\
apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: host-ds
  namespace: ops
spec:
  template:
    spec:
      hostNetwork: true
"""
        self.assertIn("KNET-017", _rule_ids(knet.audit_k8s_manifests_text(yaml_txt, check_namespace_baselines=False)))

    def test_knet_statefulset_host_pid_flagged(self) -> None:
        yaml_txt = """\
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: db
  namespace: data
spec:
  template:
    spec:
      hostPID: true
"""
        self.assertIn("KNET-017", _rule_ids(knet.audit_k8s_manifests_text(yaml_txt, check_namespace_baselines=False)))

    def test_knet_job_host_ipc_flagged(self) -> None:
        yaml_txt = """\
apiVersion: batch/v1
kind: Job
metadata:
  name: migrate
  namespace: data
spec:
  template:
    spec:
      hostIPC: true
"""
        self.assertIn("KNET-017", _rule_ids(knet.audit_k8s_manifests_text(yaml_txt, check_namespace_baselines=False)))

    def test_knet_clusterip_service_without_external_ips_clean(self) -> None:
        yaml_txt = """\
apiVersion: v1
kind: Service
metadata:
  name: internal-svc
  namespace: payments
spec:
  type: ClusterIP
  ports:
    - port: 443
"""
        self.assertEqual(knet.audit_k8s_manifests_text(yaml_txt, check_namespace_baselines=False), [])

    def test_knet_cilium_egress_l7_http_counts_as_l7_coverage(self) -> None:
        yaml_txt = """\
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: egress-l7
  namespace: payments
spec:
  egress:
    - toEndpoints:
        - matchLabels:
            app: ledger
      toPorts:
        - ports:
            - port: "8080"
              protocol: TCP
          rules:
            http:
              - method: "GET"
                path: "/healthz"
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: dd
  namespace: payments
spec:
  podSelector: {}
  policyTypes: [Ingress, Egress]
---
apiVersion: projectcalico.org/v3
kind: GlobalNetworkPolicy
metadata:
  name: deny-imds
spec:
  tier: security
  order: 100
  selector: all()
  egress:
    - action: Deny
      destination:
        nets: [169.254.169.254/32]
"""
        self.assertEqual(knet.audit_k8s_manifests_text(yaml_txt), [])

    def test_knet_cilium_dns_wildcard_double_star_flagged(self) -> None:
        yaml_txt = """\
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: star-fqdn
  namespace: payments
spec:
  egress:
    - toPorts:
        - ports:
            - port: "53"
              protocol: UDP
          rules:
            dns:
              - matchPattern: "*"
    - toFQDNs:
        - matchPattern: "*.*"
"""
        self.assertIn("KNET-012", _rule_ids(knet.audit_k8s_manifests_text(yaml_txt, check_namespace_baselines=False)))

    def test_knet_multi_namespace_isolated_evaluation(self) -> None:
        yaml_txt = """\
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: dd-a
  namespace: ns-a
spec:
  podSelector: {}
  policyTypes: [Ingress, Egress]
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: app-b
  namespace: ns-b
spec:
  template:
    spec:
      containers:
        - name: app
          image: app:1
"""
        findings = knet.audit_k8s_manifests_text(yaml_txt)
        ns_b_knet001 = [f for f in findings if f.rule_id == "KNET-001" and "ns-b" in f.message]
        ns_a_knet001 = [f for f in findings if f.rule_id == "KNET-001" and "ns-a" in f.message]
        self.assertEqual(len(ns_b_knet001), 1)
        self.assertEqual(len(ns_a_knet001), 0)

    def test_knet_audit_path_missing_raises_file_not_found(self) -> None:
        with self.assertRaises(FileNotFoundError):
            knet.audit_k8s_path("/nonexistent/path/to/manifests.yaml")

    def test_cicd_audit_path_missing_raises_file_not_found(self) -> None:
        with self.assertRaises(FileNotFoundError):
            cicd.audit_cicd_path("/nonexistent/path/to/workflow.yml")

    def test_composite_score_clamped_at_zero(self) -> None:
        c_rep = cicd.CICDAuditReport("t", 1, 10, "F", [])
        k_rep = knet.KNetAuditReport("t", 1, ["ns"], 10, "F", [])
        corrs = [
            cli.CorrelationFinding("ZTX-001", "CROSS_PILLAR", "CRITICAL", "t", "m", "f", 1, "r", "c"),
            cli.CorrelationFinding("ZTX-002", "CROSS_PILLAR", "CRITICAL", "t", "m", "f", 1, "r", "c"),
        ]
        score, grade = cli.compute_composite_score(c_rep, k_rep, corrs)
        self.assertEqual(score, 0)
        self.assertEqual(grade, "F")

    def test_composite_score_grade_b_c_d_thresholds(self) -> None:
        for val, expected in [(90, "A"), (85, "B"), (80, "B"), (75, "C"), (70, "C"), (65, "D"), (60, "D"), (59, "F")]:
            c_rep = cicd.CICDAuditReport("t", 1, val, "X", [])
            score, grade = cli.compute_composite_score(c_rep, None, [])
            self.assertEqual(score, val)
            self.assertEqual(grade, expected)

    def test_evaluate_gate_requires_at_least_one_path(self) -> None:
        with self.assertRaises(ValueError):
            cli.evaluate_gate()

    def test_sarif_level_mapping_covers_all_severities(self) -> None:
        self.assertEqual(cli.SARIF_LEVEL_MAP["CRITICAL"], "error")
        self.assertEqual(cli.SARIF_LEVEL_MAP["HIGH"], "error")
        self.assertEqual(cli.SARIF_LEVEL_MAP["MEDIUM"], "warning")
        self.assertEqual(cli.SARIF_LEVEL_MAP["LOW"], "note")


# Programmatically generate granular rule-catalog metadata & SARIF integrity verification tests
# for every single one of the 45 rules (CICD-001..020, KNET-001..020, ZTX-001..005)
class TestAll45RuleCatalogIntegrity(unittest.TestCase):
    """Per-rule metadata, severity, category, remediation, and SARIF rule registration checks."""


def _attach_per_rule_tests() -> None:
    all_rules: list[tuple[str, dict]] = []
    for rid in sorted(cicd.RULE_CATALOG):
        all_rules.append((rid, cicd.RULE_CATALOG[rid]))
    for rid in sorted(knet.RULE_CATALOG):
        all_rules.append((rid, knet.RULE_CATALOG[rid]))
    for rid in sorted(cli.ZTX_RULE_CATALOG):
        all_rules.append((rid, cli.ZTX_RULE_CATALOG[rid]))

    dummy_report = cli.UnifiedZeroTrustReport(
        cicd_report=None,
        knet_report=None,
        correlations=[],
        composite_score=100,
        grade="A",
        min_score=85,
        fail_on_severity=None,
        passed=True,
        exit_code=0,
    )
    sarif_rules_by_id = {
        r["id"]: r for r in cli.build_sarif_210(dummy_report)["runs"][0]["tool"]["driver"]["rules"]
    }

    for rule_id, meta in all_rules:
        def _make_test(rid: str = rule_id, m: dict = meta):
            def _test(self: unittest.TestCase) -> None:
                self.assertIn(m["severity"], {"CRITICAL", "HIGH", "MEDIUM", "LOW"})
                self.assertGreater(len(m["title"]), 10)
                self.assertGreater(len(m["remediation"]), 15)
                self.assertGreater(len(m["category"]), 5)
                self.assertIn(rid, sarif_rules_by_id)
                sr = sarif_rules_by_id[rid]
                self.assertEqual(sr["shortDescription"]["text"], m["title"])
                self.assertEqual(sr["help"]["text"], m["remediation"])
                self.assertEqual(sr["defaultConfiguration"]["level"], cli.SARIF_LEVEL_MAP[m["severity"]])
            return _test

        setattr(
            TestAll45RuleCatalogIntegrity,
            f"test_rule_metadata_and_sarif_registration_{rule_id.lower().replace('-', '_')}",
            _make_test(),
        )


_attach_per_rule_tests()


if __name__ == "__main__":
    unittest.main()
