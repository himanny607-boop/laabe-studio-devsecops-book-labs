#!/usr/bin/env python3
"""Comprehensive Zero-Dependency Test Suite for Book121 SBOM + Cloud IAM Engines.

Covers all 20 SBOM rules (SBOM-001..020), all 20 IAM rules (IAM-001..020), BIND-001
cross-layer correlation, CycloneDX 1.4/1.5/1.6 and SPDX 2.3/3.0 normalization, PURL/CPE
parsing, recursive-descent SPDX license expression AST evaluation, exact AWS policy
precedence (Explicit Deny > SCP > Boundary > Session > Identity), BFS/Dijkstra escalation
graph shortest-path discovery and cut-set remediation, OASIS SARIF 2.1.0 schema validation,
and deterministic CLI 0/1/2 exit codes.
"""

from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timezone
import json
from pathlib import Path
import tempfile
import unittest

import iam_leastpriv_auditor as iam_mod
import sbom_diff_auditor as sbom_mod
import sbom_iam_ci_gate as gate_mod


SHA256_A = "a" * 64
SHA256_B = "b" * 64
SHA512_A = "c" * 128


def make_clean_cdx(spec_version: str = "1.6") -> dict:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": spec_version,
        "serialNumber": "urn:uuid:11111111-2222-3333-4444-555555555555",
        "metadata": {
            "timestamp": "2026-12-09T00:00:00Z",
            "authors": [{"name": "Laabe SecOps"}],
            "component": {
                "bom-ref": "app-root",
                "name": "billing-api",
                "version": "1.0.0",
            },
        },
        "components": [
            {
                "bom-ref": "pkg:pypi/requests@2.32.3",
                "name": "requests",
                "version": "2.32.3",
                "purl": "pkg:pypi/requests@2.32.3",
                "cpe": "cpe:2.3:a:python-requests:requests:2.32.3:*:*:*:*:*:*:*",
                "supplier": {"name": "PSF"},
                "hashes": [{"alg": "SHA-256", "content": SHA256_A}],
                "licenses": [{"expression": "Apache-2.0"}],
            },
            {
                "bom-ref": "pkg:pypi/urllib3@2.2.3",
                "name": "urllib3",
                "version": "2.2.3",
                "purl": "pkg:pypi/urllib3@2.2.3",
                "supplier": {"name": "urllib3-maintainers"},
                "hashes": [{"alg": "SHA-256", "content": SHA256_B}],
                "licenses": [{"expression": "MIT"}],
            },
        ],
        "dependencies": [
            {"ref": "app-root", "dependsOn": ["pkg:pypi/requests@2.32.3"]},
            {"ref": "pkg:pypi/requests@2.32.3", "dependsOn": ["pkg:pypi/urllib3@2.2.3"]},
            {"ref": "pkg:pypi/urllib3@2.2.3", "dependsOn": []},
        ],
    }


def make_clean_spdx23() -> dict:
    return {
        "spdxVersion": "SPDX-2.3",
        "SPDXID": "SPDXRef-DOCUMENT",
        "documentNamespace": "https://example.org/spdx/billing-api-1.0.0",
        "creationInfo": {
            "created": "2026-12-09T00:00:00Z",
            "creators": ["Tool: sbom-gen-1.0"],
        },
        "documentDescribes": ["SPDXRef-App"],
        "packages": [
            {
                "SPDXID": "SPDXRef-App",
                "name": "billing-api",
                "versionInfo": "1.0.0",
                "supplier": "Organization: Acme",
                "licenseConcluded": "Apache-2.0",
            },
            {
                "SPDXID": "SPDXRef-Requests",
                "name": "requests",
                "versionInfo": "2.32.3",
                "supplier": "Organization: PSF",
                "licenseConcluded": "Apache-2.0",
                "checksums": [{"algorithm": "SHA256", "checksumValue": SHA256_A}],
                "externalRefs": [
                    {
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": "pkg:pypi/requests@2.32.3",
                    }
                ],
            },
        ],
        "relationships": [
            {
                "spdxElementId": "SPDXRef-App",
                "relationshipType": "DEPENDS_ON",
                "relatedSpdxElement": "SPDXRef-Requests",
            }
        ],
    }


def make_clean_spdx30() -> dict:
    return {
        "@context": "https://spdx.org/rdf/3.0.0/spdx-context.jsonld",
        "@graph": [
            {
                "type": "SpdxDocument",
                "spdxId": "urn:spdx:doc-1",
                "rootElement": ["urn:spdx:app"],
            },
            {
                "type": "CreationInfo",
                "specVersion": "3.0.0",
                "created": "2026-12-09T00:00:00Z",
                "createdBy": ["urn:spdx:agent:ci"],
            },
            {
                "type": "software_Package",
                "spdxId": "urn:spdx:pkg:requests",
                "name": "requests",
                "software_packageVersion": "2.32.3",
                "software_packageUrl": "pkg:pypi/requests@2.32.3",
                "suppliedBy": "PSF",
                "declaredLicense": "Apache-2.0",
                "verifiedUsing": [{"algorithm": "sha256", "hashValue": SHA256_A}],
            },
            {
                "type": "Relationship",
                "relationshipType": "dependsOn",
                "from": "urn:spdx:app",
                "to": ["urn:spdx:pkg:requests"],
            },
        ],
    }


def make_clean_iam_snapshot() -> dict:
    return {
        "aws": {
            "account_id": "123456789012",
            "scps": [
                {
                    "Version": "2012-10-17",
                    "Statement": [
                        {"Effect": "Allow", "Action": "*", "Resource": "*"},
                        {
                            "Effect": "Deny",
                            "Action": [
                                "cloudtrail:StopLogging",
                                "cloudtrail:DeleteTrail",
                                "organizations:LeaveOrganization",
                            ],
                            "Resource": "*",
                        },
                    ],
                }
            ],
            "principals": [
                {
                    "arn": "arn:aws:iam::123456789012:role/billing-readonly",
                    "type": "role",
                    "max_session_duration": 3600,
                    "trust_policy": {
                        "Version": "2012-10-17",
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Principal": {"Service": "ecs-tasks.amazonaws.com"},
                                "Action": "sts:AssumeRole",
                            }
                        ],
                    },
                    "managed_policies": [
                        {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Allow",
                                    "Action": ["s3:GetObject"],
                                    "Resource": "arn:aws:s3:::acme-billing-bucket/invoices/*",
                                }
                            ],
                        }
                    ],
                }
            ],
            "credential_report": [
                {"user": "<root_account>", "access_key_1_active": False, "mfa_active": True},
                {
                    "user": "deploy-bot",
                    "access_key_1_active": True,
                    "access_key_1_last_rotated": "2026-11-20T00:00:00Z",
                },
            ],
        },
        "gcp": {
            "project_id": "acme-prod-01",
            "bindings": [
                {
                    "role": "roles/storage.objectViewer",
                    "members": ["serviceAccount:billing@acme-prod-01.iam.gserviceaccount.com"],
                    "resource": "projects/acme-prod-01/buckets/invoices",
                }
            ],
            "service_accounts": [
                {
                    "email": "billing@acme-prod-01.iam.gserviceaccount.com",
                    "keys": [
                        {
                            "key_id": "k1",
                            "key_type": "USER_MANAGED",
                            "created_at": "2026-11-25T00:00:00Z",
                        }
                    ],
                }
            ],
        },
    }


class TestPURLCPEAndSPDXParser(unittest.TestCase):
    """Tests 1-14: PURL, CPE, Levenshtein, and Recursive-Descent SPDX License AST."""

    def test_01_parse_purl_full_components(self) -> None:
        p = sbom_mod.parse_purl(
            "pkg:maven/org.apache.commons/commons-lang3@3.14.0?classifier=sources&type=jar#src/main"
        )
        self.assertEqual(p.type, "maven")
        self.assertEqual(p.namespace, "org.apache.commons")
        self.assertEqual(p.name, "commons-lang3")
        self.assertEqual(p.version, "3.14.0")
        self.assertEqual(dict(p.qualifiers)["classifier"], "sources")
        self.assertEqual(p.subpath, "src/main")

    def test_02_parse_purl_pypi_pep503_normalization(self) -> None:
        p = sbom_mod.parse_purl("pkg:PYPI/Typing_Extensions@4.12.2")
        self.assertEqual(p.type, "pypi")
        self.assertEqual(p.name, "typing-extensions")
        self.assertEqual(p.canonical, "pkg:pypi/typing-extensions@4.12.2")

    def test_03_parse_purl_rejects_missing_scheme(self) -> None:
        with self.assertRaises(ValueError):
            sbom_mod.parse_purl("pypi/requests@2.32.3")

    def test_04_parse_purl_rejects_path_traversal_subpath(self) -> None:
        with self.assertRaises(ValueError):
            sbom_mod.parse_purl("pkg:npm/lodash@4.17.21#../secret")

    def test_05_parse_purl_rejects_malformed_qualifier(self) -> None:
        with self.assertRaises(ValueError):
            sbom_mod.parse_purl("pkg:npm/lodash@4.17.21?brokenqualifier")

    def test_06_validate_cpe_23_and_22(self) -> None:
        self.assertTrue(sbom_mod.validate_cpe("cpe:2.3:a:openssl:openssl:3.0.15:*:*:*:*:*:*:*"))
        self.assertTrue(sbom_mod.validate_cpe("cpe:/a:apache:http_server:2.4.62"))
        self.assertFalse(sbom_mod.validate_cpe("cpe:2.3:a:too:short"))
        self.assertFalse(sbom_mod.validate_cpe("not-a-cpe"))

    def test_07_spdx_parser_or_permissive_avoids_copyleft(self) -> None:
        ast = sbom_mod.parse_spdx_expression("GPL-3.0-only OR MIT")
        self.assertFalse(
            sbom_mod.evaluate_copyleft_contamination(ast, sbom_mod.DEFAULT_COPYLEFT_LICENSES)
        )

    def test_08_spdx_parser_and_triggers_copyleft(self) -> None:
        ast = sbom_mod.parse_spdx_expression("GPL-3.0-only AND MIT")
        self.assertTrue(
            sbom_mod.evaluate_copyleft_contamination(ast, sbom_mod.DEFAULT_COPYLEFT_LICENSES)
        )

    def test_09_spdx_parser_nested_precedence(self) -> None:
        ast = sbom_mod.parse_spdx_expression("(Apache-2.0 OR MIT) AND (BSD-3-Clause OR AGPL-3.0-only)")
        self.assertFalse(
            sbom_mod.evaluate_copyleft_contamination(ast, sbom_mod.DEFAULT_COPYLEFT_LICENSES)
        )

    def test_10_spdx_parser_nested_forced_copyleft(self) -> None:
        ast = sbom_mod.parse_spdx_expression("(Apache-2.0 OR MIT) AND (GPL-3.0-only OR AGPL-3.0-only)")
        self.assertTrue(
            sbom_mod.evaluate_copyleft_contamination(ast, sbom_mod.DEFAULT_COPYLEFT_LICENSES)
        )

    def test_11_spdx_parser_with_classpath_exception(self) -> None:
        ast = sbom_mod.parse_spdx_expression("GPL-2.0-only WITH Classpath-exception-2.0")
        lics, excs = sbom_mod.collect_license_ids(ast)
        self.assertIn("GPL-2.0-only", lics)
        self.assertIn("Classpath-exception-2.0", excs)
        self.assertFalse(
            sbom_mod.evaluate_copyleft_contamination(ast, sbom_mod.DEFAULT_COPYLEFT_LICENSES)
        )

    def test_12_spdx_parser_rejects_unbalanced_parens(self) -> None:
        with self.assertRaises(sbom_mod.SPDXExpressionError):
            sbom_mod.parse_spdx_expression("(MIT AND Apache-2.0")

    def test_13_spdx_parser_rejects_dangling_operator(self) -> None:
        with self.assertRaises(sbom_mod.SPDXExpressionError):
            sbom_mod.parse_spdx_expression("MIT AND")

    def test_14_levenshtein_bounded_distance(self) -> None:
        self.assertEqual(sbom_mod.levenshtein_distance("requests", "requets"), 1)
        self.assertEqual(sbom_mod.levenshtein_distance("urllib3", "ur1lib3"), 1)
        self.assertEqual(sbom_mod.levenshtein_distance("cryptography", "cryptogrphy"), 1)
        self.assertGreater(sbom_mod.levenshtein_distance("requests", "kubernetes", max_dist=2), 2)


class TestSBOMNormalizersAndAll20Rules(unittest.TestCase):
    """Tests 15-40: CycloneDX 1.4/1.5/1.6, SPDX 2.3/3.0, and SBOM-001 through SBOM-020."""

    def test_15_clean_cyclonedx_16_zero_findings(self) -> None:
        rep = sbom_mod.audit_sbom(sbom_mod.load_and_normalize_sbom(make_clean_cdx("1.6")))
        self.assertEqual(rep["summary"]["total_findings"], 0)

    def test_16_clean_cyclonedx_14_and_15_supported(self) -> None:
        for ver in ("1.4", "1.5"):
            rep = sbom_mod.audit_sbom(sbom_mod.load_and_normalize_sbom(make_clean_cdx(ver)))
            self.assertEqual(rep["summary"]["total_findings"], 0)

    def test_17_clean_spdx_23_zero_findings(self) -> None:
        rep = sbom_mod.audit_sbom(sbom_mod.load_and_normalize_sbom(make_clean_spdx23()))
        self.assertEqual(rep["summary"]["total_findings"], 0)

    def test_18_clean_spdx_30_zero_findings(self) -> None:
        rep = sbom_mod.audit_sbom(sbom_mod.load_and_normalize_sbom(make_clean_spdx30()))
        self.assertEqual(rep["summary"]["total_findings"], 0)

    def test_19_nested_cyclonedx_components_flattened(self) -> None:
        doc = make_clean_cdx()
        doc["components"][0]["components"] = [
            {
                "bom-ref": "pkg:pypi/idna@3.10",
                "name": "idna",
                "version": "3.10",
                "purl": "pkg:pypi/idna@3.10",
                "supplier": {"name": "kjd"},
                "hashes": [{"alg": "SHA-256", "content": SHA256_A}],
                "licenses": [{"expression": "BSD-3-Clause"}],
            }
        ]
        doc["dependencies"].append({"ref": "pkg:pypi/urllib3@2.2.3", "dependsOn": ["pkg:pypi/idna@3.10"]})
        sbom = sbom_mod.load_and_normalize_sbom(doc)
        self.assertEqual(len(sbom.components), 3)

    def test_20_rule_sbom_001_missing_or_malformed_purl(self) -> None:
        doc = make_clean_cdx()
        doc["components"][0]["purl"] = "not-a-valid-purl"
        rep = sbom_mod.audit_sbom(sbom_mod.load_and_normalize_sbom(doc))
        self.assertIn("SBOM-001", [f["rule_id"] for f in rep["findings"]])

    def test_21_rule_sbom_002_malformed_cpe_and_required_cpe(self) -> None:
        doc = make_clean_cdx()
        doc["components"][0]["cpe"] = "cpe:invalid"
        rep = sbom_mod.audit_sbom(sbom_mod.load_and_normalize_sbom(doc))
        self.assertIn("SBOM-002", [f["rule_id"] for f in rep["findings"]])

        doc2 = make_clean_cdx()
        rep2 = sbom_mod.audit_sbom(
            sbom_mod.load_and_normalize_sbom(doc2),
            policy=sbom_mod.SBOMAuditPolicy(require_cpe=True),
        )
        self.assertIn("SBOM-002", [f["rule_id"] for f in rep2["findings"]])

    def test_22_rule_sbom_003_unpinned_version(self) -> None:
        doc = make_clean_cdx()
        doc["components"][0]["version"] = "^2.32.0"
        rep = sbom_mod.audit_sbom(sbom_mod.load_and_normalize_sbom(doc))
        self.assertIn("SBOM-003", [f["rule_id"] for f in rep["findings"]])

    def test_23_rule_sbom_004_missing_strong_hash(self) -> None:
        doc = make_clean_cdx()
        doc["components"][0]["hashes"] = []
        rep = sbom_mod.audit_sbom(sbom_mod.load_and_normalize_sbom(doc))
        self.assertIn("SBOM-004", [f["rule_id"] for f in rep["findings"]])

    def test_24_rule_sbom_005_weak_hash_only(self) -> None:
        doc = make_clean_cdx()
        doc["components"][0]["hashes"] = [{"alg": "MD5", "content": "0" * 32}]
        rep = sbom_mod.audit_sbom(sbom_mod.load_and_normalize_sbom(doc))
        rule_ids = [f["rule_id"] for f in rep["findings"]]
        self.assertIn("SBOM-005", rule_ids)
        self.assertIn("SBOM-004", rule_ids)

    def test_25_rule_sbom_006_hash_drift_same_version(self) -> None:
        base = sbom_mod.load_and_normalize_sbom(make_clean_cdx())
        cand_doc = make_clean_cdx()
        cand_doc["components"][0]["hashes"] = [{"alg": "SHA-256", "content": "f" * 64}]
        cand = sbom_mod.load_and_normalize_sbom(cand_doc)
        rep = sbom_mod.audit_sbom(cand, baseline=base)
        self.assertIn("SBOM-006", [f["rule_id"] for f in rep["findings"]])
        self.assertEqual(len(rep["diff"]["hash_drifted"]), 1)

    def test_26_rule_sbom_007_supplier_mutation(self) -> None:
        base = sbom_mod.load_and_normalize_sbom(make_clean_cdx())
        cand_doc = make_clean_cdx()
        cand_doc["components"][0]["supplier"] = {"name": "ShadowMaintainer LLC"}
        rep = sbom_mod.audit_sbom(sbom_mod.load_and_normalize_sbom(cand_doc), baseline=base)
        self.assertIn("SBOM-007", [f["rule_id"] for f in rep["findings"]])
        self.assertEqual(len(rep["diff"]["supplier_mutated"]), 1)

    def test_27_rule_sbom_008_version_downgrade(self) -> None:
        base = sbom_mod.load_and_normalize_sbom(make_clean_cdx())
        cand_doc = make_clean_cdx()
        cand_doc["components"][0]["version"] = "2.28.0"
        cand_doc["components"][0]["purl"] = "pkg:pypi/requests@2.28.0"
        rep = sbom_mod.audit_sbom(sbom_mod.load_and_normalize_sbom(cand_doc), baseline=base)
        self.assertIn("SBOM-008", [f["rule_id"] for f in rep["findings"]])
        self.assertEqual(len(rep["diff"]["downgraded"]), 1)

    def test_28_semantic_diff_upgrade_and_removal(self) -> None:
        base = sbom_mod.load_and_normalize_sbom(make_clean_cdx())
        cand_doc = make_clean_cdx()
        cand_doc["components"][0]["version"] = "2.33.0"
        cand_doc["components"][0]["purl"] = "pkg:pypi/requests@2.33.0"
        cand_doc["components"] = [cand_doc["components"][0]]
        cand_doc["dependencies"] = [{"ref": "app-root", "dependsOn": ["pkg:pypi/requests@2.32.3"]}]
        rep = sbom_mod.audit_sbom(sbom_mod.load_and_normalize_sbom(cand_doc), baseline=base)
        self.assertEqual(len(rep["diff"]["upgraded"]), 1)
        self.assertEqual(len(rep["diff"]["removed"]), 1)

    def test_29_rule_sbom_009_typosquatting_detector(self) -> None:
        base = sbom_mod.load_and_normalize_sbom(make_clean_cdx())
        cand_doc = make_clean_cdx()
        cand_doc["components"].append(
            {
                "bom-ref": "pkg:pypi/requets@2.32.3",
                "name": "requets",
                "version": "2.32.3",
                "purl": "pkg:pypi/requets@2.32.3",
                "supplier": {"name": "Unknown"},
                "hashes": [{"alg": "SHA-256", "content": SHA256_A}],
                "licenses": [{"expression": "MIT"}],
            }
        )
        cand_doc["dependencies"][0]["dependsOn"].append("pkg:pypi/requets@2.32.3")
        rep = sbom_mod.audit_sbom(sbom_mod.load_and_normalize_sbom(cand_doc), baseline=base)
        self.assertIn("SBOM-009", [f["rule_id"] for f in rep["findings"]])

    def test_30_rule_sbom_010_dependency_confusion(self) -> None:
        doc = make_clean_cdx()
        doc["components"].append(
            {
                "bom-ref": "pkg:pypi/acme-internal-auth@9.9.9",
                "name": "acme-internal-auth",
                "version": "9.9.9",
                "purl": "pkg:pypi/acme-internal-auth@9.9.9?repository_url=https://pypi.org/simple",
                "supplier": {"name": "ExternalActor"},
                "hashes": [{"alg": "SHA-256", "content": SHA256_A}],
                "licenses": [{"expression": "MIT"}],
            }
        )
        doc["dependencies"][0]["dependsOn"].append("pkg:pypi/acme-internal-auth@9.9.9")
        pol = sbom_mod.SBOMAuditPolicy(
            internal_prefixes=["acme-internal-"],
            internal_suppliers=["acme corp"],
        )
        rep = sbom_mod.audit_sbom(sbom_mod.load_and_normalize_sbom(doc), policy=pol)
        self.assertIn("SBOM-010", [f["rule_id"] for f in rep["findings"]])

    def test_31_rule_sbom_011_copyleft_contamination(self) -> None:
        doc = make_clean_cdx()
        doc["components"][0]["licenses"] = [{"expression": "AGPL-3.0-only AND MIT"}]
        rep = sbom_mod.audit_sbom(sbom_mod.load_and_normalize_sbom(doc))
        self.assertIn("SBOM-011", [f["rule_id"] for f in rep["findings"]])

    def test_32_rule_sbom_011_dual_license_permissive_passes(self) -> None:
        doc = make_clean_cdx()
        doc["components"][0]["licenses"] = [{"expression": "GPL-3.0-only OR Apache-2.0"}]
        rep = sbom_mod.audit_sbom(sbom_mod.load_and_normalize_sbom(doc))
        self.assertNotIn("SBOM-011", [f["rule_id"] for f in rep["findings"]])

    def test_33_rule_sbom_012_unknown_and_invalid_license(self) -> None:
        doc = make_clean_cdx()
        doc["components"][0]["licenses"] = [{"expression": "NOASSERTION"}]
        doc["components"][1]["licenses"] = [{"expression": "FakeLicense-9.9"}]
        rep = sbom_mod.audit_sbom(sbom_mod.load_and_normalize_sbom(doc))
        hits = [f for f in rep["findings"] if f["rule_id"] == "SBOM-012"]
        self.assertEqual(len(hits), 2)

    def test_34_rule_sbom_013_missing_ntia_document_metadata(self) -> None:
        doc = make_clean_cdx()
        doc["metadata"] = {}
        rep = sbom_mod.audit_sbom(sbom_mod.load_and_normalize_sbom(doc))
        self.assertIn("SBOM-013", [f["rule_id"] for f in rep["findings"]])

    def test_35_rule_sbom_014_missing_component_supplier(self) -> None:
        doc = make_clean_cdx()
        del doc["components"][0]["supplier"]
        rep = sbom_mod.audit_sbom(sbom_mod.load_and_normalize_sbom(doc))
        self.assertIn("SBOM-014", [f["rule_id"] for f in rep["findings"]])

    def test_36_rule_sbom_015_orphan_component(self) -> None:
        doc = make_clean_cdx()
        doc["components"].append(
            {
                "bom-ref": "pkg:pypi/shadow-orphan@1.0.0",
                "name": "shadow-orphan",
                "version": "1.0.0",
                "purl": "pkg:pypi/shadow-orphan@1.0.0",
                "supplier": {"name": "Someone"},
                "hashes": [{"alg": "SHA-256", "content": SHA256_A}],
                "licenses": [{"expression": "MIT"}],
            }
        )
        rep = sbom_mod.audit_sbom(sbom_mod.load_and_normalize_sbom(doc))
        self.assertIn("SBOM-015", [f["rule_id"] for f in rep["findings"]])

    def test_37_rule_sbom_016_dependency_cycle(self) -> None:
        doc = make_clean_cdx()
        doc["dependencies"].append(
            {"ref": "pkg:pypi/urllib3@2.2.3", "dependsOn": ["pkg:pypi/requests@2.32.3"]}
        )
        rep = sbom_mod.audit_sbom(sbom_mod.load_and_normalize_sbom(doc))
        self.assertIn("SBOM-016", [f["rule_id"] for f in rep["findings"]])

    def test_38_rule_sbom_017_unresolved_vex_vulnerability(self) -> None:
        doc = make_clean_cdx()
        doc["vulnerabilities"] = [
            {
                "id": "CVE-2026-99999",
                "analysis": {"state": "affected"},
                "affects": [{"ref": "pkg:pypi/requests@2.32.3"}],
                "ratings": [{"severity": "high"}],
            },
            {
                "id": "CVE-2025-11111",
                "analysis": {"state": "not_affected", "justification": "code_not_reachable"},
                "affects": [{"ref": "pkg:pypi/urllib3@2.2.3"}],
            },
        ]
        rep = sbom_mod.audit_sbom(sbom_mod.load_and_normalize_sbom(doc))
        vex_hits = [f for f in rep["findings"] if f["rule_id"] == "SBOM-017"]
        self.assertEqual(len(vex_hits), 1)
        self.assertEqual(vex_hits[0]["evidence"]["vuln_id"], "CVE-2026-99999")

    def test_39_rule_sbom_018_and_sbom_019_allowlist_and_duplicate(self) -> None:
        doc = make_clean_cdx()
        doc["components"].append(deepcopy(doc["components"][0]))
        pol = sbom_mod.SBOMAuditPolicy(strict_allowlist=True, allowlist_packages=["requests"])
        rep = sbom_mod.audit_sbom(sbom_mod.load_and_normalize_sbom(doc), policy=pol)
        rids = [f["rule_id"] for f in rep["findings"]]
        self.assertIn("SBOM-018", rids)
        self.assertIn("SBOM-019", rids)

    def test_40_rule_sbom_020_deprecated_spec_and_missing_serial(self) -> None:
        doc = make_clean_cdx("1.2")
        del doc["serialNumber"]
        rep = sbom_mod.audit_sbom(sbom_mod.load_and_normalize_sbom(doc))
        hits = [f for f in rep["findings"] if f["rule_id"] == "SBOM-020"]
        self.assertEqual(len(hits), 2)


class TestAWSPolicyEvaluatorPrecedence(unittest.TestCase):
    """Tests 41-48: Exact AWS Policy Evaluation Precedence & Condition Keys."""

    def test_41_explicit_deny_overrides_identity_allow(self) -> None:
        pol = {
            "Statement": [
                {"Effect": "Allow", "Action": "s3:*", "Resource": "*"},
                {"Effect": "Deny", "Action": "s3:DeleteBucket", "Resource": "*"},
            ]
        }
        res = iam_mod.AWSPolicyEvaluator.evaluate("s3:DeleteBucket", "arn:aws:s3:::prod", [pol])
        self.assertEqual(res.decision, "EXPLICIT_DENY")

    def test_42_scp_implicit_deny_blocks_identity_allow(self) -> None:
        id_pol = {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
        scp = {"Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]}
        res = iam_mod.AWSPolicyEvaluator.evaluate(
            "iam:CreateUser", "*", [id_pol], scps=[scp]
        )
        self.assertEqual(res.decision, "IMPLICIT_DENY")

    def test_43_scp_explicit_deny_beats_everything(self) -> None:
        id_pol = {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
        scp = {
            "Statement": [
                {"Effect": "Allow", "Action": "*", "Resource": "*"},
                {"Effect": "Deny", "Action": "iam:AttachRolePolicy", "Resource": "*"},
            ]
        }
        res = iam_mod.AWSPolicyEvaluator.evaluate(
            "iam:AttachRolePolicy", "*", [id_pol], scps=[scp]
        )
        self.assertEqual(res.decision, "EXPLICIT_DENY")

    def test_44_permissions_boundary_caps_identity_allow(self) -> None:
        id_pol = {"Statement": [{"Effect": "Allow", "Action": "iam:*", "Resource": "*"}]}
        boundary = {"Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]}
        res = iam_mod.AWSPolicyEvaluator.evaluate(
            "iam:AttachRolePolicy", "*", [id_pol], permissions_boundary=boundary
        )
        self.assertEqual(res.decision, "IMPLICIT_DENY")

    def test_45_session_policy_caps_boundary_and_identity(self) -> None:
        id_pol = {"Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]}
        boundary = {"Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]}
        sess = {"Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]}
        r_ok = iam_mod.AWSPolicyEvaluator.evaluate(
            "s3:GetObject", "arn:aws:s3:::b/k", [id_pol], permissions_boundary=boundary, session_policies=[sess]
        )
        r_no = iam_mod.AWSPolicyEvaluator.evaluate(
            "s3:PutObject", "arn:aws:s3:::b/k", [id_pol], permissions_boundary=boundary, session_policies=[sess]
        )
        self.assertEqual(r_ok.decision, "ALLOW")
        self.assertEqual(r_no.decision, "IMPLICIT_DENY")

    def test_46_condition_bool_and_string_equals(self) -> None:
        id_pol = {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": "kms:Decrypt",
                    "Resource": "*",
                    "Condition": {
                        "Bool": {"aws:MultiFactorAuthPresent": "true"},
                        "StringEquals": {"aws:PrincipalOrgID": "o-123456"},
                    },
                }
            ]
        }
        ok = iam_mod.AWSPolicyEvaluator.evaluate(
            "kms:Decrypt",
            "*",
            [id_pol],
            context={"aws:MultiFactorAuthPresent": True, "aws:PrincipalOrgID": "o-123456"},
        )
        no = iam_mod.AWSPolicyEvaluator.evaluate(
            "kms:Decrypt",
            "*",
            [id_pol],
            context={"aws:MultiFactorAuthPresent": False, "aws:PrincipalOrgID": "o-123456"},
        )
        self.assertEqual(ok.decision, "ALLOW")
        self.assertEqual(no.decision, "IMPLICIT_DENY")

    def test_47_condition_ifexists_and_null_operator(self) -> None:
        pol = {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": "s3:GetObject",
                    "Resource": "*",
                    "Condition": {
                        "StringEqualsIfExists": {"aws:SourceVpc": "vpc-123"},
                        "Null": {"aws:TokenIssueTime": "false"},
                    },
                }
            ]
        }
        res = iam_mod.AWSPolicyEvaluator.evaluate(
            "s3:GetObject", "*", [pol], context={"aws:TokenIssueTime": "2026-12-09T00:00:00Z"}
        )
        self.assertEqual(res.decision, "ALLOW")

    def test_48_not_action_allow_semantics(self) -> None:
        pol = {"Statement": [{"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}]}
        r_s3 = iam_mod.AWSPolicyEvaluator.evaluate("s3:GetObject", "*", [pol])
        r_iam = iam_mod.AWSPolicyEvaluator.evaluate("iam:CreateUser", "*", [pol])
        self.assertEqual(r_s3.decision, "ALLOW")
        self.assertEqual(r_iam.decision, "IMPLICIT_DENY")


class TestAll20IAMRulesAndEscalationGraph(unittest.TestCase):
    """Tests 49-71: IAM-001 through IAM-020 + AWS/GCP Escalation Graph & Cut-Set."""

    def test_49_clean_iam_snapshot_zero_findings(self) -> None:
        rep = iam_mod.audit_iam_snapshot(make_clean_iam_snapshot())
        self.assertEqual(rep["summary"]["total_findings"], 0)
        self.assertEqual(rep["summary"]["escalation_paths_found"], 0)

    def test_50_rule_iam_001_full_wildcard_admin(self) -> None:
        snap = make_clean_iam_snapshot()
        snap["aws"]["principals"][0]["managed_policies"] = [
            {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
        ]
        rep = iam_mod.audit_iam_snapshot(snap)
        self.assertIn("IAM-001", [f["rule_id"] for f in rep["findings"]])

    def test_51_rule_iam_002_broad_service_wildcard(self) -> None:
        snap = make_clean_iam_snapshot()
        snap["aws"]["principals"][0]["managed_policies"] = [
            {"Statement": [{"Effect": "Allow", "Action": ["s3:*", "kms:*"], "Resource": "arn:aws:s3:::b/*"}]}
        ]
        rep = iam_mod.audit_iam_snapshot(snap)
        self.assertIn("IAM-002", [f["rule_id"] for f in rep["findings"]])

    def test_52_rule_iam_003_wildcard_resource_sensitive_action(self) -> None:
        snap = make_clean_iam_snapshot()
        snap["aws"]["principals"][0]["managed_policies"] = [
            {"Statement": [{"Effect": "Allow", "Action": "secretsmanager:GetSecretValue", "Resource": "*"}]}
        ]
        rep = iam_mod.audit_iam_snapshot(snap)
        self.assertIn("IAM-003", [f["rule_id"] for f in rep["findings"]])

    def test_53_rule_iam_004_public_trust_policy(self) -> None:
        snap = make_clean_iam_snapshot()
        snap["aws"]["principals"][0]["trust_policy"] = {
            "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole"}]
        }
        rep = iam_mod.audit_iam_snapshot(snap)
        self.assertIn("IAM-004", [f["rule_id"] for f in rep["findings"]])

    def test_54_rule_iam_005_cross_account_missing_external_id(self) -> None:
        snap = make_clean_iam_snapshot()
        snap["aws"]["principals"][0]["trust_policy"] = {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": "arn:aws:iam::999988887777:root"},
                    "Action": "sts:AssumeRole",
                }
            ]
        }
        rep = iam_mod.audit_iam_snapshot(snap)
        self.assertIn("IAM-005", [f["rule_id"] for f in rep["findings"]])

    def test_55_rule_iam_005_passes_with_external_id(self) -> None:
        snap = make_clean_iam_snapshot()
        snap["aws"]["principals"][0]["trust_policy"] = {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": "arn:aws:iam::999988887777:root"},
                    "Action": "sts:AssumeRole",
                    "Condition": {"StringEquals": {"sts:ExternalId": "ext-948271"}},
                }
            ]
        }
        rep = iam_mod.audit_iam_snapshot(snap)
        self.assertNotIn("IAM-005", [f["rule_id"] for f in rep["findings"]])

    def test_56_rule_iam_006_missing_mfa_human_role_and_user(self) -> None:
        snap = make_clean_iam_snapshot()
        snap["aws"]["principals"][0]["human_assumable"] = True
        rep = iam_mod.audit_iam_snapshot(snap)
        self.assertIn("IAM-006", [f["rule_id"] for f in rep["findings"]])

    def test_57_rule_iam_007_public_kms_and_s3_resource_policy(self) -> None:
        snap = make_clean_iam_snapshot()
        snap["aws"]["resource_policies"] = [
            {
                "resource_arn": "arn:aws:kms:us-east-1:123456789012:key/abc",
                "policy": {
                    "Statement": [
                        {"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "kms:Decrypt", "Resource": "*"}
                    ]
                },
            }
        ]
        rep = iam_mod.audit_iam_snapshot(snap)
        self.assertIn("IAM-007", [f["rule_id"] for f in rep["findings"]])

    def test_58_rule_iam_008_root_access_key_and_no_mfa(self) -> None:
        snap = make_clean_iam_snapshot()
        snap["aws"]["credential_report"][0] = {
            "user": "<root_account>",
            "access_key_1_active": True,
            "mfa_active": False,
        }
        rep = iam_mod.audit_iam_snapshot(snap)
        self.assertIn("IAM-008", [f["rule_id"] for f in rep["findings"]])

    def test_59_rule_iam_009_stale_long_lived_access_key(self) -> None:
        snap = make_clean_iam_snapshot()
        snap["aws"]["credential_report"][1]["access_key_1_last_rotated"] = "2026-01-01T00:00:00Z"
        rep = iam_mod.audit_iam_snapshot(snap, reference_time=datetime(2026, 12, 9, tzinfo=timezone.utc))
        self.assertIn("IAM-009", [f["rule_id"] for f in rep["findings"]])

    def test_60_rule_iam_010_over_permissive_inline_policy(self) -> None:
        snap = make_clean_iam_snapshot()
        snap["aws"]["principals"][0]["inline_policies"] = [
            {"Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]}
        ]
        rep = iam_mod.audit_iam_snapshot(snap)
        self.assertIn("IAM-010", [f["rule_id"] for f in rep["findings"]])

    def test_61_rule_iam_011_missing_permissions_boundary(self) -> None:
        snap = make_clean_iam_snapshot()
        snap["aws"]["principals"][0]["managed_policies"] = [
            {"Statement": [{"Effect": "Allow", "Action": "iam:CreateRole", "Resource": "arn:aws:iam::123456789012:role/app-*"}]}
        ]
        rep = iam_mod.audit_iam_snapshot(snap)
        self.assertIn("IAM-011", [f["rule_id"] for f in rep["findings"]])

    def test_62_rule_iam_012_scp_missing_guardrail_denies(self) -> None:
        snap = make_clean_iam_snapshot()
        snap["aws"]["scps"] = [{"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}]
        rep = iam_mod.audit_iam_snapshot(snap)
        self.assertIn("IAM-012", [f["rule_id"] for f in rep["findings"]])

    def test_63_rule_iam_013_effective_policy_allows_admin_attach(self) -> None:
        snap = make_clean_iam_snapshot()
        snap["aws"]["principals"][0]["managed_policies"] = [
            {"Statement": [{"Effect": "Allow", "Action": "iam:AttachRolePolicy", "Resource": "*"}]}
        ]
        rep = iam_mod.audit_iam_snapshot(snap)
        self.assertIn("IAM-013", [f["rule_id"] for f in rep["findings"]])

    def test_64_rule_iam_013_suppressed_when_boundary_blocks_attach(self) -> None:
        snap = make_clean_iam_snapshot()
        snap["aws"]["principals"][0]["managed_policies"] = [
            {"Statement": [{"Effect": "Allow", "Action": "iam:AttachRolePolicy", "Resource": "*"}]}
        ]
        snap["aws"]["principals"][0]["permissions_boundary"] = {
            "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]
        }
        rep = iam_mod.audit_iam_snapshot(snap)
        self.assertNotIn("IAM-013", [f["rule_id"] for f in rep["findings"]])

    def test_65_rule_iam_014_aws_passrole_lambda_escalation_graph(self) -> None:
        snap = make_clean_iam_snapshot()
        snap["aws"]["principals"] = [
            {
                "arn": "arn:aws:iam::123456789012:role/ci-builder",
                "type": "role",
                "managed_policies": [
                    {
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Action": [
                                    "iam:PassRole",
                                    "lambda:CreateFunction",
                                    "lambda:InvokeFunction",
                                ],
                                "Resource": "*",
                            }
                        ]
                    }
                ],
            },
            {
                "arn": "arn:aws:iam::123456789012:role/lambda-admin",
                "type": "role",
                "is_privileged": True,
                "breakglass_exempt": True,
                "trust_policy": {
                    "Statement": [
                        {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}
                    ]
                },
                "managed_policies": [],
            },
        ]
        rep = iam_mod.audit_iam_snapshot(snap)
        self.assertIn("IAM-014", [f["rule_id"] for f in rep["findings"]])
        self.assertEqual(rep["summary"]["escalation_paths_found"], 1)
        self.assertEqual(
            rep["escalation_paths"][0]["chain"][0]["technique"],
            "AWS:PassRole+LambdaCreateFunction",
        )
        self.assertGreaterEqual(len(rep["recommended_cut_set"]), 1)

    def test_66_rule_iam_014_aws_multi_hop_assume_role_chain(self) -> None:
        snap = make_clean_iam_snapshot()
        snap["aws"]["principals"] = [
            {
                "arn": "arn:aws:iam::123456789012:role/web-tier",
                "type": "role",
                "managed_policies": [
                    {
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Action": "sts:AssumeRole",
                                "Resource": "arn:aws:iam::123456789012:role/ops-jump",
                            }
                        ]
                    }
                ],
            },
            {
                "arn": "arn:aws:iam::123456789012:role/ops-jump",
                "type": "role",
                "trust_policy": {
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"AWS": "arn:aws:iam::123456789012:role/web-tier"},
                            "Action": "sts:AssumeRole",
                        }
                    ]
                },
                "managed_policies": [
                    {
                        "Statement": [
                            {"Effect": "Allow", "Action": "iam:CreatePolicyVersion", "Resource": "*"}
                        ]
                    }
                ],
            },
        ]
        rep = iam_mod.audit_iam_snapshot(snap)
        web_paths = [
            p for p in rep["escalation_paths"] if p["start_principal"].endswith(":role/web-tier")
        ]
        self.assertEqual(len(web_paths), 1)
        self.assertEqual(web_paths[0]["hop_count"], 2)

    def test_67_rule_iam_015_and_iam_016_gcp_primitive_and_public(self) -> None:
        snap = make_clean_iam_snapshot()
        snap["gcp"]["bindings"] = [
            {"role": "roles/owner", "members": ["serviceAccount:ci@acme-prod-01.iam.gserviceaccount.com"]},
            {"role": "roles/storage.objectViewer", "members": ["allUsers"]},
        ]
        rep = iam_mod.audit_iam_snapshot(snap)
        rids = [f["rule_id"] for f in rep["findings"]]
        self.assertIn("IAM-015", rids)
        self.assertIn("IAM-016", rids)

    def test_68_rule_iam_017_gcp_custom_role_dangerous_perms(self) -> None:
        snap = make_clean_iam_snapshot()
        snap["gcp"]["custom_roles"] = [
            {
                "name": "projects/acme-prod-01/roles/customDeployer",
                "permissions": [
                    "iam.serviceAccounts.actAs",
                    "cloudfunctions.functions.create",
                ],
            }
        ]
        rep = iam_mod.audit_iam_snapshot(snap)
        self.assertIn("IAM-017", [f["rule_id"] for f in rep["findings"]])

    def test_69_rule_iam_018_gcp_impersonation_and_old_sa_key(self) -> None:
        snap = make_clean_iam_snapshot()
        snap["gcp"]["bindings"].append(
            {
                "role": "roles/iam.serviceAccountTokenCreator",
                "members": ["user:dev@acme.io"],
            }
        )
        snap["gcp"]["service_accounts"][0]["keys"][0]["created_at"] = "2025-12-01T00:00:00Z"
        rep = iam_mod.audit_iam_snapshot(snap)
        hits = [f for f in rep["findings"] if f["rule_id"] == "IAM-018"]
        self.assertEqual(len(hits), 2)

    def test_70_rule_iam_019_gcp_actas_cloudfunction_escalation_graph(self) -> None:
        snap = make_clean_iam_snapshot()
        snap["gcp"]["service_accounts"] = [
            {"email": "dev-ci@acme-prod-01.iam.gserviceaccount.com", "is_privileged": False},
            {"email": "prod-admin@acme-prod-01.iam.gserviceaccount.com", "is_privileged": True},
        ]
        snap["gcp"]["bindings"] = [
            {
                "role": "roles/iam.serviceAccountUser",
                "members": ["serviceAccount:dev-ci@acme-prod-01.iam.gserviceaccount.com"],
                "target_service_account": "prod-admin@acme-prod-01.iam.gserviceaccount.com",
            },
            {
                "role": "roles/cloudfunctions.developer",
                "members": ["serviceAccount:dev-ci@acme-prod-01.iam.gserviceaccount.com"],
            },
        ]
        rep = iam_mod.audit_iam_snapshot(snap)
        self.assertIn("IAM-019", [f["rule_id"] for f in rep["findings"]])
        gcp_paths = [p for p in rep["escalation_paths"] if p["cloud"] == "GCP"]
        self.assertEqual(len(gcp_paths), 1)
        self.assertIn("ActAs", gcp_paths[0]["chain"][0]["technique"])

    def test_71_rule_iam_020_session_duration_and_unconditioned_gcp_admin(self) -> None:
        snap = make_clean_iam_snapshot()
        snap["aws"]["principals"][0]["max_session_duration"] = 43200
        snap["gcp"]["bindings"].append(
            {"role": "roles/iam.securityAdmin", "members": ["user:secops@acme.io"]}
        )
        rep = iam_mod.audit_iam_snapshot(snap)
        hits = [f for f in rep["findings"] if f["rule_id"] == "IAM-020"]
        self.assertEqual(len(hits), 2)


class TestCrossLayerBind001SarifAndCLIGates(unittest.TestCase):
    """Tests 72-82: BIND-001 Correlation, BFS vs Dijkstra, SARIF 2.1.0, and CLI 0/1/2 Exits."""

    def test_72_graph_bfs_vs_dijkstra_weighted_preference(self) -> None:
        g = iam_mod.PrivilegeEscalationGraph()
        g.mark_privileged("admin")
        g.add_edge(iam_mod.EscalationEdge("start", "admin", "direct-noisy", "AWS", cost=5.0))
        g.add_edge(iam_mod.EscalationEdge("start", "mid", "cheap-hop1", "AWS", cost=1.0))
        g.add_edge(iam_mod.EscalationEdge("mid", "admin", "cheap-hop2", "AWS", cost=1.0))
        bfs = g.shortest_path_bfs("start")
        dij = g.shortest_path_dijkstra("start")
        assert bfs is not None and dij is not None
        self.assertEqual(len(bfs.hops), 1)
        self.assertEqual(len(dij.hops), 2)
        self.assertEqual(dij.total_cost, 2.0)

    def test_73_bind_001_correlates_typosquatted_sbom_to_privileged_aws_role(self) -> None:
        base_doc = make_clean_cdx()
        cand_doc = make_clean_cdx()
        cand_doc["components"][0]["hashes"] = [{"alg": "SHA-256", "content": "e" * 64}]
        iam_doc = make_clean_iam_snapshot()
        role_arn = "arn:aws:iam::123456789012:role/billing-readonly"
        iam_doc["aws"]["principals"][0]["managed_policies"] = [
            {"Statement": [{"Effect": "Allow", "Action": "iam:CreatePolicyVersion", "Resource": "*"}]}
        ]
        code, rep, sarif = gate_mod.evaluate_ci_gate(
            sbom_target_doc=cand_doc,
            sbom_baseline_doc=base_doc,
            iam_snapshot_doc=iam_doc,
            workload_name="billing-api",
            iam_principal=role_arn,
        )
        self.assertEqual(code, 1)
        self.assertEqual(rep["bind_findings_count"], 1)
        bf = rep["bind_findings"][0]
        self.assertEqual(bf["rule_id"], "BIND-001")
        self.assertEqual(bf["severity"], "CRITICAL")
        self.assertIn("SBOM-006", bf["sbom_rules"])
        self.assertGreaterEqual(bf["blast_radius_score"], 65)
        self.assertIn("BIND-001", [r["ruleId"] for r in sarif["runs"][0]["results"]])

    def test_74_bind_001_clean_workload_produces_zero_correlated_findings(self) -> None:
        code, rep, sarif = gate_mod.evaluate_ci_gate(
            sbom_target_doc=make_clean_cdx(),
            iam_snapshot_doc=make_clean_iam_snapshot(),
            workload_name="billing-api",
            iam_principal="arn:aws:iam::123456789012:role/billing-readonly",
        )
        self.assertEqual(code, 0)
        self.assertEqual(rep["gate_decision"], "PASS")
        self.assertEqual(rep["bind_findings_count"], 0)
        self.assertEqual(len(sarif["runs"][0]["results"]), 0)

    def test_75_bind_001_gcp_workload_correlation(self) -> None:
        cand_doc = make_clean_cdx()
        cand_doc["components"][0]["version"] = "latest"
        iam_doc = make_clean_iam_snapshot()
        sa = "serviceAccount:billing@acme-prod-01.iam.gserviceaccount.com"
        iam_doc["gcp"]["bindings"] = [{"role": "roles/owner", "members": [sa]}]
        code, rep, _ = gate_mod.evaluate_ci_gate(
            sbom_target_doc=cand_doc,
            iam_snapshot_doc=iam_doc,
            workload_name="billing-gcp",
            iam_principal=sa,
        )
        self.assertEqual(code, 1)
        self.assertEqual(rep["bind_findings_count"], 1)
        self.assertIn("SBOM-003", rep["bind_findings"][0]["sbom_rules"])
        self.assertIn("IAM-015", rep["bind_findings"][0]["iam_rules"])

    def test_76_sarif_210_schema_validity_and_rule_deduplication(self) -> None:
        cand_doc = make_clean_cdx()
        cand_doc["components"][0]["hashes"] = []
        cand_doc["components"][1]["hashes"] = []
        _, _, sarif = gate_mod.evaluate_ci_gate(
            sbom_target_doc=cand_doc,
            iam_snapshot_doc=make_clean_iam_snapshot(),
            workload_name="billing-api",
            iam_principal="arn:aws:iam::123456789012:role/billing-readonly",
        )
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["$schema"], "https://json.schemastore.org/sarif-2.1.0.json")
        run = sarif["runs"][0]
        rule_ids = [r["id"] for r in run["tool"]["driver"]["rules"]]
        self.assertEqual(len(rule_ids), len(set(rule_ids)))
        self.assertIn("SBOM-004", rule_ids)
        for res in run["results"]:
            self.assertIn("ruleId", res)
            self.assertIn("level", res)
            self.assertIn("partialFingerprints", res)
            self.assertEqual(len(res["partialFingerprints"]["primaryLocationLineHash"]), 32)

    def test_77_cli_sbom_auditor_exit_codes_0_1_2(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            clean_p = Path(td) / "clean.json"
            bad_p = Path(td) / "bad.json"
            broken_p = Path(td) / "broken.json"
            clean_p.write_text(json.dumps(make_clean_cdx()), encoding="utf-8")
            bad_doc = make_clean_cdx()
            bad_doc["components"][0]["hashes"] = []
            bad_p.write_text(json.dumps(bad_doc), encoding="utf-8")
            broken_p.write_text("{not-json", encoding="utf-8")

            self.assertEqual(sbom_mod.main(["--target", str(clean_p), "--format", "summary"]), 0)
            self.assertEqual(sbom_mod.main(["--target", str(bad_p), "--format", "summary"]), 1)
            self.assertEqual(sbom_mod.main(["--target", str(broken_p)]), 2)

    def test_78_cli_iam_auditor_exit_codes_0_1_2(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            clean_p = Path(td) / "clean_iam.json"
            bad_p = Path(td) / "bad_iam.json"
            clean_p.write_text(json.dumps(make_clean_iam_snapshot()), encoding="utf-8")
            bad_snap = make_clean_iam_snapshot()
            bad_snap["gcp"]["bindings"] = [{"role": "roles/owner", "members": ["allUsers"]}]
            bad_p.write_text(json.dumps(bad_snap), encoding="utf-8")

            self.assertEqual(iam_mod.main(["--snapshot", str(clean_p), "--format", "summary"]), 0)
            self.assertEqual(iam_mod.main(["--snapshot", str(bad_p), "--format", "summary"]), 1)
            self.assertEqual(iam_mod.main(["--snapshot", str(Path(td) / "missing.json")]), 2)

    def test_79_cli_ci_gate_end_to_end_and_file_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sbom_p = Path(td) / "sbom.json"
            iam_p = Path(td) / "iam.json"
            sarif_p = Path(td) / "out.sarif.json"
            json_p = Path(td) / "out.report.json"
            sbom_p.write_text(json.dumps(make_clean_cdx()), encoding="utf-8")
            iam_p.write_text(json.dumps(make_clean_iam_snapshot()), encoding="utf-8")

            rc = gate_mod.main(
                [
                    "--sbom-target",
                    str(sbom_p),
                    "--iam-snapshot",
                    str(iam_p),
                    "--workload",
                    "billing-api",
                    "--principal",
                    "arn:aws:iam::123456789012:role/billing-readonly",
                    "--sarif-out",
                    str(sarif_p),
                    "--json-out",
                    str(json_p),
                ]
            )
            self.assertEqual(rc, 0)
            self.assertTrue(sarif_p.exists())
            self.assertTrue(json_p.exists())
            self.assertEqual(json.loads(sarif_p.read_text(encoding="utf-8"))["version"], "2.1.0")

    def test_80_cli_ci_gate_returns_2_on_invalid_input(self) -> None:
        rc = gate_mod.main(
            [
                "--sbom-target",
                "/nonexistent/sbom.json",
                "--iam-snapshot",
                "/nonexistent/iam.json",
                "--workload",
                "w",
                "--principal",
                "p",
            ]
        )
        self.assertEqual(rc, 2)

    def test_81_rule_registry_completeness_41_rules(self) -> None:
        self.assertEqual(len(sbom_mod.RULE_METADATA), 20)
        self.assertEqual(len(iam_mod.IAM_RULE_METADATA), 20)
        self.assertEqual(len(gate_mod.BIND_RULE_METADATA), 1)
        self.assertEqual(len(gate_mod.ALL_RULE_METADATA), 41)

    def test_82_unrecognized_sbom_raises_value_error(self) -> None:
        with self.assertRaises(ValueError):
            sbom_mod.load_and_normalize_sbom({"hello": "world"})


if __name__ == "__main__":
    unittest.main()
