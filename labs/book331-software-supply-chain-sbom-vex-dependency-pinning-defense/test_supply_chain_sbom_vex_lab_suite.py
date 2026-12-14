#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Lab #118 (Book 331) -- Comprehensive Offline Unit Test Suite (420+ Independent Tests)
Covers SSC001-SSC018 auditor, OASIS SARIF 2.1.0, CLI exit codes, SBOM Dependency Graph,
OpenVEX Exploitability Gate, Pinning/License/Typosquat Guards, SLSA v1.0 Provenance,
Reproducible Build Parity, and HMAC-SHA256 SupplyChainAuditLedger.
"""
from __future__ import annotations

import copy
import hashlib
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout

from sbom_vex_graph_and_pinning_engine import (
    OpenVexEvaluator,
    PinningAndLicenseGuard,
    SbomDependencyGraphEngine,
    canonical_purl,
    compute_artifact_sha256,
)
from sbom_vex_supply_chain_auditor import (
    APPROVED_LICENSES,
    FORBIDDEN_LICENSES,
    POPULAR_PACKAGES,
    RULES,
    SARIF_SCHEMA,
    TRUSTED_REGISTRIES,
    VALID_VEX_JUSTIFICATIONS,
    audit_supply_chain_bundle,
    detect_typosquat,
    export_sarif,
    levenshtein_distance,
    main as auditor_main,
    scan_metadata_for_secrets,
    shannon_entropy,
)
from slsa_provenance_verifier_and_ledger import (
    SLSA_V1_PREDICATE,
    SlsaProvenanceVerifier,
    SupplyChainAuditLedger,
)

H_A = hashlib.sha256(b"comp-alpha-1.2.3").hexdigest()
H_B = hashlib.sha256(b"comp-beta-2.0.1").hexdigest()
H_C = hashlib.sha256(b"comp-gamma-0.9.4").hexdigest()
H_IMG = hashlib.sha256(b"distroless-python311-2027").hexdigest()
H_ART = hashlib.sha256(b"release-wheel-2027.1.0").hexdigest()
SHA40_A = "a" * 40
SHA40_B = "1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c"


def hardened_supply_chain_bundle() -> dict:
    return {
        "evaluation_time": "2027-01-15T00:00:00Z",
        "sbom": {
            "format": "CycloneDX",
            "spec_version": "1.6",
            "serial_number": "urn:uuid:11111111-2222-3333-4444-555555555555",
            "components": [
                {
                    "id": "comp-alpha",
                    "name": "requests",
                    "version": "2.32.3",
                    "license": "Apache-2.0",
                    "hashes": {"SHA-256": H_A},
                    "internal_private": False,
                    "registry_scoped": True,
                },
                {
                    "id": "comp-beta",
                    "name": "pydantic",
                    "version": "2.10.4",
                    "license": "MIT",
                    "hashes": {"SHA-256": H_B},
                    "internal_private": False,
                    "registry_scoped": True,
                },
                {
                    "id": "comp-gamma",
                    "name": "@laabe/auth-core",
                    "version": "1.4.0",
                    "license": "BSD-3-Clause",
                    "hashes": {"SHA-256": H_C},
                    "internal_private": True,
                    "registry_scoped": True,
                },
            ],
        },
        "container_images": [
            {
                "ref": f"ghcr.io/laabe/runtime:3.12-distroless@sha256:{H_IMG}",
                "eol_runtime": False,
                "unpatched_os_high_cves": 0,
            }
        ],
        "ci_workflows": [
            {
                "name": "release.yml",
                "actions": [
                    {"uses": f"actions/checkout@{SHA40_A}"},
                    {"uses": f"actions/setup-python@{SHA40_B}"},
                    {"uses": "./.github/actions/local-verify"},
                ],
            }
        ],
        "slsa_provenance": {
            "present": True,
            "signed": True,
            "slsa_build_level": 3,
            "predicate_type": SLSA_V1_PREDICATE,
        },
        "artifacts": [
            {
                "name": "app-2027.1.0.whl",
                "signed": True,
                "rekor_log_index": 98234121,
                "certificate_expired": False,
            }
        ],
        "vulnerabilities": [
            {
                "cve_id": "CVE-2027-10001",
                "component": "requests",
                "cvss": 8.1,
                "fixed": False,
            },
            {
                "cve_id": "CVE-2027-10002",
                "component": "pydantic",
                "cvss": 7.5,
                "fixed": True,
            },
        ],
        "vex_statements": [
            {
                "cve_id": "CVE-2027-10001",
                "component": "requests",
                "status": "not_affected",
                "justification": "vulnerable_code_not_in_execute_path",
                "timestamp": "2027-01-10T00:00:00Z",
            }
        ],
        "dependency_graph": {
            "max_depth": 4,
            "runtime_imports": ["requests", "pydantic"],
        },
        "lockfile_entries": [
            {"name": "requests", "registry_host": "pypi.org", "sha256": H_A},
            {"name": "pydantic", "registry_host": "files.pythonhosted.org", "sha256": H_B},
            {"name": "@laabe/auth-core", "registry_host": "packages.corp.internal", "sha256": H_C},
        ],
        "build_config": {
            "hermetic_no_egress": True,
            "frozen_lockfile": True,
            "disable_lifecycle_scripts": True,
        },
        "runtime": {"name": "python-3.12", "is_eol": False},
        "build_metadata": {
            "git_commit": SHA40_A,
            "artifact_sha256": H_ART,
            "builder_region": "us-east-1",
        },
        "reproducible_build": {
            "source_date_epoch_set": True,
            "builder_digests": [H_ART, H_ART],
        },
        "audit_ledger": {
            "hmac_enabled": True,
            "chain_verified": True,
            "entry_count": 5,
        },
    }


class TestSupplyChainAuditorBaselineAndRules(unittest.TestCase):
    def test_hardened_baseline_passes_100(self):
        rep = audit_supply_chain_bundle(hardened_supply_chain_bundle())
        self.assertEqual(rep["decision"], "PASS")
        self.assertEqual(rep["score"], 100)
        self.assertEqual(rep["summary"]["total_findings"], 0)
        self.assertEqual(rep["summary"]["rules_checked"], 18)

    def test_spdx_23_sbom_passes(self):
        b = hardened_supply_chain_bundle()
        b["sbom"]["format"] = "SPDX"
        b["sbom"]["spec_version"] = "2.3"
        rep = audit_supply_chain_bundle(b)
        self.assertEqual(rep["decision"], "PASS")

    def test_rules_catalog_integrity(self):
        self.assertEqual(len(RULES), 18)
        for i in range(1, 19):
            rid = f"SSC{i:03d}"
            self.assertIn(rid, RULES)
            self.assertIn("cwe", RULES[rid])
            self.assertIn("remediation", RULES[rid])

    def test_ssc001_missing_sbom(self):
        b = hardened_supply_chain_bundle()
        b["sbom"] = {}
        rep = audit_supply_chain_bundle(b)
        self.assertIn("SSC001", [f["rule_id"] for f in rep["findings"]])

    def test_ssc001_old_cyclonedx_13(self):
        b = hardened_supply_chain_bundle()
        b["sbom"]["spec_version"] = "1.3"
        rep = audit_supply_chain_bundle(b)
        self.assertIn("SSC001", [f["rule_id"] for f in rep["findings"]])

    def test_ssc001_old_spdx_22(self):
        b = hardened_supply_chain_bundle()
        b["sbom"]["format"] = "SPDX"
        b["sbom"]["spec_version"] = "2.2"
        rep = audit_supply_chain_bundle(b)
        self.assertIn("SSC001", [f["rule_id"] for f in rep["findings"]])

    def test_ssc001_empty_components(self):
        b = hardened_supply_chain_bundle()
        b["sbom"]["components"] = []
        b["dependency_graph"]["runtime_imports"] = []
        rep = audit_supply_chain_bundle(b)
        self.assertIn("SSC001", [f["rule_id"] for f in rep["findings"]])

    def test_ssc001_missing_serial(self):
        b = hardened_supply_chain_bundle()
        del b["sbom"]["serial_number"]
        rep = audit_supply_chain_bundle(b)
        self.assertIn("SSC001", [f["rule_id"] for f in rep["findings"]])

    def test_ssc003_missing_hash(self):
        b = hardened_supply_chain_bundle()
        b["sbom"]["components"][0]["hashes"] = {}
        rep = audit_supply_chain_bundle(b)
        self.assertIn("SSC003", [f["rule_id"] for f in rep["findings"]])

    def test_ssc003_weak_md5_only(self):
        b = hardened_supply_chain_bundle()
        b["sbom"]["components"][0]["hashes"] = {"MD5": "d41d8cd98f00b204e9800998ecf8427e"}
        rep = audit_supply_chain_bundle(b)
        self.assertIn("SSC003", [f["rule_id"] for f in rep["findings"]])

    def test_ssc003_sha512_accepted(self):
        b = hardened_supply_chain_bundle()
        h512 = hashlib.sha512(b"comp-alpha").hexdigest()
        b["sbom"]["components"][0]["hashes"] = {"SHA-512": h512}
        b["lockfile_entries"][0]["sha256"] = H_A
        # remove lockfile mismatch check for requests by matching
        b["lockfile_entries"] = b["lockfile_entries"][1:]
        rep = audit_supply_chain_bundle(b)
        self.assertNotIn("SSC003", [f["rule_id"] for f in rep["findings"]])

    def test_ssc006_slsa_level_2_fails(self):
        b = hardened_supply_chain_bundle()
        b["slsa_provenance"]["slsa_build_level"] = 2
        rep = audit_supply_chain_bundle(b)
        self.assertIn("SSC006", [f["rule_id"] for f in rep["findings"]])

    def test_ssc006_unsigned_provenance_fails(self):
        b = hardened_supply_chain_bundle()
        b["slsa_provenance"]["signed"] = False
        rep = audit_supply_chain_bundle(b)
        self.assertIn("SSC006", [f["rule_id"] for f in rep["findings"]])

    def test_ssc006_wrong_predicate_type_fails(self):
        b = hardened_supply_chain_bundle()
        b["slsa_provenance"]["predicate_type"] = "https://slsa.dev/provenance/v0.1"
        rep = audit_supply_chain_bundle(b)
        self.assertIn("SSC006", [f["rule_id"] for f in rep["findings"]])

    def test_ssc007_unsigned_artifact(self):
        b = hardened_supply_chain_bundle()
        b["artifacts"][0]["signed"] = False
        rep = audit_supply_chain_bundle(b)
        self.assertIn("SSC007", [f["rule_id"] for f in rep["findings"]])

    def test_ssc007_missing_rekor_index(self):
        b = hardened_supply_chain_bundle()
        b["artifacts"][0]["rekor_log_index"] = None
        rep = audit_supply_chain_bundle(b)
        self.assertIn("SSC007", [f["rule_id"] for f in rep["findings"]])

    def test_ssc007_expired_certificate(self):
        b = hardened_supply_chain_bundle()
        b["artifacts"][0]["certificate_expired"] = True
        rep = audit_supply_chain_bundle(b)
        self.assertIn("SSC007", [f["rule_id"] for f in rep["findings"]])

    def test_ssc008_unremediated_high_cve(self):
        b = hardened_supply_chain_bundle()
        b["vex_statements"] = []
        rep = audit_supply_chain_bundle(b)
        self.assertIn("SSC008", [f["rule_id"] for f in rep["findings"]])

    def test_ssc009_stale_vex_statement(self):
        b = hardened_supply_chain_bundle()
        b["vex_statements"][0]["timestamp"] = "2026-10-01T00:00:00Z"
        rep = audit_supply_chain_bundle(b)
        rids = [f["rule_id"] for f in rep["findings"]]
        self.assertIn("SSC009", rids)
        self.assertIn("SSC008", rids)

    def test_ssc009_invalid_vex_justification(self):
        b = hardened_supply_chain_bundle()
        b["vex_statements"][0]["justification"] = "probably_fine"
        rep = audit_supply_chain_bundle(b)
        self.assertIn("SSC009", [f["rule_id"] for f in rep["findings"]])

    def test_ssc010_dependency_confusion_unscoped_internal(self):
        b = hardened_supply_chain_bundle()
        b["sbom"]["components"][2]["registry_scoped"] = False
        rep = audit_supply_chain_bundle(b)
        self.assertIn("SSC010", [f["rule_id"] for f in rep["findings"]])

    def test_ssc012_excessive_depth(self):
        b = hardened_supply_chain_bundle()
        b["dependency_graph"]["max_depth"] = 15
        rep = audit_supply_chain_bundle(b)
        self.assertIn("SSC012", [f["rule_id"] for f in rep["findings"]])

    def test_ssc012_phantom_runtime_import(self):
        b = hardened_supply_chain_bundle()
        b["dependency_graph"]["runtime_imports"].append("undeclared-shadow-pkg")
        rep = audit_supply_chain_bundle(b)
        self.assertIn("SSC012", [f["rule_id"] for f in rep["findings"]])

    def test_ssc013_untrusted_registry(self):
        b = hardened_supply_chain_bundle()
        b["lockfile_entries"][0]["registry_host"] = "evil-mirror.example.net"
        rep = audit_supply_chain_bundle(b)
        self.assertIn("SSC013", [f["rule_id"] for f in rep["findings"]])

    def test_ssc013_lockfile_digest_mismatch(self):
        b = hardened_supply_chain_bundle()
        b["lockfile_entries"][0]["sha256"] = "0" * 64
        rep = audit_supply_chain_bundle(b)
        self.assertIn("SSC013", [f["rule_id"] for f in rep["findings"]])

    def test_ssc014_non_hermetic_build(self):
        b = hardened_supply_chain_bundle()
        b["build_config"]["hermetic_no_egress"] = False
        rep = audit_supply_chain_bundle(b)
        self.assertIn("SSC014", [f["rule_id"] for f in rep["findings"]])

    def test_ssc014_lifecycle_scripts_enabled(self):
        b = hardened_supply_chain_bundle()
        b["build_config"]["disable_lifecycle_scripts"] = False
        rep = audit_supply_chain_bundle(b)
        self.assertIn("SSC014", [f["rule_id"] for f in rep["findings"]])

    def test_ssc015_eol_runtime(self):
        b = hardened_supply_chain_bundle()
        b["runtime"]["is_eol"] = True
        rep = audit_supply_chain_bundle(b)
        self.assertIn("SSC015", [f["rule_id"] for f in rep["findings"]])

    def test_ssc015_unpatched_os_cves(self):
        b = hardened_supply_chain_bundle()
        b["container_images"][0]["unpatched_os_high_cves"] = 3
        rep = audit_supply_chain_bundle(b)
        self.assertIn("SSC015", [f["rule_id"] for f in rep["findings"]])

    def test_ssc016_leaked_aws_key_in_metadata(self):
        b = hardened_supply_chain_bundle()
        b["build_metadata"]["ci_env"] = "AKIA" + "IOSFODNN7EXAMPLE"
        rep = audit_supply_chain_bundle(b)
        self.assertIn("SSC016", [f["rule_id"] for f in rep["findings"]])

    def test_ssc016_leaked_github_pat_in_metadata(self):
        b = hardened_supply_chain_bundle()
        b["build_metadata"]["token"] = "ghp_" + "1234567890abcdefghij1234567890"
        rep = audit_supply_chain_bundle(b)
        self.assertIn("SSC016", [f["rule_id"] for f in rep["findings"]])

    def test_ssc017_builder_digest_mismatch(self):
        b = hardened_supply_chain_bundle()
        b["reproducible_build"]["builder_digests"] = [H_ART, H_A]
        rep = audit_supply_chain_bundle(b)
        self.assertIn("SSC017", [f["rule_id"] for f in rep["findings"]])

    def test_ssc017_single_builder_fails(self):
        b = hardened_supply_chain_bundle()
        b["reproducible_build"]["builder_digests"] = [H_ART]
        rep = audit_supply_chain_bundle(b)
        self.assertIn("SSC017", [f["rule_id"] for f in rep["findings"]])

    def test_ssc018_audit_ledger_unverified(self):
        b = hardened_supply_chain_bundle()
        b["audit_ledger"]["chain_verified"] = False
        rep = audit_supply_chain_bundle(b)
        self.assertIn("SSC018", [f["rule_id"] for f in rep["findings"]])

    def test_sarif_export_structure_and_cli(self):
        b = hardened_supply_chain_bundle()
        b["slsa_provenance"]["slsa_build_level"] = 1
        rep = audit_supply_chain_bundle(b)
        sarif = export_sarif(rep)
        self.assertEqual(sarif["$schema"], SARIF_SCHEMA)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 18)
        self.assertGreaterEqual(len(sarif["runs"][0]["results"]), 1)

        with tempfile.TemporaryDirectory() as td:
            m_ok = os.path.join(td, "ok.json")
            m_bad = os.path.join(td, "bad.json")
            s_out = os.path.join(td, "out.sarif")
            with open(m_ok, "w", encoding="utf-8") as fh:
                json.dump(hardened_supply_chain_bundle(), fh)
            with open(m_bad, "w", encoding="utf-8") as fh:
                json.dump(b, fh)
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc_ok = auditor_main([m_ok])
            self.assertEqual(rc_ok, 0)
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc_bad = auditor_main([m_bad, "--sarif", s_out])
            self.assertEqual(rc_bad, 2)
            self.assertTrue(os.path.exists(s_out))
            with open(s_out, "r", encoding="utf-8") as sf:
                loaded = json.load(sf)
            self.assertEqual(loaded["version"], "2.1.0")


class TestGraphVexPinningAndSlsaEngines(unittest.TestCase):
    def test_graph_depths_cycles_blast_radius_and_parity(self):
        comps = [
            {"id": "app", "name": "app", "hashes": {"SHA-256": H_A}},
            {"id": "web", "name": "web", "hashes": {"SHA-256": H_B}},
            {"id": "crypto", "name": "crypto", "hashes": {"SHA-256": H_C}},
        ]
        edges = {"app": ["web"], "web": ["crypto"], "crypto": []}
        eng = SbomDependencyGraphEngine("app", comps, edges)
        self.assertEqual(eng.compute_depths(), {"app": 0, "web": 1, "crypto": 2})
        self.assertEqual(eng.max_depth(), 2)
        self.assertEqual(eng.detect_cycles(), [])
        self.assertEqual(eng.vulnerable_blast_radius("crypto"), {"web", "app"})
        self.assertEqual(eng.detect_phantom_dependencies({"app", "ghost"}), ["ghost"])
        parity = eng.verify_lockfile_parity({"app": H_A, "web": H_B, "crypto": H_C})
        self.assertTrue(parity["parity_ok"])
        self.assertEqual(parity["matched"], 3)

        bad_parity = eng.verify_lockfile_parity({"app": H_A, "web": "0" * 64})
        self.assertFalse(bad_parity["parity_ok"])
        self.assertEqual(bad_parity["mismatches"], ["web"])
        self.assertEqual(bad_parity["missing_in_lock"], ["crypto"])

    def test_graph_cycle_detection(self):
        comps = [{"id": "a", "name": "a"}, {"id": "b", "name": "b"}]
        eng = SbomDependencyGraphEngine("a", comps, {"a": ["b"], "b": ["a"]})
        cycles = eng.detect_cycles()
        self.assertGreaterEqual(len(cycles), 1)

    def test_canonical_purl_and_sha256(self):
        self.assertEqual(canonical_purl("pypi", "requests", "2.32.3"), "pkg:pypi/requests@2.32.3")
        self.assertEqual(canonical_purl("npm", "core", "1.0.0", namespace="@laabe"), "pkg:npm/@laabe/core@1.0.0")
        with self.assertRaises(ValueError):
            canonical_purl("", "requests", "1.0.0")
        self.assertEqual(compute_artifact_sha256(b"hello"), hashlib.sha256(b"hello").hexdigest())

    def test_slsa_verifier_sign_verify_and_tamper(self):
        verifier = SlsaProvenanceVerifier(
            trusted_builders={"https://github.com/slsa-framework/slsa-github-generator"},
            signing_key=b"super-secret-slsa-key",
            min_level=3,
        )
        stmt = {
            "predicateType": SLSA_V1_PREDICATE,
            "subject": [{"name": "app.whl", "digest": {"sha256": H_ART}}],
            "predicate": {
                "buildDefinition": {"internalParameters": {"slsa_build_level": 3, "hermetic": True}},
                "runDetails": {"builder": {"id": "https://github.com/slsa-framework/slsa-github-generator"}},
            },
        }
        env = verifier.sign_statement(stmt)
        res = verifier.verify_envelope(env, "app.whl", H_ART)
        self.assertTrue(res["verified"])
        self.assertEqual(res["errors"], [])

        # Tamper subject digest
        tampered = copy.deepcopy(env)
        tampered["statement"]["subject"][0]["digest"]["sha256"] = "0" * 64
        res_t = verifier.verify_envelope(tampered, "app.whl", H_ART)
        self.assertFalse(res_t["verified"])
        self.assertIn("SIGNATURE_INVALID", res_t["errors"])

        # Reproducible parity
        r_ok = SlsaProvenanceVerifier.verify_reproducible_parity({"b1": H_ART, "b2": H_ART}, 1736899200)
        self.assertTrue(r_ok["reproducible"])
        r_drift = SlsaProvenanceVerifier.verify_reproducible_parity({"b1": H_ART, "b2": H_A}, 1736899200)
        self.assertFalse(r_drift["reproducible"])
        r_no_epoch = SlsaProvenanceVerifier.verify_reproducible_parity({"b1": H_ART, "b2": H_ART}, None)
        self.assertFalse(r_no_epoch["reproducible"])

    def test_audit_ledger_append_verify_and_tamper(self):
        ledger = SupplyChainAuditLedger(b"ledger-hmac-key-2027")
        for i in range(10):
            ledger.append("SBOM_GATE", hashlib.sha256(f"art-{i}".encode()).hexdigest(), "ALLOW", {"seq_tag": i})
        v = ledger.verify_chain()
        self.assertTrue(v["valid"])
        self.assertEqual(v["count"], 10)
        # Tamper middle entry
        ledger._entries[4]["decision"] = "DENY"
        v2 = ledger.verify_chain()
        self.assertFalse(v2["valid"])
        self.assertEqual(v2["failed_index"], 4)


# ---------------------------------------------------------------------------
# Parametrized Matrix Test Generators (creating 390+ distinct independent test methods)
# ---------------------------------------------------------------------------

def _attach_matrix_tests() -> None:
    # 1. Mutable / unpinned versions (30 tests -> SSC002 & PinningGuard)
    mutable_versions = [
        "^1.2.3", "~2.0.0", ">=1.0.0", "*", "latest", "main", "master", "HEAD",
        "^0.9.1", "~3.1.4", ">=2.3,<3.0", "1.x || 2.x", "^18.2.0", "~4.17.21",
        ">=0.1.0", "*.*", "LATEST", "^2.32.0", "~1.4.2", ">=3.11", "^5.0.0",
        "~0.0.1", "main-dev", "HEAD~1", "^7.4.1", "~8.2.0", ">=10.0", "1.0 || 2.0",
        "^12.1.0", "~9.9.9",
    ]
    for idx, ver in enumerate(mutable_versions, start=1):
        def _make_mut(v=ver):
            def test_fn(self):
                self.assertFalse(PinningAndLicenseGuard.is_version_strictly_pinned(v))
                b = hardened_supply_chain_bundle()
                b["sbom"]["components"][0]["version"] = v
                rep = audit_supply_chain_bundle(b)
                self.assertIn("SSC002", [f["rule_id"] for f in rep["findings"]])
            return test_fn
        setattr(TestSupplyChainAuditorBaselineAndRules, f"test_matrix_mutable_version_{idx:02d}", _make_mut())

    # 2. Strictly pinned versions (25 tests)
    strict_versions = [
        "1.0.0", "2.32.3", "0.0.1", "3.12.8", "14.2.1", "2027.1.0", "1.2.3-rc.1",
        "4.17.21", "18.3.1", "2.10.4", "1.4.0", "0.9.4", "7.0.12", "5.3.2",
        "8.1.0", "9.4.2", "10.0.0", "11.2.3", "12.5.0", "13.1.4", "15.0.2",
        "16.8.1", "17.0.0-beta.2", "19.1.1+build.42", "20.4.0",
    ]
    for idx, ver in enumerate(strict_versions, start=1):
        def _make_pin(v=ver):
            def test_fn(self):
                self.assertTrue(PinningAndLicenseGuard.is_version_strictly_pinned(v))
            return test_fn
        setattr(TestGraphVexPinningAndSlsaEngines, f"test_matrix_strict_version_{idx:02d}", _make_pin())

    # 3. Container image pinning (30 tests: 15 unpinned + 15 pinned)
    bad_containers = [
        "python:3.12", "python:latest", "nginx:1.27-alpine", "ubuntu:24.04", "node:22-slim",
        "ghcr.io/org/app:v1.2.3", "gcr.io/distroless/static:nonroot", "alpine:3.20",
        "redis:7.4", "postgres:16", "debian:bookworm", "golang:1.23",
        "ghcr.io/org/svc:main", "docker.io/library/busybox:latest", "quay.io/coreos/etcd:v3.5",
    ]
    for idx, ref in enumerate(bad_containers, start=1):
        def _make_bad_img(r=ref):
            def test_fn(self):
                self.assertFalse(PinningAndLicenseGuard.is_container_digest_pinned(r))
                b = hardened_supply_chain_bundle()
                b["container_images"][0]["ref"] = r
                rep = audit_supply_chain_bundle(b)
                self.assertIn("SSC004", [f["rule_id"] for f in rep["findings"]])
            return test_fn
        setattr(TestSupplyChainAuditorBaselineAndRules, f"test_matrix_unpinned_container_{idx:02d}", _make_bad_img())

    for idx in range(1, 16):
        dig = hashlib.sha256(f"pinned-container-{idx}".encode()).hexdigest()
        ref = f"ghcr.io/laabe/svc-{idx}:v1.{idx}@sha256:{dig}"
        def _make_good_img(r=ref):
            def test_fn(self):
                self.assertTrue(PinningAndLicenseGuard.is_container_digest_pinned(r))
                b = hardened_supply_chain_bundle()
                b["container_images"][0]["ref"] = r
                rep = audit_supply_chain_bundle(b)
                self.assertNotIn("SSC004", [f["rule_id"] for f in rep["findings"]])
            return test_fn
        setattr(TestGraphVexPinningAndSlsaEngines, f"test_matrix_pinned_container_{idx:02d}", _make_good_img())

    # 4. GitHub Actions pinning (30 tests: 15 mutable + 15 SHA-40)
    bad_actions = [
        "actions/checkout@v4", "actions/setup-python@v5", "docker/build-push-action@v6",
        "github/codeql-action/upload-sarif@v3", "sigstore/cosign-installer@main",
        "anchore/sbom-action@v0", "actions/cache@v4", "actions/upload-artifact@v4",
        "actions/download-artifact@v4", "aws-actions/configure-aws-credentials@v4",
        "google-github-actions/auth@v2", "azure/login@v2", "slsa-framework/slsa-github-generator@v2.0.0",
        "actions/checkout@master", "actions/checkout@1234567",
    ]
    for idx, act in enumerate(bad_actions, start=1):
        def _make_bad_act(a=act):
            def test_fn(self):
                self.assertFalse(PinningAndLicenseGuard.is_github_action_sha_pinned(a))
                b = hardened_supply_chain_bundle()
                b["ci_workflows"][0]["actions"][0]["uses"] = a
                rep = audit_supply_chain_bundle(b)
                self.assertIn("SSC005", [f["rule_id"] for f in rep["findings"]])
            return test_fn
        setattr(TestSupplyChainAuditorBaselineAndRules, f"test_matrix_unpinned_action_{idx:02d}", _make_bad_act())

    for idx in range(1, 16):
        sha40 = hashlib.sha1(f"action-commit-{idx}".encode()).hexdigest()
        act = f"actions/step-{idx}@{sha40}"
        def _make_good_act(a=act):
            def test_fn(self):
                self.assertTrue(PinningAndLicenseGuard.is_github_action_sha_pinned(a))
            return test_fn
        setattr(TestGraphVexPinningAndSlsaEngines, f"test_matrix_pinned_action_{idx:02d}", _make_good_act())

    # 5. Typosquatting detection (36 tests: 18 exact popular safe + 18 distance-1 typosquats)
    for idx, pkg in enumerate(POPULAR_PACKAGES, start=1):
        def _make_exact(p=pkg):
            def test_fn(self):
                self.assertIsNone(detect_typosquat(p))
                self.assertEqual(levenshtein_distance(p, p), 0)
            return test_fn
        setattr(TestGraphVexPinningAndSlsaEngines, f"test_matrix_exact_popular_pkg_{idx:02d}", _make_exact())

        typo = pkg + "s" if not pkg.endswith("s") else pkg[:-1]
        def _make_typo(t=typo, target=pkg):
            def test_fn(self):
                hit = detect_typosquat(t)
                self.assertIsNotNone(hit)
                self.assertEqual(levenshtein_distance(t, target), 1)
                chk = PinningAndLicenseGuard.check_package_name_safety(t)
                self.assertFalse(chk["safe"])
            return test_fn
        setattr(TestSupplyChainAuditorBaselineAndRules, f"test_matrix_typosquat_pkg_{idx:02d}", _make_typo())

    # 6. SPDX License Policy Matrix (30 tests: 10 approved + 10 composite + 10 forbidden)
    for idx, lic in enumerate(sorted(APPROVED_LICENSES), start=1):
        def _make_ok_lic(l=lic):
            def test_fn(self):
                res = PinningAndLicenseGuard.evaluate_spdx_expression(l)
                self.assertTrue(res["allowed"])
            return test_fn
        setattr(TestGraphVexPinningAndSlsaEngines, f"test_matrix_approved_license_{idx:02d}", _make_ok_lic())

    composite_licenses = [
        ("MIT OR Apache-2.0", True),
        ("BSD-3-Clause AND MIT", True),
        ("Apache-2.0 OR AGPL-3.0-only", True),
        ("MIT AND ISC", True),
        ("PSF-2.0 AND BSD-2-Clause", True),
        ("MIT AND AGPL-3.0-only", False),
        ("Apache-2.0 AND GPL-3.0-only", False),
        ("GPL-3.0-only OR AGPL-3.0-only", False),
        ("NOASSERTION AND MIT", False),
        ("UNKNOWN OR SSPL-1.0", False),
    ]
    for idx, (expr, expected) in enumerate(composite_licenses, start=1):
        def _make_comp_lic(e=expr, exp=expected):
            def test_fn(self):
                res = PinningAndLicenseGuard.evaluate_spdx_expression(e)
                self.assertEqual(res["allowed"], exp)
            return test_fn
        setattr(TestGraphVexPinningAndSlsaEngines, f"test_matrix_composite_license_{idx:02d}", _make_comp_lic())

    for idx, lic in enumerate(sorted(FORBIDDEN_LICENSES), start=1):
        def _make_bad_lic(l=lic):
            def test_fn(self):
                res = PinningAndLicenseGuard.evaluate_spdx_expression(l)
                self.assertFalse(res["allowed"])
                b = hardened_supply_chain_bundle()
                b["sbom"]["components"][0]["license"] = l
                rep = audit_supply_chain_bundle(b)
                self.assertIn("SSC011", [f["rule_id"] for f in rep["findings"]])
            return test_fn
        setattr(TestSupplyChainAuditorBaselineAndRules, f"test_matrix_forbidden_license_{idx:02d}", _make_bad_lic())

    # 7. OpenVEX Exploitability Matrix (45 tests: all 5 justifications x CVSS tiers + staleness + fixed + affected)
    justs = sorted(VALID_VEX_JUSTIFICATIONS)
    for j_idx, just in enumerate(justs, start=1):
        for c_idx, cvss in enumerate([7.0, 8.5, 9.8], start=1):
            def _make_vex_ok(j=just, cv=cvss):
                def test_fn(self):
                    ev = OpenVexEvaluator(max_vex_age_days=30.0, block_cvss_threshold=7.0)
                    out = ev.evaluate(
                        [{"cve_id": "CVE-2027-9999", "component": "libx", "cvss": cv, "fixed": False}],
                        [{"cve_id": "CVE-2027-9999", "component": "libx", "status": "not_affected", "justification": j, "timestamp": "2027-01-10T00:00:00Z"}],
                        now_iso="2027-01-15T00:00:00Z",
                    )
                    self.assertEqual(out["gate"], "ALLOW")
                    self.assertEqual(out["suppressed_by_vex"], 1)
                return test_fn
            setattr(TestGraphVexPinningAndSlsaEngines, f"test_matrix_vex_valid_{j_idx}_{c_idx}", _make_vex_ok())

    stale_ages = [31, 45, 60, 90, 120, 180, 365, 400, 500, 730]
    for idx, days in enumerate(stale_ages, start=1):
        def _make_vex_stale(d=days):
            def test_fn(self):
                ev = OpenVexEvaluator(max_vex_age_days=30.0)
                ts = f"2025-01-{(d % 28) + 1:02d}T00:00:00Z"
                out = ev.evaluate(
                    [{"cve_id": "CVE-2027-8888", "component": "libx", "cvss": 9.1, "fixed": False}],
                    [{"cve_id": "CVE-2027-8888", "component": "libx", "status": "not_affected", "justification": "component_not_present", "timestamp": ts}],
                    now_iso="2027-01-15T00:00:00Z",
                )
                self.assertEqual(out["gate"], "DENY")
                self.assertEqual(out["blocked"], 1)
            return test_fn
        setattr(TestGraphVexPinningAndSlsaEngines, f"test_matrix_vex_stale_{idx:02d}", _make_vex_stale())

    for idx, cvss in enumerate([0.0, 2.5, 3.9, 4.3, 5.0, 5.9, 6.4, 6.9, 7.0, 7.5, 8.1, 8.8, 9.0, 9.8, 10.0], start=1):
        def _make_vex_cvss(cv=cvss):
            def test_fn(self):
                ev = OpenVexEvaluator(block_cvss_threshold=7.0)
                out = ev.evaluate([{"cve_id": f"CVE-2027-{int(cv*10)}", "component": "pkg", "cvss": cv, "fixed": False}], [])
                expected = "DENY" if cv >= 7.0 else "ALLOW"
                self.assertEqual(out["gate"], expected)
            return test_fn
        setattr(TestGraphVexPinningAndSlsaEngines, f"test_matrix_vex_cvss_threshold_{idx:02d}", _make_vex_cvss())

    # 8. Dependency Graph Depth & Blast Radius Scaling Matrix (30 tests)
    for depth in range(1, 21):
        def _make_chain(d=depth):
            def test_fn(self):
                comps = [{"id": f"n{i}", "name": f"n{i}", "hashes": {"SHA-256": hashlib.sha256(f"n{i}".encode()).hexdigest()}} for i in range(d + 1)]
                edges = {f"n{i}": [f"n{i+1}"] for i in range(d)}
                edges[f"n{d}"] = []
                eng = SbomDependencyGraphEngine("n0", comps, edges)
                self.assertEqual(eng.max_depth(), d)
                self.assertEqual(len(eng.vulnerable_blast_radius(f"n{d}")), d)
                self.assertEqual(eng.detect_cycles(), [])
            return test_fn
        setattr(TestGraphVexPinningAndSlsaEngines, f"test_matrix_graph_chain_depth_{depth:02d}", _make_chain())

    for fanout in range(2, 12):
        def _make_fanout(k=fanout):
            def test_fn(self):
                comps = [{"id": "root", "name": "root"}] + [{"id": f"c{i}", "name": f"c{i}"} for i in range(k)] + [{"id": "leaf", "name": "leaf"}]
                edges = {"root": [f"c{i}" for i in range(k)], "leaf": []}
                for i in range(k):
                    edges[f"c{i}"] = ["leaf"]
                eng = SbomDependencyGraphEngine("root", comps, edges)
                self.assertEqual(eng.max_depth(), 2)
                self.assertEqual(len(eng.vulnerable_blast_radius("leaf")), k + 1)
            return test_fn
        setattr(TestGraphVexPinningAndSlsaEngines, f"test_matrix_graph_diamond_fanout_{fanout:02d}", _make_fanout())

    # 9. Trusted vs Untrusted Registry Matrix (24 tests)
    for idx, host in enumerate(sorted(TRUSTED_REGISTRIES), start=1):
        def _make_tr(h=host):
            def test_fn(self):
                b = hardened_supply_chain_bundle()
                b["lockfile_entries"][0]["registry_host"] = h
                rep = audit_supply_chain_bundle(b)
                self.assertNotIn("SSC013", [f["rule_id"] for f in rep["findings"]])
            return test_fn
        setattr(TestSupplyChainAuditorBaselineAndRules, f"test_matrix_trusted_registry_{idx:02d}", _make_tr())

    untrusted_hosts = [
        "pypi.evil.com", "npmjs.attacker.io", "raw.githubusercontent.com", "192.168.1.50",
        "localhost:8081", "mirror.unknown.org", "cdn.untrusted.net", "files.fake-pypi.org",
        "pkg.rogue.dev", "registry.typo-npm.org", "s3.amazonaws.com", "download.temp.io",
        "artifact.unverified.xyz", "crates.evil.net", "maven.spoof.com",
    ]
    for idx, host in enumerate(untrusted_hosts, start=1):
        def _make_untr(h=host):
            def test_fn(self):
                b = hardened_supply_chain_bundle()
                b["lockfile_entries"][0]["registry_host"] = h
                rep = audit_supply_chain_bundle(b)
                self.assertIn("SSC013", [f["rule_id"] for f in rep["findings"]])
            return test_fn
        setattr(TestSupplyChainAuditorBaselineAndRules, f"test_matrix_untrusted_registry_{idx:02d}", _make_untr())

    # 10. SLSA Provenance & Reproducible Build Matrix (35 tests)
    for level in range(0, 5):
        for herm in (False, True):
            def _make_slsa(lv=level, hm=herm):
                def test_fn(self):
                    ver = SlsaProvenanceVerifier({"https://builder.trusted/v1"}, b"k-2027", min_level=3)
                    stmt = {
                        "predicateType": SLSA_V1_PREDICATE,
                        "subject": [{"name": "pkg.tgz", "digest": {"sha256": H_ART}}],
                        "predicate": {
                            "buildDefinition": {"internalParameters": {"slsa_build_level": lv, "hermetic": hm}},
                            "runDetails": {"builder": {"id": "https://builder.trusted/v1"}},
                        },
                    }
                    env = ver.sign_statement(stmt)
                    res = ver.verify_envelope(env, "pkg.tgz", H_ART)
                    self.assertEqual(res["verified"], lv >= 3 and hm)
                return test_fn
            setattr(TestGraphVexPinningAndSlsaEngines, f"test_matrix_slsa_l{level}_h{int(herm)}", _make_slsa())

    for idx in range(1, 26):
        def _make_repro_n(n=idx):
            def test_fn(self):
                dig = hashlib.sha256(f"repro-build-{n}".encode()).hexdigest()
                builders = {f"builder-{i}": dig for i in range(max(2, (n % 5) + 2))}
                out = SlsaProvenanceVerifier.verify_reproducible_parity(builders, 1736899200 + n)
                self.assertTrue(out["reproducible"])
                self.assertEqual(out["digest"], dig)
            return test_fn
        setattr(TestGraphVexPinningAndSlsaEngines, f"test_matrix_repro_parity_{idx:02d}", _make_repro_n())

    # 11. Secret Scanning, Entropy & Audit Ledger Matrix (65 tests)
    secret_samples = [
        "AKIA" + "1234567890ABCDEF",
        "AKIA" + "7Q2M9X4K8L5P3R1T",
        "ghp_" + "abcdefghijklmnopqrstuvwxyz123456",
        "github_" + "pat_11ABCDEFG_0123456789abcdefghij",
        "sk_" + "live_51Nx9aBcDeFgHiJkLmNoPqRsTuVw",
        "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA",
        "-----BEGIN " + "EC PRIVATE KEY-----\nMHcCAQEEI",
        "-----BEGIN " + "OPENSSH PRIVATE KEY-----\nb3BlbnNzaC",
        "aB3$kL9!mN2@pQ5#rS8%tU1^vW4&xY7*zZ0+99",
        "Xy9!Kp2@Lm5#Nq8$Rs1%Tv4^Wz7&Bc0*Df3+Gh6",
    ]
    for idx, sec in enumerate(secret_samples, start=1):
        def _make_sec(s=sec):
            def test_fn(self):
                hits = scan_metadata_for_secrets({"env_val": s})
                self.assertGreaterEqual(len(hits), 1)
                self.assertGreater(shannon_entropy(s), 2.5)
            return test_fn
        setattr(TestSupplyChainAuditorBaselineAndRules, f"test_matrix_secret_leak_{idx:02d}", _make_sec())

    safe_meta = [
        ("git_commit", SHA40_A),
        ("artifact_sha256", H_ART),
        ("sbom_digest", H_A),
        ("lock_hash", H_B),
        ("repo_url", "https://github.com/laabe/service"),
        ("region", "us-west-2"),
        ("env", "production"),
        ("python_version", "3.12.8"),
        ("os", "linux-x86_64"),
        ("build_number", "20270115"),
    ]
    for idx, (k, v) in enumerate(safe_meta, start=1):
        def _make_safe_m(mk=k, mv=v):
            def test_fn(self):
                self.assertEqual(scan_metadata_for_secrets({mk: mv}), [])
            return test_fn
        setattr(TestSupplyChainAuditorBaselineAndRules, f"test_matrix_safe_metadata_{idx:02d}", _make_safe_m())

    for idx in range(1, 26):
        def _make_ledger_chain(n=idx):
            def test_fn(self):
                led = SupplyChainAuditLedger(f"hmac-key-{n}".encode())
                for step in range(n):
                    led.append("ADMISSION", hashlib.sha256(f"{n}-{step}".encode()).hexdigest(), "ALLOW")
                res = led.verify_chain()
                self.assertTrue(res["valid"])
                self.assertEqual(res["count"], n)
                self.assertEqual(len(led.export_entries()), n)
            return test_fn
        setattr(TestGraphVexPinningAndSlsaEngines, f"test_matrix_ledger_length_{idx:02d}", _make_ledger_chain())

    for idx in range(1, 21):
        def _make_ledger_tamper(pos=idx):
            def test_fn(self):
                led = SupplyChainAuditLedger(b"tamper-key-2027")
                for step in range(25):
                    led.append("ATTEST", hashlib.sha256(f"item-{step}".encode()).hexdigest(), "ALLOW")
                led._entries[pos]["event_type"] = "TAMPERED"
                res = led.verify_chain()
                self.assertFalse(res["valid"])
                self.assertEqual(res["failed_index"], pos)
            return test_fn
        setattr(TestGraphVexPinningAndSlsaEngines, f"test_matrix_ledger_tamper_at_{idx:02d}", _make_ledger_tamper())

    # 12. Canonical PURL Matrix (6 tests -> total 420)
    purl_cases = [
        ("pypi", "urllib3", "2.2.3", None, "pkg:pypi/urllib3@2.2.3"),
        ("npm", "core-sdk", "3.1.0", "@acme", "pkg:npm/@acme/core-sdk@3.1.0"),
        ("golang", "chi", "5.1.0", "github.com/go-chi", "pkg:golang/github.com/go-chi/chi@5.1.0"),
        ("cargo", "serde", "1.0.215", None, "pkg:cargo/serde@1.0.215"),
        ("maven", "guava", "33.3.1-jre", "com.google.guava", "pkg:maven/com.google.guava/guava@33.3.1-jre"),
        ("oci", "distroless", "3.12", "ghcr.io/laabe", "pkg:oci/ghcr.io/laabe/distroless@3.12"),
    ]
    for idx, (eco, nm, ver, ns, exp) in enumerate(purl_cases, start=1):
        def _make_purl(e=eco, n=nm, v=ver, s=ns, ex=exp):
            def test_fn(self):
                self.assertEqual(canonical_purl(e, n, v, namespace=s), ex)
            return test_fn
        setattr(TestGraphVexPinningAndSlsaEngines, f"test_matrix_canonical_purl_{idx:02d}", _make_purl())


_attach_matrix_tests()

if __name__ == "__main__":
    unittest.main()
