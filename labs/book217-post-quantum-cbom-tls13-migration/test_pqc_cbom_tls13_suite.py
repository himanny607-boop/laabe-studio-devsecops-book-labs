#!/usr/bin/env python3
"""
Deterministic Zero-Bytecode Unit Test Suite for Book217_EN
==========================================================
Validates all 4 zero-dependency Python 3.11+ modules:
  - pqc_cbom_inventory_auditor.py     (CBOM-001..CBOM-015)
  - tls13_hybrid_pqc_auditor.py       (TLSQ-001..TLSQ-015)
  - hndl_risk_and_nist_pqc_auditor.py (HNDL-001..HNDL-015 + Mosca Inequality)
  - unified_pqc_cbom_sarif_gate.py    (PQC-KC01..PQC-KC06 + CBOM 1.6 + SARIF 2.1.0 + CLI)

Execution contract:
  PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_pqc_cbom_tls13_suite.py
"""

from __future__ import annotations

import ast
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List

CODE_DIR = Path(__file__).resolve().parent
if str(CODE_DIR) not in sys.path:
    sys.path.insert(0, str(CODE_DIR))

import hndl_risk_and_nist_pqc_auditor as p3
import pqc_cbom_inventory_auditor as p1
import tls13_hybrid_pqc_auditor as p2
import unified_pqc_cbom_sarif_gate as p4


def _compliant_cbom(components: List[Dict[str, Any]], deps: List[str] | None = None, profile: str = "NIST") -> Dict[str, Any]:
    dep_list = deps if deps is not None else [c.get("bom-ref", c.get("name", "")) for c in components]
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:11111111-2222-3333-4444-555555555555",
        "version": 1,
        "metadata": {"timestamp": "2026-06-01T00:00:00Z"},
        "properties": [{"name": "complianceProfile", "value": profile}],
        "components": components,
        "dependencies": [{"ref": "pkg:app/core@1.0", "dependsOn": dep_list}],
    }


def _algo_comp(
    name: str,
    bom_ref: str = "alg-1",
    oid: str = "2.16.840.1.101.3.4.4.2",
    primitive: str = "kem",
    mode: str = "",
    q_level: int | None = 3,
    extra_algo: Dict[str, Any] | None = None,
    extra_props: List[Dict[str, Any]] | None = None,
    include_hndl: bool = True,
    include_env: bool = True,
) -> Dict[str, Any]:
    algo_props: Dict[str, Any] = {"primitive": primitive}
    if mode:
        algo_props["mode"] = mode
    if q_level is not None:
        algo_props["nistQuantumSecurityLevel"] = q_level
    if include_env:
        algo_props["executionEnvironment"] = "fips-140-3-module"
        algo_props["implementationPlatform"] = "x86_64-avx2"
    if extra_algo:
        algo_props.update(extra_algo)
    props: List[Dict[str, Any]] = []
    if include_hndl:
        props.append({"name": "hndlClassification", "value": "confidential"})
        props.append({"name": "dataRetentionYears", "value": "10"})
    if extra_props:
        props.extend(extra_props)
    return {
        "type": "cryptographic-asset",
        "bom-ref": bom_ref,
        "name": name,
        "cryptoProperties": {
            "assetType": "algorithm",
            "oid": oid,
            "algorithmProperties": algo_props,
        },
        "properties": props,
    }


def _key_comp(
    name: str = "dek-orders",
    bom_ref: str = "key-1",
    state: str = "active",
    mechanism: str = "fips-140-3-hsm-l3",
    creation: str | None = "2026-01-01T00:00:00Z",
    expiration: str | None = "2026-12-31T00:00:00Z",
    rot_days: int | None = 90,
    key_role: str = "dek",
    wrap_ref: str = "kek-kms-mlkem1024",
    wrap_alg: str = "AES-256-KW",
    storage: str = "hsm",
) -> Dict[str, Any]:
    mat: Dict[str, Any] = {"type": key_role, "state": state, "securedBy": {"mechanism": mechanism}}
    if creation is not None:
        mat["creationDate"] = creation
    if expiration is not None:
        mat["expirationDate"] = expiration
    props: List[Dict[str, Any]] = [{"name": "keyRole", "value": key_role}, {"name": "storageLocation", "value": storage}]
    if rot_days is not None:
        props.append({"name": "rotationIntervalDays", "value": str(rot_days)})
    if wrap_ref:
        props.append({"name": "wrappingKeyRef", "value": wrap_ref})
    if wrap_alg:
        props.append({"name": "wrappingAlgorithm", "value": wrap_alg})
    return {
        "type": "cryptographic-asset",
        "bom-ref": bom_ref,
        "name": name,
        "cryptoProperties": {
            "assetType": "related-crypto-material",
            "relatedCryptoMaterialProperties": mat,
        },
        "properties": props,
    }


def _hardened_tls(**overrides: Any) -> Dict[str, Any]:
    base: Dict[str, Any] = {
        "kind": "TLSProfile",
        "name": "edge-gw-hardened",
        "exposure": "public",
        "protocols": ["TLSv1.3"],
        "minVersion": "TLSv1.3",
        "supportedGroups": ["X25519MLKEM768", "SecP256r1MLKEM768", "X25519"],
        "preferServerGroups": True,
        "cipherSuites": ["TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"],
        "certificateChainBytes": 4200,
        "tlsCertCompression": True,
        "tcpInitCwnd": 10,
        "clientHelloBytes": 1650,
        "middleboxFallbackTested": True,
        "certificateChain": {
            "leafAlgorithm": "ML-DSA-65",
            "intermediateAlgorithm": "ML-DSA-87",
            "leafValidityDays": 45,
            "pqcSignatureRoadmap": "FIPS-204-active",
        },
        "earlyData0RTT": False,
        "replayProtection": True,
        "ocspStapling": True,
        "crlSizeKB": 120,
        "hstsMaxAge": 63072000,
        "certificateTransparencySCT": True,
        "upstreamTlsVerify": True,
        "insecureSkipVerify": False,
        "sessionTickets": True,
        "ticketRotationHours": 12,
        "cryptoRuntime": {"engine": "openssl", "version": "3.5.0"},
        "logNegotiatedGroup": True,
    }
    base.update(overrides)
    return base


def _hardened_hndl(**overrides: Any) -> Dict[str, Any]:
    base: Dict[str, Any] = {
        "kind": "HNDLProfile",
        "name": "core-payments-pqc",
        "complianceTier": "enterprise",
        "dataClassification": "core_banking",
        "pqcTransitActive": True,
        "pqcAtRestReady": True,
        "mosca": {"xShelfLifeYears": 15, "yMigrationYears": 3, "zCrqcHorizonYears": 10},
        "nistPqc": {
            "mlKemParameterSet": "ML-KEM-768",
            "mlDsaParameterSet": "ML-DSA-65",
            "mlDsaHedged": True,
            "mlDsaContextBytes": 32,
            "slhDsaParameterSet": "SLH-DSA-SHA2-192s",
        },
        "cnsa2": {"domain": "enterprise_tls", "plannedExclusiveYear": 2029},
        "entropy": {"drbgSecurityBits": 256, "fips140_3Validated": True, "source": "hsm-trng-ctr-drbg"},
        "hsmKms": {"pqcFirmwareReady": True, "fips140Level": 3},
        "envelopeEncryption": {"dekAlgorithm": "AES-256-GCM", "kekWrapAlgorithm": "ML-KEM-1024-HYBRID-AES-256-KW"},
        "sshKexAlgorithms": ["mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com"],
        "codeSigning": {"algorithms": ["ML-DSA-87", "SLH-DSA-SHA2-256s"]},
        "jwtPolicy": {"accessTokenTtlMinutes": 15, "kidRotationEnabled": True, "allowedAlgorithms": ["ES384", "ML-DSA-65"]},
        "meshVpnTransit": {"hybridMtlsEnabled": True, "ikev2Rfc9370OrRosenpass": True},
        "cryptoAgility": {"hardcodedAlgorithms": False, "featureFlagCutover": True, "rollbackTested": True},
        "cbomAgeDays": 2,
        "ciCdPqcGateEnabled": True,
    }
    base.update(overrides)
    return base


def _rule_ids(findings: List[p1.AuditFinding]) -> set[str]:
    return {f.rule_id for f in findings}


class Test00ArchitecturePurityAndMetadata(unittest.TestCase):
    """AST stdlib-only enforcement, zero-bytecode check, and 51-rule catalog integrity."""

    LOCAL_MODULES = {
        "pqc_cbom_inventory_auditor",
        "tls13_hybrid_pqc_auditor",
        "hndl_risk_and_nist_pqc_auditor",
        "unified_pqc_cbom_sarif_gate",
    }

    def _assert_stdlib_only(self, filename: str) -> None:
        src = (CODE_DIR / filename).read_text(encoding="utf-8")
        tree = ast.parse(src, filename=filename)
        stdlib = set(sys.stdlib_module_names)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    self.assertIn(top, stdlib | self.LOCAL_MODULES, f"Non-stdlib import '{top}' in {filename}")
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                self.assertIn(top, stdlib | self.LOCAL_MODULES, f"Non-stdlib from-import '{top}' in {filename}")

    def test_001_ast_stdlib_pillar1(self) -> None:
        self._assert_stdlib_only("pqc_cbom_inventory_auditor.py")

    def test_002_ast_stdlib_pillar2(self) -> None:
        self._assert_stdlib_only("tls13_hybrid_pqc_auditor.py")

    def test_003_ast_stdlib_pillar3(self) -> None:
        self._assert_stdlib_only("hndl_risk_and_nist_pqc_auditor.py")

    def test_004_ast_stdlib_pillar4(self) -> None:
        self._assert_stdlib_only("unified_pqc_cbom_sarif_gate.py")

    def test_005_ast_stdlib_test_suite(self) -> None:
        self._assert_stdlib_only("test_pqc_cbom_tls13_suite.py")

    def test_006_zero_bytecode_in_code_samples(self) -> None:
        pyc_files = list(CODE_DIR.rglob("*.pyc")) + list(CODE_DIR.rglob("__pycache__"))
        self.assertEqual(len(pyc_files), 0, f"Bytecode artifacts detected: {pyc_files}")

    def test_007_pillar1_has_15_rules(self) -> None:
        self.assertEqual(len(p1.CBOM_RULE_CATALOG), 15)
        self.assertEqual(set(p1.CBOM_RULE_CATALOG.keys()), {f"CBOM-{i:03d}" for i in range(1, 16)})

    def test_008_pillar2_has_15_rules(self) -> None:
        self.assertEqual(len(p2.TLSQ_RULE_CATALOG), 15)
        self.assertEqual(set(p2.TLSQ_RULE_CATALOG.keys()), {f"TLSQ-{i:03d}" for i in range(1, 16)})

    def test_009_pillar3_has_15_rules(self) -> None:
        self.assertEqual(len(p3.HNDL_RULE_CATALOG), 15)
        self.assertEqual(set(p3.HNDL_RULE_CATALOG.keys()), {f"HNDL-{i:03d}" for i in range(1, 16)})

    def test_010_pillar4_has_6_kill_chains(self) -> None:
        self.assertEqual(len(p4.KILL_CHAIN_CATALOG), 6)
        self.assertEqual(set(p4.KILL_CHAIN_CATALOG.keys()), {f"PQC-KC{i:02d}" for i in range(1, 7)})

    def test_011_total_unified_rules_is_51(self) -> None:
        self.assertEqual(len(p4.get_all_rule_definitions()), 51)

    def test_012_standard_pqc_oids_valid_format(self) -> None:
        self.assertGreaterEqual(len(p1.STANDARD_PQC_OIDS), 18)
        for alg, oid in p1.STANDARD_PQC_OIDS.items():
            self.assertRegex(oid, p1.OID_PATTERN, f"Invalid OID for {alg}: {oid}")

    def test_013_all_rules_have_valid_severity_and_cwe(self) -> None:
        for rid, spec in p4.get_all_rule_definitions().items():
            self.assertIn(spec["severity"], p1.SEVERITY_ORDER, rid)
            self.assertTrue(str(spec["cwe"]).startswith("CWE-"), rid)
            self.assertTrue(len(spec["frameworks"]) >= 1, rid)

    def test_014_six_compliance_frameworks_defined(self) -> None:
        self.assertEqual(len(p4.COMPLIANCE_FRAMEWORKS), 6)

    def test_015_yaml_parser_handles_multi_document_stream(self) -> None:
        raw = "---\nkind: TLSProfile\nname: doc1\nprotocols:\n  - TLSv1.3\n---\nkind: HNDLProfile\nname: doc2\ncbomAgeDays: 5\n"
        docs = p1.parse_simple_yaml_or_json(raw)
        self.assertEqual(len(docs), 2)
        self.assertEqual(docs[0]["name"], "doc1")
        self.assertEqual(docs[1]["cbomAgeDays"], 5)

    def test_016_yaml_parser_handles_json_array(self) -> None:
        raw = json.dumps([{"kind": "TLSProfile", "name": "a"}, {"kind": "TLSProfile", "name": "b"}])
        docs = p1.parse_simple_yaml_or_json(raw)
        self.assertEqual(len(docs), 2)

    def test_017_yaml_parser_handles_empty_input(self) -> None:
        self.assertEqual(p1.parse_simple_yaml_or_json("   \n# comment only\n"), [])

    def test_018_finding_to_dict_serializable(self) -> None:
        f = p1.AuditFinding("CBOM-001", "PILLAR_I_CBOM", "CRITICAL", "T", "M", "R", "f.json", 1, "CWE-327", ("NSA_CNSA_2_0",), "fix")
        d = f.to_dict()
        self.assertEqual(d["rule_id"], "CBOM-001")
        self.assertIsInstance(d["frameworks"], list)


class Test01PillarICbomRules(unittest.TestCase):
    """Exhaustive positive, edge, and negative tests for CBOM-001 through CBOM-015."""

    def test_019_hardened_cbom_zero_findings(self) -> None:
        doc = _compliant_cbom([_algo_comp("ML-KEM-768", "alg-mlkem"), _key_comp("dek-1", "key-1")])
        self.assertEqual(p1.audit_cbom_document(doc), [])

    def test_020_cbom001_detects_rsa2048_no_transition(self) -> None:
        doc = _compliant_cbom([_algo_comp("RSA-2048", oid="1.2.840.113549.1.1.1", primitive="pke", q_level=0)])
        self.assertIn("CBOM-001", _rule_ids(p1.audit_cbom_document(doc)))

    def test_021_cbom001_detects_rsa1024_even_with_transition(self) -> None:
        doc = _compliant_cbom([_algo_comp("RSA-1024", oid="1.2.840.113549.1.1.1", primitive="pke", q_level=0, extra_props=[{"name": "pqcTransitionTarget", "value": "ML-DSA-65"}])])
        self.assertIn("CBOM-001", _rule_ids(p1.audit_cbom_document(doc)))

    def test_022_cbom001_detects_rsa4096_without_pqc_target(self) -> None:
        doc = _compliant_cbom([_algo_comp("RSA-4096", oid="1.2.840.113549.1.1.11", primitive="signature", q_level=0)])
        self.assertIn("CBOM-001", _rule_ids(p1.audit_cbom_document(doc)))

    def test_023_cbom001_passes_rsa3072_with_pqc_transition_target(self) -> None:
        doc = _compliant_cbom([_algo_comp("RSA-3072", oid="1.2.840.113549.1.1.11", primitive="signature", q_level=0, extra_props=[{"name": "pqcTransitionTarget", "value": "ML-DSA-65"}])])
        self.assertNotIn("CBOM-001", _rule_ids(p1.audit_cbom_document(doc)))

    def test_024_cbom002_detects_ecdsa_p256_no_roadmap(self) -> None:
        doc = _compliant_cbom([_algo_comp("ECDSA-P-256", oid="1.2.840.10045.4.3.2", primitive="signature", q_level=0)])
        self.assertIn("CBOM-002", _rule_ids(p1.audit_cbom_document(doc)))

    def test_025_cbom002_detects_x25519_standalone(self) -> None:
        doc = _compliant_cbom([_algo_comp("X25519", oid="1.3.101.110", primitive="key-agree", q_level=0)])
        self.assertIn("CBOM-002", _rule_ids(p1.audit_cbom_document(doc)))

    def test_026_cbom002_detects_ed25519_without_target(self) -> None:
        doc = _compliant_cbom([_algo_comp("Ed25519", oid="1.3.101.112", primitive="signature", q_level=0)])
        self.assertIn("CBOM-002", _rule_ids(p1.audit_cbom_document(doc)))

    def test_027_cbom002_passes_hybrid_x25519mlkem768(self) -> None:
        doc = _compliant_cbom([_algo_comp("X25519MLKEM768", oid="2.16.840.1.101.3.4.4.2", primitive="kem", q_level=3)])
        self.assertNotIn("CBOM-002", _rule_ids(p1.audit_cbom_document(doc)))

    def test_028_cbom002_passes_ecdsa_with_transition_target(self) -> None:
        doc = _compliant_cbom([_algo_comp("ECDSA-P-384", oid="1.2.840.10045.4.3.3", primitive="signature", q_level=0, extra_props=[{"name": "pqcTransitionTarget", "value": "ML-DSA-87"}])])
        self.assertNotIn("CBOM-002", _rule_ids(p1.audit_cbom_document(doc)))

    def test_029_cbom003_detects_md5(self) -> None:
        doc = _compliant_cbom([_algo_comp("MD5", oid="1.2.840.113549.2.5", primitive="hash", q_level=0)])
        self.assertIn("CBOM-003", _rule_ids(p1.audit_cbom_document(doc)))

    def test_030_cbom003_detects_sha1(self) -> None:
        doc = _compliant_cbom([_algo_comp("SHA-1", oid="1.3.14.3.2.26", primitive="hash", q_level=0)])
        self.assertIn("CBOM-003", _rule_ids(p1.audit_cbom_document(doc)))

    def test_031_cbom003_detects_3des(self) -> None:
        doc = _compliant_cbom([_algo_comp("3DES-CBC", oid="1.2.840.113549.3.7", primitive="block-cipher", q_level=0)])
        self.assertIn("CBOM-003", _rule_ids(p1.audit_cbom_document(doc)))

    def test_032_cbom003_detects_rc4(self) -> None:
        doc = _compliant_cbom([_algo_comp("RC4", oid="1.2.840.113549.3.4", primitive="stream-cipher", q_level=0)])
        self.assertIn("CBOM-003", _rule_ids(p1.audit_cbom_document(doc)))

    def test_033_cbom003_detects_aes_ecb_mode(self) -> None:
        doc = _compliant_cbom([_algo_comp("AES-256-ECB", oid="2.16.840.1.101.3.4.1.41", primitive="block-cipher", mode="ecb", q_level=1)])
        self.assertIn("CBOM-003", _rule_ids(p1.audit_cbom_document(doc)))

    def test_034_cbom004_detects_aes128_gcm(self) -> None:
        doc = _compliant_cbom([_algo_comp("AES-128-GCM", oid="2.16.840.1.101.3.4.1.6", primitive="ae", q_level=0)])
        self.assertIn("CBOM-004", _rule_ids(p1.audit_cbom_document(doc)))

    def test_035_cbom004_detects_aes192_cbc(self) -> None:
        doc = _compliant_cbom([_algo_comp("AES-192-CBC", oid="2.16.840.1.101.3.4.1.22", primitive="block-cipher", q_level=0)])
        self.assertIn("CBOM-004", _rule_ids(p1.audit_cbom_document(doc)))

    def test_036_cbom004_passes_aes256_gcm(self) -> None:
        doc = _compliant_cbom([_algo_comp("AES-256-GCM", oid="2.16.840.1.101.3.4.1.46", primitive="ae", q_level=1)])
        self.assertNotIn("CBOM-004", _rule_ids(p1.audit_cbom_document(doc)))

    def test_037_cbom004_passes_chacha20_256(self) -> None:
        doc = _compliant_cbom([_algo_comp("ChaCha20-Poly1305", oid="1.2.840.113549.1.9.16.3.18", primitive="ae", extra_algo={"keyBits": 256}, q_level=1)])
        self.assertNotIn("CBOM-004", _rule_ids(p1.audit_cbom_document(doc)))

    def test_038_cbom005_detects_sha224(self) -> None:
        doc = _compliant_cbom([_algo_comp("SHA-224", oid="2.16.840.1.101.3.4.2.4", primitive="hash", q_level=0)])
        self.assertIn("CBOM-005", _rule_ids(p1.audit_cbom_document(doc)))

    def test_039_cbom005_detects_sha256_under_cnsa2_profile(self) -> None:
        doc = _compliant_cbom([_algo_comp("SHA-256", oid="2.16.840.1.101.3.4.2.1", primitive="hash", q_level=1)], profile="CNSA-2.0")
        self.assertIn("CBOM-005", _rule_ids(p1.audit_cbom_document(doc)))

    def test_040_cbom005_passes_sha256_under_standard_profile(self) -> None:
        doc = _compliant_cbom([_algo_comp("SHA-256", oid="2.16.840.1.101.3.4.2.1", primitive="hash", q_level=1)], profile="ENTERPRISE")
        self.assertNotIn("CBOM-005", _rule_ids(p1.audit_cbom_document(doc)))

    def test_041_cbom005_passes_sha384_under_cnsa2(self) -> None:
        doc = _compliant_cbom([_algo_comp("SHA-384", oid="2.16.840.1.101.3.4.2.2", primitive="hash", q_level=3)], profile="CNSA-2.0")
        self.assertNotIn("CBOM-005", _rule_ids(p1.audit_cbom_document(doc)))

    def test_042_cbom006_detects_missing_oid(self) -> None:
        doc = _compliant_cbom([_algo_comp("ML-KEM-768", oid="")])
        self.assertIn("CBOM-006", _rule_ids(p1.audit_cbom_document(doc)))

    def test_043_cbom006_detects_malformed_oid(self) -> None:
        doc = _compliant_cbom([_algo_comp("ML-KEM-768", oid="not.an.oid")])
        self.assertIn("CBOM-006", _rule_ids(p1.audit_cbom_document(doc)))

    def test_044_cbom006_passes_valid_nist_oid(self) -> None:
        doc = _compliant_cbom([_algo_comp("ML-DSA-65", oid="2.16.840.1.101.3.4.3.18", primitive="signature")])
        self.assertNotIn("CBOM-006", _rule_ids(p1.audit_cbom_document(doc)))

    def test_045_cbom007_detects_legacy_spec_version_1_5(self) -> None:
        doc = _compliant_cbom([_algo_comp("ML-KEM-768")])
        doc["specVersion"] = "1.5"
        self.assertIn("CBOM-007", _rule_ids(p1.audit_cbom_document(doc)))

    def test_046_cbom007_detects_wrong_bom_format(self) -> None:
        doc = _compliant_cbom([_algo_comp("ML-KEM-768")])
        doc["bomFormat"] = "SPDX"
        self.assertIn("CBOM-007", _rule_ids(p1.audit_cbom_document(doc)))

    def test_047_cbom007_detects_missing_serial_and_timestamp(self) -> None:
        doc = _compliant_cbom([_algo_comp("ML-KEM-768")])
        doc["serialNumber"] = "invalid-id"
        doc["metadata"] = {}
        self.assertIn("CBOM-007", _rule_ids(p1.audit_cbom_document(doc)))

    def test_048_cbom008_detects_kyber768_draft(self) -> None:
        doc = _compliant_cbom([_algo_comp("CRYSTALS-Kyber-768-r3", oid="2.16.840.1.101.3.4.4.2")])
        self.assertIn("CBOM-008", _rule_ids(p1.audit_cbom_document(doc)))

    def test_049_cbom008_detects_dilithium3_draft(self) -> None:
        doc = _compliant_cbom([_algo_comp("Dilithium3", oid="2.16.840.1.101.3.4.3.18", primitive="signature")])
        self.assertIn("CBOM-008", _rule_ids(p1.audit_cbom_document(doc)))

    def test_050_cbom008_detects_sphincs_plus_draft(self) -> None:
        doc = _compliant_cbom([_algo_comp("SPHINCS+-SHA2-192s", oid="2.16.840.1.101.3.4.3.22", primitive="signature")])
        self.assertIn("CBOM-008", _rule_ids(p1.audit_cbom_document(doc)))

    def test_051_cbom008_passes_final_ml_kem_ml_dsa_slh_dsa(self) -> None:
        doc = _compliant_cbom([
            _algo_comp("ML-KEM-1024", "a1", "2.16.840.1.101.3.4.4.3", "kem"),
            _algo_comp("ML-DSA-87", "a2", "2.16.840.1.101.3.4.3.19", "signature"),
            _algo_comp("SLH-DSA-SHA2-256s", "a3", "2.16.840.1.101.3.4.3.24", "signature"),
        ])
        self.assertNotIn("CBOM-008", _rule_ids(p1.audit_cbom_document(doc)))

    def test_052_cbom009_detects_missing_rotation_and_expiration(self) -> None:
        doc = _compliant_cbom([_key_comp(expiration=None, rot_days=None)])
        self.assertIn("CBOM-009", _rule_ids(p1.audit_cbom_document(doc)))

    def test_053_cbom009_detects_excessive_rotation_730d(self) -> None:
        doc = _compliant_cbom([_key_comp(rot_days=730)])
        self.assertIn("CBOM-009", _rule_ids(p1.audit_cbom_document(doc)))

    def test_054_cbom009_passes_valid_90d_rotation(self) -> None:
        doc = _compliant_cbom([_key_comp(rot_days=90)])
        self.assertNotIn("CBOM-009", _rule_ids(p1.audit_cbom_document(doc)))

    def test_055_cbom010_detects_plaintext_mechanism(self) -> None:
        doc = _compliant_cbom([_key_comp(mechanism="software-plaintext")])
        self.assertIn("CBOM-010", _rule_ids(p1.audit_cbom_document(doc)))

    def test_056_cbom010_detects_compromised_state(self) -> None:
        doc = _compliant_cbom([_key_comp(state="compromised")])
        self.assertIn("CBOM-010", _rule_ids(p1.audit_cbom_document(doc)))

    def test_057_cbom010_detects_env_var_storage(self) -> None:
        doc = _compliant_cbom([_key_comp(storage="env-var")])
        self.assertIn("CBOM-010", _rule_ids(p1.audit_cbom_document(doc)))

    def test_058_cbom010_passes_hsm_protected_active_key(self) -> None:
        doc = _compliant_cbom([_key_comp(state="active", mechanism="fips-140-3-hsm-l3", storage="hsm")])
        self.assertNotIn("CBOM-010", _rule_ids(p1.audit_cbom_document(doc)))

    def test_059_cbom011_detects_weak_pbkdf2_iterations(self) -> None:
        doc = _compliant_cbom([_algo_comp("PBKDF2-HMAC-SHA256", oid="1.2.840.113549.1.5.12", primitive="kdf", extra_props=[{"name": "iterations", "value": "10000"}])])
        self.assertIn("CBOM-011", _rule_ids(p1.audit_cbom_document(doc)))

    def test_060_cbom011_detects_weak_argon2_memory(self) -> None:
        doc = _compliant_cbom([_algo_comp("Argon2id", oid="1.3.6.1.4.1.11591.4.11", primitive="kdf", extra_props=[{"name": "memoryKiB", "value": "4096"}, {"name": "iterations", "value": "2"}])])
        self.assertIn("CBOM-011", _rule_ids(p1.audit_cbom_document(doc)))

    def test_061_cbom011_detects_weak_scrypt_and_bcrypt(self) -> None:
        doc = _compliant_cbom([
            _algo_comp("scrypt", "k1", oid="1.3.6.1.4.1.11591.4.11", primitive="kdf", extra_props=[{"name": "scryptN", "value": "1024"}]),
            _algo_comp("bcrypt", "k2", oid="1.3.6.1.4.1.11591.4.12", primitive="kdf", extra_props=[{"name": "costFactor", "value": "8"}]),
        ])
        res = [f for f in p1.audit_cbom_document(doc) if f.rule_id == "CBOM-011"]
        self.assertEqual(len(res), 2)

    def test_062_cbom011_passes_strong_argon2id_and_pbkdf2(self) -> None:
        doc = _compliant_cbom([
            _algo_comp("Argon2id", "k1", oid="1.3.6.1.4.1.11591.4.11", primitive="kdf", extra_props=[{"name": "memoryKiB", "value": "65536"}, {"name": "iterations", "value": "3"}]),
            _algo_comp("PBKDF2-HMAC-SHA512", "k2", oid="1.2.840.113549.1.5.12", primitive="kdf", extra_props=[{"name": "iterations", "value": "600000"}]),
        ])
        self.assertNotIn("CBOM-011", _rule_ids(p1.audit_cbom_document(doc)))

    def test_063_cbom012_detects_missing_hndl_tags(self) -> None:
        doc = _compliant_cbom([_algo_comp("ML-KEM-768", include_hndl=False)])
        self.assertIn("CBOM-012", _rule_ids(p1.audit_cbom_document(doc)))

    def test_064_cbom012_passes_with_hndl_tags(self) -> None:
        doc = _compliant_cbom([_algo_comp("ML-KEM-768", include_hndl=True)])
        self.assertNotIn("CBOM-012", _rule_ids(p1.audit_cbom_document(doc)))

    def test_065_cbom013_detects_orphaned_component(self) -> None:
        doc = _compliant_cbom([_algo_comp("ML-KEM-768", bom_ref="orphan-alg")], deps=[])
        self.assertIn("CBOM-013", _rule_ids(p1.audit_cbom_document(doc)))

    def test_066_cbom013_passes_when_linked_in_dependencies(self) -> None:
        doc = _compliant_cbom([_algo_comp("ML-KEM-768", bom_ref="linked-alg")], deps=["linked-alg"])
        self.assertNotIn("CBOM-013", _rule_ids(p1.audit_cbom_document(doc)))

    def test_067_cbom014_detects_missing_wrapping_key_ref(self) -> None:
        doc = _compliant_cbom([_key_comp(wrap_ref="", wrap_alg="AES-256-KW")])
        self.assertIn("CBOM-014", _rule_ids(p1.audit_cbom_document(doc)))

    def test_068_cbom014_detects_classical_rsa_kek_wrapper(self) -> None:
        doc = _compliant_cbom([_key_comp(wrap_ref="kek-rsa-2048", wrap_alg="RSA-OAEP-2048")])
        self.assertIn("CBOM-014", _rule_ids(p1.audit_cbom_document(doc)))

    def test_069_cbom014_passes_mlkem_hybrid_kek_wrapper(self) -> None:
        doc = _compliant_cbom([_key_comp(wrap_ref="kek-pqc-1", wrap_alg="ML-KEM-1024-RSA-HYBRID")])
        self.assertNotIn("CBOM-014", _rule_ids(p1.audit_cbom_document(doc)))

    def test_070_cbom015_detects_missing_execution_env(self) -> None:
        doc = _compliant_cbom([_algo_comp("ML-KEM-768", include_env=False)])
        self.assertIn("CBOM-015", _rule_ids(p1.audit_cbom_document(doc)))

    def test_071_cbom015_passes_with_execution_env_and_platform(self) -> None:
        doc = _compliant_cbom([_algo_comp("ML-KEM-768", include_env=True)])
        self.assertNotIn("CBOM-015", _rule_ids(p1.audit_cbom_document(doc)))

    def test_072_cbom_ignores_non_cbom_documents(self) -> None:
        self.assertEqual(p1.audit_cbom_document({"kind": "TLSProfile", "name": "edge"}), [])


class Test02PillarIITls13Rules(unittest.TestCase):
    """Exhaustive positive, edge, config-parser, and negative tests for TLSQ-001..TLSQ-015."""

    def test_073_hardened_tls_profile_zero_findings(self) -> None:
        self.assertEqual(p2.audit_tls_profile(_hardened_tls()), [])

    def test_074_tlsq001_detects_tls10_and_tls11(self) -> None:
        self.assertIn("TLSQ-001", _rule_ids(p2.audit_tls_profile(_hardened_tls(protocols=["TLSv1.0", "TLSv1.2", "TLSv1.3"]))))

    def test_075_tlsq001_detects_tls12_only_missing_tls13(self) -> None:
        self.assertIn("TLSQ-001", _rule_ids(p2.audit_tls_profile(_hardened_tls(protocols=["TLSv1.2"], minVersion="TLSv1.2", maxVersion="TLSv1.2"))))

    def test_076_tlsq001_detects_sslv3_min_version(self) -> None:
        self.assertIn("TLSQ-001", _rule_ids(p2.audit_tls_profile(_hardened_tls(minVersion="SSLv3"))))

    def test_077_tlsq001_passes_tls12_and_tls13_transition(self) -> None:
        self.assertNotIn("TLSQ-001", _rule_ids(p2.audit_tls_profile(_hardened_tls(protocols=["TLSv1.2", "TLSv1.3"], minVersion="TLSv1.2"))))

    def test_078_tlsq002_detects_classical_only_x25519_p256(self) -> None:
        self.assertIn("TLSQ-002", _rule_ids(p2.audit_tls_profile(_hardened_tls(supportedGroups=["X25519", "secp256r1"]))))

    def test_079_tlsq002_passes_with_x25519mlkem768(self) -> None:
        self.assertNotIn("TLSQ-002", _rule_ids(p2.audit_tls_profile(_hardened_tls(supportedGroups=["X25519MLKEM768", "X25519"]))))

    def test_080_tlsq002_passes_with_iana_hex_0x11ec(self) -> None:
        self.assertNotIn("TLSQ-002", _rule_ids(p2.audit_tls_profile(_hardened_tls(supportedGroups=["0x11EC", "X25519"]))))

    def test_081_tlsq002_passes_with_secp256r1mlkem768(self) -> None:
        self.assertNotIn("TLSQ-002", _rule_ids(p2.audit_tls_profile(_hardened_tls(supportedGroups=["SecP256r1MLKEM768"]))))

    def test_082_tlsq003_detects_kyber768_draft00(self) -> None:
        self.assertIn("TLSQ-003", _rule_ids(p2.audit_tls_profile(_hardened_tls(supportedGroups=["X25519MLKEM768", "X25519Kyber768Draft00"]))))

    def test_083_tlsq003_detects_hex_0x6399_draft(self) -> None:
        self.assertIn("TLSQ-003", _rule_ids(p2.audit_tls_profile(_hardened_tls(supportedGroups=["0x6399", "X25519"]))))

    def test_084_tlsq003_passes_without_draft_groups(self) -> None:
        self.assertNotIn("TLSQ-003", _rule_ids(p2.audit_tls_profile(_hardened_tls())))

    def test_085_tlsq004_detects_cbc_cipher(self) -> None:
        self.assertIn("TLSQ-004", _rule_ids(p2.audit_tls_profile(_hardened_tls(cipherSuites=["TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", "TLS_AES_256_GCM_SHA384"]))))

    def test_086_tlsq004_detects_128_only_tls13_cipher(self) -> None:
        self.assertIn("TLSQ-004", _rule_ids(p2.audit_tls_profile(_hardened_tls(cipherSuites=["TLS_AES_128_GCM_SHA256"]))))

    def test_087_tlsq004_passes_chacha20_poly1305(self) -> None:
        self.assertNotIn("TLSQ-004", _rule_ids(p2.audit_tls_profile(_hardened_tls(cipherSuites=["TLS_CHACHA20_POLY1305_SHA256"]))))

    def test_088_tlsq005_detects_classical_first_server_preference(self) -> None:
        self.assertIn("TLSQ-005", _rule_ids(p2.audit_tls_profile(_hardened_tls(supportedGroups=["X25519", "X25519MLKEM768"], preferServerGroups=True))))

    def test_089_tlsq005_passes_hybrid_first(self) -> None:
        self.assertNotIn("TLSQ-005", _rule_ids(p2.audit_tls_profile(_hardened_tls(supportedGroups=["X25519MLKEM768", "X25519"], preferServerGroups=True))))

    def test_090_tlsq006_detects_oversized_uncompressed_cert_chain(self) -> None:
        self.assertIn("TLSQ-006", _rule_ids(p2.audit_tls_profile(_hardened_tls(certificateChainBytes=14500, tlsCertCompression=False))))

    def test_091_tlsq006_detects_low_tcp_initcwnd(self) -> None:
        self.assertIn("TLSQ-006", _rule_ids(p2.audit_tls_profile(_hardened_tls(tcpInitCwnd=4))))

    def test_092_tlsq006_detects_untested_large_client_hello(self) -> None:
        self.assertIn("TLSQ-006", _rule_ids(p2.audit_tls_profile(_hardened_tls(clientHelloBytes=5200, middleboxFallbackTested=False))))

    def test_093_tlsq006_passes_compressed_chain_iw10(self) -> None:
        self.assertNotIn("TLSQ-006", _rule_ids(p2.audit_tls_profile(_hardened_tls(certificateChainBytes=12000, tlsCertCompression=True, tcpInitCwnd=10))))

    def test_094_tlsq007_detects_classical_rsa_cert_without_roadmap(self) -> None:
        self.assertIn("TLSQ-007", _rule_ids(p2.audit_tls_profile(_hardened_tls(certificateChain={"leafAlgorithm": "RSA-2048", "leafValidityDays": 90, "pqcSignatureRoadmap": ""}))))

    def test_095_tlsq007_detects_long_lived_classical_ecdsa_cert(self) -> None:
        self.assertIn("TLSQ-007", _rule_ids(p2.audit_tls_profile(_hardened_tls(certificateChain={"leafAlgorithm": "ECDSA-P256", "leafValidityDays": 365, "pqcSignatureRoadmap": "planned-2028"}))))

    def test_096_tlsq007_passes_short_lived_ecdsa_with_roadmap(self) -> None:
        self.assertNotIn("TLSQ-007", _rule_ids(p2.audit_tls_profile(_hardened_tls(certificateChain={"leafAlgorithm": "ECDSA-P256", "leafValidityDays": 45, "pqcSignatureRoadmap": "ML-DSA-65-2027"}))))

    def test_097_tlsq007_passes_composite_mldsa_cert(self) -> None:
        self.assertNotIn("TLSQ-007", _rule_ids(p2.audit_tls_profile(_hardened_tls(certificateChain={"leafAlgorithm": "Composite-ML-DSA-65-ECDSA", "leafValidityDays": 180}))))

    def test_098_tlsq008_detects_0rtt_without_replay_protection(self) -> None:
        self.assertIn("TLSQ-008", _rule_ids(p2.audit_tls_profile(_hardened_tls(earlyData0RTT=True, replayProtection=False))))

    def test_099_tlsq008_passes_0rtt_with_replay_protection(self) -> None:
        self.assertNotIn("TLSQ-008", _rule_ids(p2.audit_tls_profile(_hardened_tls(earlyData0RTT=True, replayProtection=True))))

    def test_100_tlsq009_detects_missing_mtls_on_internal_endpoint(self) -> None:
        self.assertIn("TLSQ-009", _rule_ids(p2.audit_tls_profile(_hardened_tls(exposure="internal", mtlsMode="optional"))))

    def test_101_tlsq009_detects_missing_mtls_on_b2b_endpoint(self) -> None:
        self.assertIn("TLSQ-009", _rule_ids(p2.audit_tls_profile(_hardened_tls(exposure="b2b", mtlsMode="none"))))

    def test_102_tlsq009_passes_strict_mtls_on_mesh_endpoint(self) -> None:
        self.assertNotIn("TLSQ-009", _rule_ids(p2.audit_tls_profile(_hardened_tls(exposure="mesh", mtlsMode="strict"))))

    def test_103_tlsq010_detects_disabled_ocsp_stapling(self) -> None:
        self.assertIn("TLSQ-010", _rule_ids(p2.audit_tls_profile(_hardened_tls(ocspStapling=False, shortLivedCerts=False))))

    def test_104_tlsq010_detects_oversized_crl(self) -> None:
        self.assertIn("TLSQ-010", _rule_ids(p2.audit_tls_profile(_hardened_tls(crlSizeKB=5120))))

    def test_105_tlsq010_passes_short_lived_acme_without_ocsp(self) -> None:
        self.assertNotIn("TLSQ-010", _rule_ids(p2.audit_tls_profile(_hardened_tls(ocspStapling=False, shortLivedCerts=True))))

    def test_106_tlsq011_detects_short_hsts_max_age(self) -> None:
        self.assertIn("TLSQ-011", _rule_ids(p2.audit_tls_profile(_hardened_tls(hstsMaxAge=3600))))

    def test_107_tlsq011_detects_disabled_sct(self) -> None:
        self.assertIn("TLSQ-011", _rule_ids(p2.audit_tls_profile(_hardened_tls(certificateTransparencySCT=False))))

    def test_108_tlsq011_skips_internal_endpoint_hsts(self) -> None:
        self.assertNotIn("TLSQ-011", _rule_ids(p2.audit_tls_profile(_hardened_tls(exposure="internal", mtlsMode="require", hstsMaxAge=0))))

    def test_109_tlsq012_detects_upstream_tls_verify_off(self) -> None:
        self.assertIn("TLSQ-012", _rule_ids(p2.audit_tls_profile(_hardened_tls(upstreamTlsVerify=False))))

    def test_110_tlsq012_detects_insecure_skip_verify_true(self) -> None:
        self.assertIn("TLSQ-012", _rule_ids(p2.audit_tls_profile(_hardened_tls(insecureSkipVerify=True))))

    def test_111_tlsq013_detects_static_stek_zero_hours(self) -> None:
        self.assertIn("TLSQ-013", _rule_ids(p2.audit_tls_profile(_hardened_tls(sessionTickets=True, ticketRotationHours=0))))

    def test_112_tlsq013_detects_slow_stek_72_hours(self) -> None:
        self.assertIn("TLSQ-013", _rule_ids(p2.audit_tls_profile(_hardened_tls(sessionTickets=True, ticketRotationHours=72))))

    def test_113_tlsq013_passes_tickets_disabled(self) -> None:
        self.assertNotIn("TLSQ-013", _rule_ids(p2.audit_tls_profile(_hardened_tls(sessionTickets=False, ticketRotationHours=0))))

    def test_114_tlsq014_detects_openssl_3_0(self) -> None:
        self.assertIn("TLSQ-014", _rule_ids(p2.audit_tls_profile(_hardened_tls(cryptoRuntime={"engine": "openssl", "version": "3.0.14"}))))

    def test_115_tlsq014_detects_go_1_22(self) -> None:
        self.assertIn("TLSQ-014", _rule_ids(p2.audit_tls_profile(_hardened_tls(cryptoRuntime={"engine": "go", "version": "1.22.5"}))))

    def test_116_tlsq014_detects_java_21_without_bc(self) -> None:
        self.assertIn("TLSQ-014", _rule_ids(p2.audit_tls_profile(_hardened_tls(cryptoRuntime={"engine": "java", "version": "21.0.4", "bouncyCastlePqc": False}))))

    def test_117_tlsq014_passes_go_1_24_and_java_21_with_bc(self) -> None:
        self.assertNotIn("TLSQ-014", _rule_ids(p2.audit_tls_profile(_hardened_tls(cryptoRuntime={"engine": "go", "version": "1.24.1"}))))
        self.assertNotIn("TLSQ-014", _rule_ids(p2.audit_tls_profile(_hardened_tls(cryptoRuntime={"engine": "java", "version": "21.0.4", "bouncyCastlePqc": True}))))

    def test_118_tlsq015_detects_missing_group_logging(self) -> None:
        self.assertIn("TLSQ-015", _rule_ids(p2.audit_tls_profile(_hardened_tls(logNegotiatedGroup=False))))

    def test_119_nginx_conf_parser_detects_vulnerable_config(self) -> None:
        nginx_conf = """
        ssl_protocols TLSv1.1 TLSv1.2;
        ssl_ecdh_curve X25519:prime256v1;
        ssl_ciphers ECDHE-RSA-AES128-CBC-SHA;
        ssl_early_data on;
        proxy_ssl_verify off;
        ssl_stapling off;
        ssl_session_tickets on;
        """
        prof = p2.parse_nginx_or_openssl_conf(nginx_conf, "nginx.conf")
        ids = _rule_ids(p2.audit_tls_profile(prof, "nginx.conf"))
        for expected in ("TLSQ-001", "TLSQ-002", "TLSQ-004", "TLSQ-008", "TLSQ-010", "TLSQ-012", "TLSQ-013"):
            self.assertIn(expected, ids)

    def test_120_nginx_conf_parser_passes_hardened_hybrid_config(self) -> None:
        nginx_conf = """
        ssl_protocols TLSv1.3;
        ssl_ecdh_curve X25519MLKEM768:SecP256r1MLKEM768:X25519;
        ssl_ciphers TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256;
        proxy_ssl_verify on;
        ssl_stapling on;
        add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;
        log_format pqc '$remote_addr $ssl_protocol $ssl_curve';
        """
        prof = p2.parse_nginx_or_openssl_conf(nginx_conf, "hardened.conf")
        self.assertEqual(p2.audit_tls_profile(prof, "hardened.conf"), [])

    def test_121_tls_endpoints_array_wrapper_supported(self) -> None:
        wrapper = {"endpoints": [_hardened_tls(name="ep1"), _hardened_tls(name="ep2", upstreamTlsVerify=False)]}
        ids = _rule_ids(p2.audit_tls_profile(wrapper))
        self.assertEqual(ids, {"TLSQ-012"})


class Test03PillarIIIMoscaAndHndlRules(unittest.TestCase):
    """Mosca Inequality math tests + exhaustive tests for HNDL-001 through HNDL-015."""

    def test_122_mosca_breach_critical_immediate(self) -> None:
        m = p3.calculate_mosca_risk(x_shelf_life_years=15, y_migration_years=4, z_crqc_horizon_years=10)
        self.assertTrue(m.breached)
        self.assertEqual(m.mosca_sum, 19.0)
        self.assertEqual(m.mosca_delta, 9.0)
        self.assertEqual(m.risk_tier, "CRITICAL_IMMEDIATE")
        self.assertEqual(m.urgency_score, 100)

    def test_123_mosca_breach_high_urgent(self) -> None:
        m = p3.calculate_mosca_risk(8, 4, 10)
        self.assertTrue(m.breached)
        self.assertEqual(m.mosca_delta, 2.0)
        self.assertEqual(m.risk_tier, "HIGH_URGENT")
        self.assertGreater(m.urgency_score, 65)

    def test_124_mosca_boundary_exact_equality_not_breached(self) -> None:
        m = p3.calculate_mosca_risk(7, 3, 10)
        self.assertFalse(m.breached)
        self.assertEqual(m.mosca_delta, 0.0)
        self.assertEqual(m.risk_tier, "ELEVATED_WATCH")
        self.assertEqual(m.urgency_score, 65)

    def test_125_mosca_controlled_short_lived(self) -> None:
        m = p3.calculate_mosca_risk(1, 2, 10)
        self.assertFalse(m.breached)
        self.assertEqual(m.mosca_delta, -7.0)
        self.assertEqual(m.risk_tier, "CONTROLLED")
        self.assertLess(m.urgency_score, 30)

    def test_126_mosca_clamps_negative_inputs_safely(self) -> None:
        m = p3.calculate_mosca_risk(-5, -2, 0)
        self.assertEqual(m.x_shelf_life_years, 0.0)
        self.assertEqual(m.z_crqc_horizon_years, 0.5)
        self.assertFalse(m.breached)

    def test_127_hardened_hndl_profile_zero_findings(self) -> None:
        self.assertEqual(p3.audit_hndl_profile(_hardened_hndl()), [])

    def test_128_hndl001_detects_mosca_breach_without_pqc_transit(self) -> None:
        doc = _hardened_hndl(pqcTransitActive=False, mosca={"xShelfLifeYears": 10, "yMigrationYears": 3, "zCrqcHorizonYears": 10})
        self.assertIn("HNDL-001", _rule_ids(p3.audit_hndl_profile(doc)))

    def test_129_hndl001_passes_when_pqc_transit_active(self) -> None:
        doc = _hardened_hndl(pqcTransitActive=True, mosca={"xShelfLifeYears": 25, "yMigrationYears": 5, "zCrqcHorizonYears": 8})
        self.assertNotIn("HNDL-001", _rule_ids(p3.audit_hndl_profile(doc)))

    def test_130_hndl001_passes_when_mosca_not_breached(self) -> None:
        doc = _hardened_hndl(pqcTransitActive=False, dataClassification="ephemeral", mosca={"xShelfLifeYears": 1, "yMigrationYears": 2, "zCrqcHorizonYears": 10})
        self.assertNotIn("HNDL-001", _rule_ids(p3.audit_hndl_profile(doc)))

    def test_131_hndl002_detects_phi_healthcare_classical_transit(self) -> None:
        doc = _hardened_hndl(dataClassification="healthcare", pqcTransitActive=False)
        self.assertIn("HNDL-002", _rule_ids(p3.audit_hndl_profile(doc)))

    def test_132_hndl002_detects_long_retention_without_at_rest_pqc(self) -> None:
        doc = _hardened_hndl(dataClassification="general", mosca={"xShelfLifeYears": 15, "yMigrationYears": 1, "zCrqcHorizonYears": 20}, pqcAtRestReady=False)
        self.assertIn("HNDL-002", _rule_ids(p3.audit_hndl_profile(doc)))

    def test_133_hndl003_detects_mlkem512_for_enterprise(self) -> None:
        doc = _hardened_hndl(complianceTier="enterprise", nistPqc={"mlKemParameterSet": "ML-KEM-512"})
        self.assertIn("HNDL-003", _rule_ids(p3.audit_hndl_profile(doc)))

    def test_134_hndl003_detects_mlkem768_for_cnsa2_sovereign(self) -> None:
        doc = _hardened_hndl(complianceTier="cnsa-2.0", nistPqc={"mlKemParameterSet": "ML-KEM-768", "mlDsaParameterSet": "ML-DSA-87", "slhDsaParameterSet": "SLH-DSA-SHA2-256s"})
        self.assertIn("HNDL-003", _rule_ids(p3.audit_hndl_profile(doc)))

    def test_135_hndl003_detects_invalid_mlkem_string(self) -> None:
        doc = _hardened_hndl(nistPqc={"mlKemParameterSet": "ML-KEM-999"})
        self.assertIn("HNDL-003", _rule_ids(p3.audit_hndl_profile(doc)))

    def test_136_hndl003_passes_mlkem1024_for_cnsa2(self) -> None:
        doc = _hardened_hndl(complianceTier="cnsa-2.0", nistPqc={"mlKemParameterSet": "ML-KEM-1024", "mlDsaParameterSet": "ML-DSA-87", "slhDsaParameterSet": "SLH-DSA-SHA2-256s"})
        self.assertNotIn("HNDL-003", _rule_ids(p3.audit_hndl_profile(doc)))

    def test_137_hndl004_detects_mldsa44_in_enterprise(self) -> None:
        doc = _hardened_hndl(complianceTier="enterprise", nistPqc={"mlDsaParameterSet": "ML-DSA-44", "mlDsaHedged": True})
        self.assertIn("HNDL-004", _rule_ids(p3.audit_hndl_profile(doc)))

    def test_138_hndl004_detects_mldsa65_in_cnsa2(self) -> None:
        doc = _hardened_hndl(complianceTier="cnsa-2.0", nistPqc={"mlKemParameterSet": "ML-KEM-1024", "mlDsaParameterSet": "ML-DSA-65"})
        self.assertIn("HNDL-004", _rule_ids(p3.audit_hndl_profile(doc)))

    def test_139_hndl004_detects_unhedged_signing(self) -> None:
        doc = _hardened_hndl(nistPqc={"mlDsaParameterSet": "ML-DSA-65", "mlDsaHedged": False})
        self.assertIn("HNDL-004", _rule_ids(p3.audit_hndl_profile(doc)))

    def test_140_hndl004_detects_oversized_context_string(self) -> None:
        doc = _hardened_hndl(nistPqc={"mlDsaParameterSet": "ML-DSA-65", "mlDsaHedged": True, "mlDsaContextBytes": 300})
        self.assertIn("HNDL-004", _rule_ids(p3.audit_hndl_profile(doc)))

    def test_141_hndl005_detects_invalid_slhdsa_name(self) -> None:
        doc = _hardened_hndl(nistPqc={"slhDsaParameterSet": "SPHINCS-128S"})
        self.assertIn("HNDL-005", _rule_ids(p3.audit_hndl_profile(doc)))

    def test_142_hndl005_detects_slhdsa128_under_cnsa2(self) -> None:
        doc = _hardened_hndl(complianceTier="cnsa-2.0", nistPqc={"mlKemParameterSet": "ML-KEM-1024", "mlDsaParameterSet": "ML-DSA-87", "slhDsaParameterSet": "SLH-DSA-SHA2-128s"})
        self.assertIn("HNDL-005", _rule_ids(p3.audit_hndl_profile(doc)))

    def test_143_hndl005_passes_slhdsa_shake_256f(self) -> None:
        doc = _hardened_hndl(complianceTier="cnsa-2.0", nistPqc={"mlKemParameterSet": "ML-KEM-1024", "mlDsaParameterSet": "ML-DSA-87", "slhDsaParameterSet": "SLH-DSA-SHAKE-256f"})
        self.assertNotIn("HNDL-005", _rule_ids(p3.audit_hndl_profile(doc)))

    def test_144_hndl006_detects_late_firmware_signing_year(self) -> None:
        doc = _hardened_hndl(cnsa2={"domain": "firmware_signing", "plannedExclusiveYear": 2034})
        self.assertIn("HNDL-006", _rule_ids(p3.audit_hndl_profile(doc)))

    def test_145_hndl006_detects_unset_planned_year(self) -> None:
        doc = _hardened_hndl(cnsa2={"domain": "networking", "plannedExclusiveYear": 0})
        self.assertIn("HNDL-006", _rule_ids(p3.audit_hndl_profile(doc)))

    def test_146_hndl006_passes_2030_networking_deadline(self) -> None:
        doc = _hardened_hndl(cnsa2={"domain": "networking", "plannedExclusiveYear": 2030})
        self.assertNotIn("HNDL-006", _rule_ids(p3.audit_hndl_profile(doc)))

    def test_147_hndl007_detects_sub256_drbg(self) -> None:
        doc = _hardened_hndl(entropy={"drbgSecurityBits": 128, "fips140_3Validated": True, "source": "ctr-drbg"})
        self.assertIn("HNDL-007", _rule_ids(p3.audit_hndl_profile(doc)))

    def test_148_hndl007_detects_non_fips_or_insecure_prng(self) -> None:
        doc = _hardened_hndl(entropy={"drbgSecurityBits": 256, "fips140_3Validated": False, "source": "math.random"})
        self.assertIn("HNDL-007", _rule_ids(p3.audit_hndl_profile(doc)))

    def test_149_hndl008_detects_hsm_not_pqc_ready(self) -> None:
        doc = _hardened_hndl(hsmKms={"pqcFirmwareReady": False, "fips140Level": 3})
        self.assertIn("HNDL-008", _rule_ids(p3.audit_hndl_profile(doc)))

    def test_150_hndl008_detects_hsm_fips_level_1(self) -> None:
        doc = _hardened_hndl(hsmKms={"pqcFirmwareReady": True, "fips140Level": 1})
        self.assertIn("HNDL-008", _rule_ids(p3.audit_hndl_profile(doc)))

    def test_151_hndl009_detects_aes128_dek(self) -> None:
        doc = _hardened_hndl(envelopeEncryption={"dekAlgorithm": "AES-128-GCM", "kekWrapAlgorithm": "AES-256-KW"})
        self.assertIn("HNDL-009", _rule_ids(p3.audit_hndl_profile(doc)))

    def test_152_hndl009_detects_rsa_kek_wrap(self) -> None:
        doc = _hardened_hndl(envelopeEncryption={"dekAlgorithm": "AES-256-GCM", "kekWrapAlgorithm": "RSA-OAEP-2048"})
        self.assertIn("HNDL-009", _rule_ids(p3.audit_hndl_profile(doc)))

    def test_153_hndl010_detects_classical_ssh_kex(self) -> None:
        doc = _hardened_hndl(sshKexAlgorithms=["curve25519-sha256", "diffie-hellman-group14-sha256"])
        self.assertIn("HNDL-010", _rule_ids(p3.audit_hndl_profile(doc)))

    def test_154_hndl010_passes_sntrup761_ssh_kex(self) -> None:
        doc = _hardened_hndl(sshKexAlgorithms=["sntrup761x25519-sha512@openssh.com", "curve25519-sha256"])
        self.assertNotIn("HNDL-010", _rule_ids(p3.audit_hndl_profile(doc)))

    def test_155_hndl011_detects_classical_only_code_signing(self) -> None:
        doc = _hardened_hndl(codeSigning={"algorithms": ["RSA-3072-PSS", "ECDSA-P384"]})
        self.assertIn("HNDL-011", _rule_ids(p3.audit_hndl_profile(doc)))

    def test_156_hndl011_passes_lms_xmss_code_signing(self) -> None:
        doc = _hardened_hndl(codeSigning={"algorithms": ["LMS-SHA256-M32-H15"]})
        self.assertNotIn("HNDL-011", _rule_ids(p3.audit_hndl_profile(doc)))

    def test_157_hndl012_detects_long_jwt_ttl(self) -> None:
        doc = _hardened_hndl(jwtPolicy={"accessTokenTtlMinutes": 1440, "kidRotationEnabled": True, "allowedAlgorithms": ["ES384"]})
        self.assertIn("HNDL-012", _rule_ids(p3.audit_hndl_profile(doc)))

    def test_158_hndl012_detects_jwt_alg_none_or_no_kid_rotation(self) -> None:
        doc = _hardened_hndl(jwtPolicy={"accessTokenTtlMinutes": 15, "kidRotationEnabled": False, "allowedAlgorithms": ["none"]})
        self.assertIn("HNDL-012", _rule_ids(p3.audit_hndl_profile(doc)))

    def test_159_hndl013_detects_unprotected_mesh_and_vpn(self) -> None:
        doc = _hardened_hndl(meshVpnTransit={"hybridMtlsEnabled": False, "ikev2Rfc9370OrRosenpass": False})
        self.assertIn("HNDL-013", _rule_ids(p3.audit_hndl_profile(doc)))

    def test_160_hndl013_passes_when_ikev2_rfc9370_enabled(self) -> None:
        doc = _hardened_hndl(meshVpnTransit={"hybridMtlsEnabled": False, "ikev2Rfc9370OrRosenpass": True})
        self.assertNotIn("HNDL-013", _rule_ids(p3.audit_hndl_profile(doc)))

    def test_161_hndl014_detects_hardcoded_algorithms(self) -> None:
        doc = _hardened_hndl(cryptoAgility={"hardcodedAlgorithms": True, "featureFlagCutover": True, "rollbackTested": True})
        self.assertIn("HNDL-014", _rule_ids(p3.audit_hndl_profile(doc)))

    def test_162_hndl014_detects_untested_rollback(self) -> None:
        doc = _hardened_hndl(cryptoAgility={"hardcodedAlgorithms": False, "featureFlagCutover": True, "rollbackTested": False})
        self.assertIn("HNDL-014", _rule_ids(p3.audit_hndl_profile(doc)))

    def test_163_hndl015_detects_stale_cbom_over_30_days(self) -> None:
        doc = _hardened_hndl(cbomAgeDays=45, ciCdPqcGateEnabled=True)
        self.assertIn("HNDL-015", _rule_ids(p3.audit_hndl_profile(doc)))

    def test_164_hndl015_detects_disabled_cicd_gate(self) -> None:
        doc = _hardened_hndl(cbomAgeDays=1, ciCdPqcGateEnabled=False)
        self.assertIn("HNDL-015", _rule_ids(p3.audit_hndl_profile(doc)))

    def test_165_hndl_workloads_wrapper_supported(self) -> None:
        wrapper = {"workloads": [_hardened_hndl(name="w1"), _hardened_hndl(name="w2", cbomAgeDays=90)]}
        self.assertEqual(_rule_ids(p3.audit_hndl_profile(wrapper)), {"HNDL-015"})


class Test04PillarIVKillChainsSarifCbomAndCli(unittest.TestCase):
    """Cross-plane kill-chains PQC-KC01..06, CBOM 1.6 synthesis, SARIF 2.1.0, and CLI Gate tests."""

    @staticmethod
    def _dummy_findings(rule_ids: List[str]) -> List[p1.AuditFinding]:
        catalog = p4.get_all_rule_definitions()
        out: List[p1.AuditFinding] = []
        for rid in rule_ids:
            spec = catalog[rid]
            out.append(
                p1.AuditFinding(
                    rule_id=rid,
                    pillar="TEST",
                    severity=spec["severity"],
                    title=spec["title"],
                    message=f"trigger {rid}",
                    resource="res",
                    file_path="test.json",
                    line=1,
                    cwe=spec["cwe"],
                    frameworks=tuple(spec["frameworks"]),
                    remediation=spec["remediation"],
                )
            )
        return out

    def test_166_kc01_fires_on_active_hndl_triad(self) -> None:
        chains = p4.correlate_hndl_kill_chains(self._dummy_findings(["CBOM-001", "TLSQ-002", "HNDL-001"]))
        self.assertEqual([c.chain_id for c in chains], ["PQC-KC01"])

    def test_167_kc01_does_not_fire_with_only_two_clauses(self) -> None:
        chains = p4.correlate_hndl_kill_chains(self._dummy_findings(["CBOM-001", "TLSQ-002"]))
        self.assertEqual(chains, [])

    def test_168_kc01_fires_on_alternate_clause_members(self) -> None:
        chains = p4.correlate_hndl_kill_chains(self._dummy_findings(["CBOM-012", "TLSQ-001", "HNDL-002"]))
        self.assertIn("PQC-KC01", [c.chain_id for c in chains])

    def test_169_kc02_fires_on_downgrade_stripping_chain(self) -> None:
        chains = p4.correlate_hndl_kill_chains(self._dummy_findings(["TLSQ-005", "TLSQ-015", "CBOM-008"]))
        self.assertEqual([c.chain_id for c in chains], ["PQC-KC02"])

    def test_170_kc02_fires_on_draft_group_mtu_and_agility(self) -> None:
        chains = p4.correlate_hndl_kill_chains(self._dummy_findings(["TLSQ-003", "TLSQ-006", "HNDL-014"]))
        self.assertEqual([c.chain_id for c in chains], ["PQC-KC02"])

    def test_171_kc02_negative_missing_third_clause(self) -> None:
        chains = p4.correlate_hndl_kill_chains(self._dummy_findings(["TLSQ-003", "TLSQ-015"]))
        self.assertEqual(chains, [])

    def test_172_kc03_fires_on_upstream_plaintext_and_kek_chain(self) -> None:
        chains = p4.correlate_hndl_kill_chains(self._dummy_findings(["TLSQ-012", "CBOM-010", "HNDL-009"]))
        self.assertEqual([c.chain_id for c in chains], ["PQC-KC03"])

    def test_173_kc03_fires_on_stek_and_mesh_chain(self) -> None:
        chains = p4.correlate_hndl_kill_chains(self._dummy_findings(["TLSQ-013", "CBOM-004", "HNDL-013"]))
        self.assertEqual([c.chain_id for c in chains], ["PQC-KC03"])

    def test_174_kc03_negative_missing_clause(self) -> None:
        chains = p4.correlate_hndl_kill_chains(self._dummy_findings(["TLSQ-012", "HNDL-009"]))
        self.assertEqual(chains, [])

    def test_175_kc04_fires_on_supply_chain_root_forgery(self) -> None:
        chains = p4.correlate_hndl_kill_chains(self._dummy_findings(["TLSQ-007", "HNDL-011", "HNDL-006"]))
        self.assertEqual([c.chain_id for c in chains], ["PQC-KC04"])

    def test_176_kc04_fires_on_ocsp_slhdsa_and_key_lifecycle(self) -> None:
        chains = p4.correlate_hndl_kill_chains(self._dummy_findings(["TLSQ-010", "HNDL-005", "CBOM-009"]))
        self.assertEqual([c.chain_id for c in chains], ["PQC-KC04"])

    def test_177_kc04_negative_missing_clause(self) -> None:
        chains = p4.correlate_hndl_kill_chains(self._dummy_findings(["TLSQ-007", "HNDL-011"]))
        self.assertEqual(chains, [])

    def test_178_kc05_fires_on_hsm_entropy_compromise(self) -> None:
        chains = p4.correlate_hndl_kill_chains(self._dummy_findings(["CBOM-014", "HNDL-007", "HNDL-003"]))
        self.assertEqual([c.chain_id for c in chains], ["PQC-KC05"])

    def test_179_kc05_fires_on_env_telemetry_hsm_oid(self) -> None:
        chains = p4.correlate_hndl_kill_chains(self._dummy_findings(["CBOM-015", "HNDL-008", "CBOM-006"]))
        self.assertEqual([c.chain_id for c in chains], ["PQC-KC05"])

    def test_180_kc05_negative_missing_clause(self) -> None:
        chains = p4.correlate_hndl_kill_chains(self._dummy_findings(["CBOM-014", "HNDL-008"]))
        self.assertEqual(chains, [])

    def test_181_kc06_fires_on_shadow_crypto_and_ssh_exposure(self) -> None:
        chains = p4.correlate_hndl_kill_chains(self._dummy_findings(["CBOM-007", "HNDL-010", "HNDL-015"]))
        self.assertEqual([c.chain_id for c in chains], ["PQC-KC06"])

    def test_182_kc06_fires_on_orphan_jwt_outdated_runtime(self) -> None:
        chains = p4.correlate_hndl_kill_chains(self._dummy_findings(["CBOM-013", "HNDL-012", "TLSQ-014"]))
        self.assertEqual([c.chain_id for c in chains], ["PQC-KC06"])

    def test_183_kc06_negative_missing_clause(self) -> None:
        chains = p4.correlate_hndl_kill_chains(self._dummy_findings(["CBOM-007", "HNDL-010"]))
        self.assertEqual(chains, [])

    def test_184_all_six_kill_chains_simultaneously(self) -> None:
        all_45 = [f"CBOM-{i:03d}" for i in range(1, 16)] + [f"TLSQ-{i:03d}" for i in range(1, 16)] + [f"HNDL-{i:03d}" for i in range(1, 16)]
        chains = p4.correlate_hndl_kill_chains(self._dummy_findings(all_45))
        self.assertEqual(len(chains), 6)

    def test_185_synthesized_cyclonedx_16_cbom_passes_pillar1_with_zero_findings(self) -> None:
        cbom = p4.synthesize_cyclonedx_16_cbom(
            "payments-api",
            [
                {"name": "ML-KEM-768", "primitive": "kem", "nistQuantumSecurityLevel": 3},
                {"name": "ML-DSA-65", "primitive": "signature", "oid": p1.STANDARD_PQC_OIDS["ML-DSA-65"], "nistQuantumSecurityLevel": 3},
                {"name": "SLH-DSA-SHA2-256s", "primitive": "signature", "oid": p1.STANDARD_PQC_OIDS["SLH-DSA-SHA2-256s"], "nistQuantumSecurityLevel": 5},
            ],
        )
        self.assertEqual(cbom["bomFormat"], "CycloneDX")
        self.assertEqual(cbom["specVersion"], "1.6")
        self.assertTrue(cbom["serialNumber"].startswith("urn:uuid:"))
        self.assertEqual(p1.audit_cbom_document(cbom), [])

    def test_186_sarif_210_schema_and_51_rules_present(self) -> None:
        fs = self._dummy_findings(["CBOM-001", "TLSQ-002", "HNDL-001"])
        kcs = p4.correlate_hndl_kill_chains(fs)
        sarif = p4.build_sarif_210_report(fs, kcs, "/repo")
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["$schema"], p4.SARIF_SCHEMA_URI)
        run = sarif["runs"][0]
        self.assertEqual(len(run["tool"]["driver"]["rules"]), 51)
        self.assertEqual(len(run["results"]), 4)
        self.assertIn("LS-128", run["tool"]["driver"]["name"])
        self.assertIn("tool_278", run["tool"]["driver"]["name"])

    def test_187_sarif_severity_level_mapping(self) -> None:
        self.assertEqual(p4._sarif_level("CRITICAL"), "error")
        self.assertEqual(p4._sarif_level("HIGH"), "error")
        self.assertEqual(p4._sarif_level("MEDIUM"), "warning")
        self.assertEqual(p4._sarif_level("LOW"), "note")

    def test_188_compliance_summary_pass_on_empty(self) -> None:
        summary = p4.build_compliance_summary([], [])
        self.assertEqual(len(summary), 6)
        for fw_data in summary.values():
            self.assertEqual(fw_data["status"], "PASS")
            self.assertEqual(fw_data["finding_count"], 0)

    def test_189_compliance_summary_fail_on_breach(self) -> None:
        fs = self._dummy_findings(["CBOM-001", "TLSQ-002", "HNDL-001"])
        kcs = p4.correlate_hndl_kill_chains(fs)
        summary = p4.build_compliance_summary(fs, kcs)
        self.assertEqual(summary["NSA_CNSA_2_0"]["status"], "FAIL")
        self.assertIn("PQC-KC01", summary["NSA_CNSA_2_0"]["rule_ids"])

    def test_190_gate_decision_pass_when_clean(self) -> None:
        self.assertEqual(p4.evaluate_gate_decision([], [], fail_on="HIGH"), ("PASSED", 0))

    def test_191_gate_decision_pass_when_medium_below_high(self) -> None:
        fs = self._dummy_findings(["CBOM-015"])
        self.assertEqual(p4.evaluate_gate_decision(fs, [], fail_on="HIGH"), ("PASSED", 0))

    def test_192_gate_decision_block_when_medium_meets_medium(self) -> None:
        fs = self._dummy_findings(["CBOM-015"])
        self.assertEqual(p4.evaluate_gate_decision(fs, [], fail_on="MEDIUM"), ("BLOCKED", 2))

    def test_193_gate_decision_block_on_active_kill_chain_even_if_fail_on_critical(self) -> None:
        fs = self._dummy_findings(["CBOM-013", "HNDL-012", "TLSQ-014"])
        kcs = p4.correlate_hndl_kill_chains(fs)  # PQC-KC06 (HIGH)
        self.assertEqual(p4.evaluate_gate_decision(fs, kcs, fail_on="CRITICAL", allow_kill_chains=False), ("BLOCKED", 2))
        self.assertEqual(p4.evaluate_gate_decision(fs, kcs, fail_on="CRITICAL", allow_kill_chains=True), ("PASSED", 0))

    def test_194_cli_unified_gate_passes_on_hardened_directory(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "cbom.json").write_text(json.dumps(_compliant_cbom([_algo_comp("ML-KEM-768")])), encoding="utf-8")
            (d / "tls.json").write_text(json.dumps(_hardened_tls()), encoding="utf-8")
            (d / "hndl.json").write_text(json.dumps(_hardened_hndl()), encoding="utf-8")
            sarif_p = d / "out.sarif"
            json_p = d / "out.json"
            cbom_p = d / "synth.json"
            rc = p4.main(["--target", str(d), "--sarif", str(sarif_p), "--json", str(json_p), "--cbom-out", str(cbom_p), "--quiet"])
            self.assertEqual(rc, 0)
            self.assertTrue(sarif_p.exists() and json_p.exists() and cbom_p.exists())
            rep = json.loads(json_p.read_text(encoding="utf-8"))
            self.assertEqual(rep["gate_decision"], "PASSED")
            self.assertEqual(rep["finding_count"], 0)
            synth = json.loads(cbom_p.read_text(encoding="utf-8"))
            self.assertEqual(p1.audit_cbom_document(synth), [])

    def test_195_cli_unified_gate_blocks_on_vulnerable_directory_with_kc01(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "cbom.json").write_text(json.dumps(_compliant_cbom([_algo_comp("RSA-2048", oid="1.2.840.113549.1.1.1", primitive="pke", q_level=0)])), encoding="utf-8")
            (d / "tls.json").write_text(json.dumps(_hardened_tls(supportedGroups=["X25519"])), encoding="utf-8")
            (d / "hndl.json").write_text(json.dumps(_hardened_hndl(pqcTransitActive=False)), encoding="utf-8")
            json_p = d / "gate.json"
            sarif_p = d / "gate.sarif"
            rc = p4.main(["--target", str(d), "--json", str(json_p), "--sarif", str(sarif_p), "--quiet"])
            self.assertEqual(rc, 2)
            rep = json.loads(json_p.read_text(encoding="utf-8"))
            self.assertEqual(rep["gate_decision"], "BLOCKED")
            self.assertIn("PQC-KC01", [k["chain_id"] for k in rep["kill_chains"]])
            sarif = json.loads(sarif_p.read_text(encoding="utf-8"))
            self.assertTrue(any(r["ruleId"] == "PQC-KC01" for r in sarif["runs"][0]["results"]))

    def test_196_cli_unified_gate_blocks_on_missing_target(self) -> None:
        self.assertEqual(p4.main(["--target", "/nonexistent/path/book217", "--quiet"]), 2)

    def test_197_cli_pillar1_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ok_f = Path(td) / "ok.json"
            bad_f = Path(td) / "bad.json"
            out_f = Path(td) / "rep.json"
            ok_f.write_text(json.dumps(_compliant_cbom([_algo_comp("ML-KEM-768")])), encoding="utf-8")
            bad_f.write_text(json.dumps(_compliant_cbom([_algo_comp("MD5", oid="1.2.840.113549.2.5", primitive="hash", q_level=0)])), encoding="utf-8")
            self.assertEqual(p1.main(["--target", str(ok_f), "--json", str(out_f)]), 0)
            self.assertEqual(p1.main(["--target", str(bad_f), "--json", str(out_f)]), 2)
            self.assertEqual(p1.main(["--target", str(Path(td) / "missing.json")]), 2)

    def test_198_cli_pillar2_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ok_f = Path(td) / "ok.json"
            bad_f = Path(td) / "bad.json"
            out_f = Path(td) / "rep.json"
            ok_f.write_text(json.dumps(_hardened_tls()), encoding="utf-8")
            bad_f.write_text(json.dumps(_hardened_tls(upstreamTlsVerify=False)), encoding="utf-8")
            self.assertEqual(p2.main(["--target", str(ok_f), "--json", str(out_f)]), 0)
            self.assertEqual(p2.main(["--target", str(bad_f), "--json", str(out_f)]), 2)
            self.assertEqual(p2.main(["--target", str(Path(td) / "missing.json")]), 2)

    def test_199_cli_pillar3_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ok_f = Path(td) / "ok.json"
            bad_f = Path(td) / "bad.json"
            out_f = Path(td) / "rep.json"
            ok_f.write_text(json.dumps(_hardened_hndl()), encoding="utf-8")
            bad_f.write_text(json.dumps(_hardened_hndl(entropy={"drbgSecurityBits": 64, "fips140_3Validated": False, "source": "lcg"})), encoding="utf-8")
            self.assertEqual(p3.main(["--target", str(ok_f), "--json", str(out_f)]), 0)
            self.assertEqual(p3.main(["--target", str(bad_f), "--json", str(out_f)]), 2)
            self.assertEqual(p3.main(["--target", str(Path(td) / "missing.json")]), 2)


class Test05EdgeCasesAndRegressionMatrix(unittest.TestCase):
    """Additional 25 targeted regression & boundary tests bringing total suite to 224 tests."""

    def test_200_cbom_yaml_file_disk_scan(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "inv.yaml"
            f.write_text("bomFormat: CycloneDX\nspecVersion: 1.4\ncomponents:\n  - name: MD5\n", encoding="utf-8")
            ids = _rule_ids(p1.audit_cbom_target(Path(td)))
            self.assertIn("CBOM-007", ids)

    def test_201_tls_conf_file_disk_scan(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "edge.conf"
            f.write_text("ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519;\n", encoding="utf-8")
            ids = _rule_ids(p2.audit_tls_target(Path(td)))
            self.assertIn("TLSQ-002", ids)

    def test_202_hndl_yaml_file_disk_scan(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "wl.yaml"
            f.write_text("kind: HNDLProfile\nname: svc-a\ncbomAgeDays: 60\nciCdPqcGateEnabled: false\n", encoding="utf-8")
            ids = _rule_ids(p3.audit_hndl_target(Path(td)))
            self.assertIn("HNDL-015", ids)

    def test_203_cbom_properties_dict_format_supported(self) -> None:
        comp = _algo_comp("RSA-3072", oid="1.2.840.113549.1.1.11", primitive="signature", q_level=0)
        comp["properties"] = {"pqcTransitionTarget": "ML-DSA-65", "hndlClassification": "high", "dataRetentionYears": 10}
        doc = _compliant_cbom([comp])
        self.assertNotIn("CBOM-001", _rule_ids(p1.audit_cbom_document(doc)))

    def test_204_cbom_blowfish_triggers_cbom003(self) -> None:
        doc = _compliant_cbom([_algo_comp("Blowfish-CBC", oid="1.3.6.1.4.1.3029.1.2", primitive="block-cipher", q_level=0)])
        self.assertIn("CBOM-003", _rule_ids(p1.audit_cbom_document(doc)))

    def test_205_cbom_des_exact_name_triggers_cbom003(self) -> None:
        doc = _compliant_cbom([_algo_comp("DES", oid="1.3.14.3.2.7", primitive="block-cipher", q_level=0)])
        self.assertIn("CBOM-003", _rule_ids(p1.audit_cbom_document(doc)))

    def test_206_cbom_dh2048_triggers_cbom002(self) -> None:
        doc = _compliant_cbom([_algo_comp("DH-2048", oid="1.2.840.113549.1.3.1", primitive="key-agree", q_level=0)])
        self.assertIn("CBOM-002", _rule_ids(p1.audit_cbom_document(doc)))

    def test_207_cbom_sha3_224_triggers_cbom005(self) -> None:
        doc = _compliant_cbom([_algo_comp("SHA3-224", oid="2.16.840.1.101.3.4.2.7", primitive="hash", q_level=0)])
        self.assertIn("CBOM-005", _rule_ids(p1.audit_cbom_document(doc)))

    def test_208_cbom_component_level_cnsa_flag_triggers_cbom005(self) -> None:
        doc = _compliant_cbom([_algo_comp("SHA-256", oid="2.16.840.1.101.3.4.2.1", primitive="hash", q_level=1, extra_props=[{"name": "cnsa2Required", "value": "true"}])])
        self.assertIn("CBOM-005", _rule_ids(p1.audit_cbom_document(doc)))

    def test_209_cbom_missing_creation_date_triggers_cbom009(self) -> None:
        doc = _compliant_cbom([_key_comp(creation=None)])
        self.assertIn("CBOM-009", _rule_ids(p1.audit_cbom_document(doc)))

    def test_210_cbom_git_repo_storage_triggers_cbom010(self) -> None:
        doc = _compliant_cbom([_key_comp(storage="git-repo")])
        self.assertIn("CBOM-010", _rule_ids(p1.audit_cbom_document(doc)))

    def test_211_tls_secp384r1mlkem1024_accepted(self) -> None:
        self.assertNotIn("TLSQ-002", _rule_ids(p2.audit_tls_profile(_hardened_tls(supportedGroups=["SecP384r1MLKEM1024", "secp384r1"]))))

    def test_212_tls_0xfe31_draft_detected(self) -> None:
        self.assertIn("TLSQ-003", _rule_ids(p2.audit_tls_profile(_hardened_tls(supportedGroups=["X25519MLKEM768", "0xFE31"]))))

    def test_213_tls_null_cipher_detected(self) -> None:
        self.assertIn("TLSQ-004", _rule_ids(p2.audit_tls_profile(_hardened_tls(cipherSuites=["TLS_NULL_WITH_NULL_NULL", "TLS_AES_256_GCM_SHA384"]))))

    def test_214_tls_boringssl_2023_detected_as_outdated(self) -> None:
        self.assertIn("TLSQ-014", _rule_ids(p2.audit_tls_profile(_hardened_tls(cryptoRuntime={"engine": "boringssl", "version": "2023.08"}))))

    def test_215_tls_boringssl_2025_passes(self) -> None:
        self.assertNotIn("TLSQ-014", _rule_ids(p2.audit_tls_profile(_hardened_tls(cryptoRuntime={"engine": "boringssl", "version": "2025.01"}))))

    def test_216_tls_admin_exposure_requires_mtls(self) -> None:
        self.assertIn("TLSQ-009", _rule_ids(p2.audit_tls_profile(_hardened_tls(exposure="admin", mtlsMode=""))))

    def test_217_tls_prefer_server_false_skips_hrr_order_penalty(self) -> None:
        self.assertNotIn("TLSQ-005", _rule_ids(p2.audit_tls_profile(_hardened_tls(supportedGroups=["X25519", "X25519MLKEM768"], preferServerGroups=False))))

    def test_218_hndl_defense_tier_requires_mlkem1024(self) -> None:
        doc = _hardened_hndl(complianceTier="defense", nistPqc={"mlKemParameterSet": "ML-KEM-768", "mlDsaParameterSet": "ML-DSA-87", "slhDsaParameterSet": "SLH-DSA-SHA2-256s"})
        self.assertIn("HNDL-003", _rule_ids(p3.audit_hndl_profile(doc)))

    def test_219_hndl_mldsa_context_exactly_255_bytes_passes(self) -> None:
        doc = _hardened_hndl(nistPqc={"mlDsaParameterSet": "ML-DSA-65", "mlDsaHedged": True, "mlDsaContextBytes": 255})
        self.assertNotIn("HNDL-004", _rule_ids(p3.audit_hndl_profile(doc)))

    def test_220_hndl_ssh_string_format_supported(self) -> None:
        doc = _hardened_hndl(sshKexAlgorithms="mlkem768x25519-sha256,curve25519-sha256")
        self.assertNotIn("HNDL-010", _rule_ids(p3.audit_hndl_profile(doc)))

    def test_221_hndl_code_signing_string_format_supported(self) -> None:
        doc = _hardened_hndl(codeSigning={"algorithms": "ML-DSA-87"})
        self.assertNotIn("HNDL-011", _rule_ids(p3.audit_hndl_profile(doc)))

    def test_222_hndl_feature_flag_false_triggers_hndl014(self) -> None:
        doc = _hardened_hndl(cryptoAgility={"hardcodedAlgorithms": False, "featureFlagCutover": False, "rollbackTested": True})
        self.assertIn("HNDL-014", _rule_ids(p3.audit_hndl_profile(doc)))

    def test_223_unified_report_contains_ecosystem_identifiers(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "ok.json").write_text(json.dumps(_hardened_tls()), encoding="utf-8")
            rep = p4.run_unified_audit(Path(td))
            self.assertIn("LS-128 ($129)", rep["ecosystem"])
            self.assertIn("LS-115 ($799)", rep["ecosystem"])
            self.assertIn("tool_278", rep["ecosystem"])

    def test_224_malformed_json_file_in_directory_skipped_gracefully(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "broken.json").write_text("{not valid json", encoding="utf-8")
            (Path(td) / "ok.json").write_text(json.dumps(_hardened_tls()), encoding="utf-8")
            rep = p4.run_unified_audit(Path(td))
            self.assertEqual(rep["finding_count"], 0)


if __name__ == "__main__":
    unittest.main()
