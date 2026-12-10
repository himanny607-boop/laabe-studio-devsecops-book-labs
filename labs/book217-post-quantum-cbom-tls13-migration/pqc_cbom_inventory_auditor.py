#!/usr/bin/env python3
"""
Pillar I: Automated CycloneDX 1.6 CBOM & Cryptographic Asset Inventory Auditor
==============================================================================
Zero-dependency Python 3.11+ static security auditor for Book217_EN:
"Post-Quantum Cryptography, CBOM & TLS 1.3 Migration Engineering".

Implements 15 deterministic rules (CBOM-001 through CBOM-015) covering:
  - Quantum-vulnerable asymmetric algorithms (RSA, ECC, Ed25519, DH/DSA)
  - Broken classical ciphers/hashes (MD5, SHA-1, DES, 3DES, RC4, ECB)
  - Grover-weakened symmetric keys (<256-bit) & hash digests
  - CycloneDX 1.6 CBOM schema validity, OID normalization & dependency lineage
  - Draft vs. finalized NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA)
  - Key lifecycle rotation, HSM/KMS protection, KDF strength & HNDL shelf-life tagging

Ecosystem alignment: LS-128 ($129) | LS-115 ($799) | tool_278
Execution contract: PYTHONDONTWRITEBYTECODE=1 python3 -B (PYC_COUNT = 0)
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

__version__ = "1.0.0"

SEVERITY_ORDER: Dict[str, int] = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}

# Canonical NIST FIPS 203/204/205 & Classical OIDs for validation
STANDARD_PQC_OIDS: Dict[str, str] = {
    "ML-KEM-512": "2.16.840.1.101.3.4.4.1",
    "ML-KEM-768": "2.16.840.1.101.3.4.4.2",
    "ML-KEM-1024": "2.16.840.1.101.3.4.4.3",
    "ML-DSA-44": "2.16.840.1.101.3.4.3.17",
    "ML-DSA-65": "2.16.840.1.101.3.4.3.18",
    "ML-DSA-87": "2.16.840.1.101.3.4.3.19",
    "SLH-DSA-SHA2-128s": "2.16.840.1.101.3.4.3.20",
    "SLH-DSA-SHA2-128f": "2.16.840.1.101.3.4.3.21",
    "SLH-DSA-SHA2-192s": "2.16.840.1.101.3.4.3.22",
    "SLH-DSA-SHA2-192f": "2.16.840.1.101.3.4.3.23",
    "SLH-DSA-SHA2-256s": "2.16.840.1.101.3.4.3.24",
    "SLH-DSA-SHA2-256f": "2.16.840.1.101.3.4.3.25",
    "SLH-DSA-SHAKE-128s": "2.16.840.1.101.3.4.3.26",
    "SLH-DSA-SHAKE-128f": "2.16.840.1.101.3.4.3.27",
    "SLH-DSA-SHAKE-192s": "2.16.840.1.101.3.4.3.28",
    "SLH-DSA-SHAKE-192f": "2.16.840.1.101.3.4.3.29",
    "SLH-DSA-SHAKE-256s": "2.16.840.1.101.3.4.3.30",
    "SLH-DSA-SHAKE-256f": "2.16.840.1.101.3.4.3.31",
}

OID_PATTERN = re.compile(r"^[0-2](\.[0-9]+){2,}$")

CBOM_RULE_CATALOG: Dict[str, Dict[str, Any]] = {
    "CBOM-001": {
        "title": "Quantum-Vulnerable RSA Algorithm Without PQC Transition Binding",
        "severity": "CRITICAL",
        "cwe": "CWE-327",
        "frameworks": ["NIST_FIPS_203_204_205", "NSA_CNSA_2_0", "CYCLONEDX_1_6_CBOM"],
        "remediation": "Upgrade RSA <3072 immediately and bind a NIST FIPS 203 (ML-KEM-768/1024) or FIPS 204 (ML-DSA-65/87) transition target in CBOM properties.",
    },
    "CBOM-002": {
        "title": "Quantum-Vulnerable ECC/FFDH Primitive Without Hybrid or PQC Roadmap",
        "severity": "HIGH",
        "cwe": "CWE-327",
        "frameworks": ["NIST_FIPS_203_204_205", "NSA_CNSA_2_0", "EU_DORA_NIS2_BSI"],
        "remediation": "Pair ECDHE/X25519 with ML-KEM (e.g. X25519MLKEM768) and map ECDSA/Ed25519 signatures to ML-DSA-65/87 or SLH-DSA.",
    },
    "CBOM-003": {
        "title": "Broken or Deprecated Classical Cryptographic Primitive Detected",
        "severity": "CRITICAL",
        "cwe": "CWE-327",
        "frameworks": ["ISO_27001_2022_A8_24", "NIST_SP_800_52_TLS13", "CYCLONEDX_1_6_CBOM"],
        "remediation": "Eliminate MD5, SHA-1, DES, 3DES, RC4, Blowfish, and ECB mode immediately; replace with AES-256-GCM and SHA-384/SHA3-384.",
    },
    "CBOM-004": {
        "title": "Grover-Weakened Symmetric Cipher Key Length (<256-bit)",
        "severity": "HIGH",
        "cwe": "CWE-326",
        "frameworks": ["NSA_CNSA_2_0", "NIST_FIPS_203_204_205", "ISO_27001_2022_A8_24"],
        "remediation": "Upgrade symmetric encryption to 256-bit keys (AES-256-GCM or ChaCha20-Poly1305) to maintain >=128-bit post-quantum security against Grover search.",
    },
    "CBOM-005": {
        "title": "Grover-Weakened or Under-Sized Cryptographic Hash Digest",
        "severity": "MEDIUM",
        "cwe": "CWE-328",
        "frameworks": ["NSA_CNSA_2_0", "NIST_FIPS_203_204_205", "EU_DORA_NIS2_BSI"],
        "remediation": "Replace SHA-224 and CNSA-regulated SHA-256 digests with SHA-384, SHA-512, SHA3-384, or SHAKE256.",
    },
    "CBOM-006": {
        "title": "Missing or Malformed cryptoProperties.oid in CycloneDX 1.6 CBOM",
        "severity": "HIGH",
        "cwe": "CWE-1059",
        "frameworks": ["CYCLONEDX_1_6_CBOM", "ISO_27001_2022_A8_24"],
        "remediation": "Populate canonical ASN.1 OID strings (e.g., 2.16.840.1.101.3.4.4.2 for ML-KEM-768) in cryptoProperties.oid for every cryptographic asset.",
    },
    "CBOM-007": {
        "title": "Invalid or Legacy CycloneDX CBOM Schema Metadata (Requires >= 1.6)",
        "severity": "HIGH",
        "cwe": "CWE-1059",
        "frameworks": ["CYCLONEDX_1_6_CBOM", "EU_DORA_NIS2_BSI"],
        "remediation": "Set bomFormat='CycloneDX', specVersion>='1.6', valid URN serialNumber, and ISO-8601 metadata.timestamp.",
    },
    "CBOM-008": {
        "title": "Unpinned or Pre-Standard Draft PQC Algorithm Variant Detected",
        "severity": "HIGH",
        "cwe": "CWE-327",
        "frameworks": ["NIST_FIPS_203_204_205", "CYCLONEDX_1_6_CBOM"],
        "remediation": "Replace draft Kyber/Dilithium/SPHINCS+ identifiers with finalized NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), or FIPS 205 (SLH-DSA) parameter sets.",
    },
    "CBOM-009": {
        "title": "Missing or Excessive Key Lifecycle Rotation Metadata",
        "severity": "HIGH",
        "cwe": "CWE-324",
        "frameworks": ["ISO_27001_2022_A8_24", "CYCLONEDX_1_6_CBOM", "EU_DORA_NIS2_BSI"],
        "remediation": "Declare creationDate, expirationDate, and rotationIntervalDays (<=365d operational, <=90d session/wrapping) on all related-crypto-material assets.",
    },
    "CBOM-010": {
        "title": "Plaintext, Compromised, or Unprotected Key Material Storage",
        "severity": "CRITICAL",
        "cwe": "CWE-312",
        "frameworks": ["ISO_27001_2022_A8_24", "NSA_CNSA_2_0", "CYCLONEDX_1_6_CBOM"],
        "remediation": "Migrate cryptographic keys out of plaintext RAM/env/source into FIPS 140-3 Level 2/3 HSM or Cloud KMS and immediately revoke compromised keys.",
    },
    "CBOM-011": {
        "title": "Weak Password-Based KDF or Insufficient Work Factor",
        "severity": "MEDIUM",
        "cwe": "CWE-916",
        "frameworks": ["ISO_27001_2022_A8_24", "NIST_FIPS_203_204_205"],
        "remediation": "Enforce Argon2id (>=19 MiB memory, >=2 iterations), scrypt (N>=32768), bcrypt (cost>=12), or PBKDF2-HMAC-SHA256/512 (>=600,000 iterations).",
    },
    "CBOM-012": {
        "title": "Missing HNDL Data Shelf-Life or Confidentiality Classification Tag",
        "severity": "HIGH",
        "cwe": "CWE-693",
        "frameworks": ["CYCLONEDX_1_6_CBOM", "NSA_CNSA_2_0", "EU_DORA_NIS2_BSI"],
        "remediation": "Annotate cryptographic assets with hndlClassification and dataRetentionYears so Mosca inequality (x + y > z) risk scoring can prioritize remediation.",
    },
    "CBOM-013": {
        "title": "Orphaned Cryptographic Asset Missing CBOM Dependency Lineage",
        "severity": "MEDIUM",
        "cwe": "CWE-1059",
        "frameworks": ["CYCLONEDX_1_6_CBOM", "EU_DORA_NIS2_BSI"],
        "remediation": "Link every cryptographic-asset bom-ref in the CycloneDX dependencies graph to its consuming service, protocol, or library.",
    },
    "CBOM-014": {
        "title": "Undocumented or Classical-Only HSM/KMS Key-Wrapping Hierarchy",
        "severity": "HIGH",
        "cwe": "CWE-320",
        "frameworks": ["NSA_CNSA_2_0", "ISO_27001_2022_A8_24", "CYCLONEDX_1_6_CBOM"],
        "remediation": "Document wrappingKeyRef for all data encryption keys and migrate RSA-2048 KEK wrappers to AES-256-KW or hybrid ML-KEM-1024 envelope wrapping.",
    },
    "CBOM-015": {
        "title": "Missing Execution Environment or Implementation Platform Telemetry",
        "severity": "MEDIUM",
        "cwe": "CWE-1059",
        "frameworks": ["CYCLONEDX_1_6_CBOM", "NIST_FIPS_203_204_205"],
        "remediation": "Populate cryptoProperties.algorithmProperties.executionEnvironment and implementationPlatform to track side-channel patches (e.g., constant-time ML-KEM).",
    },
}


@dataclass(frozen=True)
class AuditFinding:
    """Normalized deterministic finding shared across all three PQC audit pillars."""

    rule_id: str
    pillar: str
    severity: str
    title: str
    message: str
    resource: str
    file_path: str
    line: int = 1
    cwe: str = ""
    frameworks: Tuple[str, ...] = field(default_factory=tuple)
    remediation: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        payload = asdict(self)
        payload["frameworks"] = list(self.frameworks)
        return payload


def _parse_scalar(raw: str) -> Any:
    """Parse lightweight YAML/JSON scalar values without third-party packages."""
    text = raw.strip()
    if not text:
        return ""
    if (text.startswith('"') and text.endswith('"')) or (
        text.startswith("'") and text.endswith("'")
    ):
        return text[1:-1]
    low = text.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if low in ("null", "none", "~"):
        return None
    if text.startswith("[") and text.endswith("]"):
        inner = text[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(part) for part in inner.split(",")]
    if re.fullmatch(r"-?\d+", text):
        try:
            return int(text)
        except ValueError:
            return text
    if re.fullmatch(r"-?\d+\.\d+", text):
        try:
            return float(text)
        except ValueError:
            return text
    return text


def parse_simple_yaml_or_json(content: str) -> List[Dict[str, Any]]:
    """
    Zero-dependency parser supporting JSON objects/arrays and clean indentation-based YAML
    (including multi-document `---` streams) used in DevSecOps configs.
    """
    stripped = content.strip()
    if not stripped:
        return []
    if stripped.startswith("{") or stripped.startswith("["):
        parsed = json.loads(stripped)
        if isinstance(parsed, list):
            return [item for item in parsed if isinstance(item, dict)]
        if isinstance(parsed, dict):
            return [parsed]
        return []

    documents: List[Dict[str, Any]] = []
    chunks = re.split(r"(?m)^---\s*$", content)
    for chunk in chunks:
        lines = [
            ln
            for ln in chunk.splitlines()
            if ln.strip() and not ln.lstrip().startswith("#")
        ]
        if not lines:
            continue
        root: Dict[str, Any] = {}
        stack: List[Tuple[int, Any]] = [(-1, root)]

        for idx, raw_line in enumerate(lines):
            indent = len(raw_line) - len(raw_line.lstrip(" "))
            text = raw_line.strip()
            # Strip inline comments outside quotes
            if " #" in text and not (text.startswith('"') or text.startswith("'")):
                text = text.split(" #", 1)[0].strip()

            while len(stack) > 1 and indent <= stack[-1][0]:
                stack.pop()
            parent = stack[-1][1]

            if text.startswith("- "):
                item_str = text[2:].strip()
                if not isinstance(parent, list):
                    continue
                if ":" in item_str and not item_str.startswith(("http://", "https://")):
                    k, v = item_str.split(":", 1)
                    obj: Dict[str, Any] = {}
                    val = v.strip()
                    if val:
                        obj[k.strip()] = _parse_scalar(val)
                    else:
                        obj[k.strip()] = {}
                    parent.append(obj)
                    stack.append((indent, obj))
                else:
                    parent.append(_parse_scalar(item_str))
                continue

            if ":" in text:
                key, rest = text.split(":", 1)
                key = key.strip().strip('"').strip("'")
                val_str = rest.strip()
                if not isinstance(parent, dict):
                    continue
                if val_str:
                    parent[key] = _parse_scalar(val_str)
                else:
                    # Peek next line to decide dict vs list
                    next_is_list = False
                    if idx + 1 < len(lines):
                        nxt = lines[idx + 1]
                        nxt_indent = len(nxt) - len(nxt.lstrip(" "))
                        if nxt_indent >= indent and nxt.lstrip().startswith("- "):
                            next_is_list = True
                    container: Any = [] if next_is_list else {}
                    parent[key] = container
                    stack.append((indent, container))
        if root:
            documents.append(root)
    return documents


def _extract_properties_map(component: Dict[str, Any]) -> Dict[str, Any]:
    """Convert CycloneDX properties list [{name, value}] into a flat lookup map."""
    props: Dict[str, Any] = {}
    raw_props = component.get("properties", [])
    if isinstance(raw_props, list):
        for entry in raw_props:
            if isinstance(entry, dict) and "name" in entry:
                props[str(entry["name"])] = entry.get("value")
    elif isinstance(raw_props, dict):
        props.update(raw_props)
    return props


def _parse_version_tuple(version_str: str) -> Tuple[int, ...]:
    parts = re.findall(r"\d+", str(version_str))
    return tuple(int(p) for p in parts) if parts else (0,)


def _extract_key_bits(name: str, algo_props: Dict[str, Any]) -> Optional[int]:
    for field_name in ("classicalSecurityLevel", "parameterSetIdentifier", "keySize", "keyBits"):
        val = algo_props.get(field_name)
        if isinstance(val, int) and val >= 64:
            if field_name == "classicalSecurityLevel":
                # Security level 128 corresponds to AES-128, 256 to AES-256
                return val
            return val
        if isinstance(val, str) and val.isdigit():
            return int(val)
    match = re.search(r"(\d{3,4})", name)
    if match:
        return int(match.group(1))
    return None


def _make_finding(
    rule_id: str,
    message: str,
    resource: str,
    file_path: str,
    metadata: Optional[Dict[str, Any]] = None,
) -> AuditFinding:
    spec = CBOM_RULE_CATALOG[rule_id]
    return AuditFinding(
        rule_id=rule_id,
        pillar="PILLAR_I_CBOM",
        severity=spec["severity"],
        title=spec["title"],
        message=message,
        resource=resource,
        file_path=file_path,
        line=1,
        cwe=spec["cwe"],
        frameworks=tuple(spec["frameworks"]),
        remediation=spec["remediation"],
        metadata=metadata or {},
    )


def audit_cbom_document(doc: Dict[str, Any], file_path: str = "<memory>") -> List[AuditFinding]:
    """Audit a single parsed CycloneDX 1.6 CBOM dictionary against CBOM-001..CBOM-015."""
    findings: List[AuditFinding] = []
    if not isinstance(doc, dict):
        return findings

    # Check if this document is a CBOM/BOM artifact
    is_cbom_like = (
        "bomFormat" in doc
        or "components" in doc
        or doc.get("artifactType") == "cbom"
        or "cryptoAssets" in doc
    )
    if not is_cbom_like:
        return findings

    # CBOM-007: CycloneDX 1.6 schema metadata validation
    bom_format = str(doc.get("bomFormat", ""))
    spec_version = str(doc.get("specVersion", "0.0"))
    serial_number = str(doc.get("serialNumber", ""))
    meta = doc.get("metadata", {}) if isinstance(doc.get("metadata"), dict) else {}
    timestamp = str(meta.get("timestamp", ""))

    schema_issues: List[str] = []
    if bom_format != "CycloneDX":
        schema_issues.append(f"bomFormat='{bom_format or 'MISSING'}' (expected 'CycloneDX')")
    if _parse_version_tuple(spec_version) < (1, 6):
        schema_issues.append(f"specVersion='{spec_version}' (< 1.6 lacks native CBOM cryptoProperties)")
    if not serial_number.startswith("urn:uuid:"):
        schema_issues.append("missing or non-UUID serialNumber")
    if not timestamp:
        schema_issues.append("missing metadata.timestamp")

    if schema_issues:
        findings.append(
            _make_finding(
                "CBOM-007",
                "CycloneDX 1.6 CBOM metadata non-compliant: " + "; ".join(schema_issues),
                resource="bom.metadata",
                file_path=file_path,
                metadata={"specVersion": spec_version, "bomFormat": bom_format},
            )
        )

    components = doc.get("components", [])
    if not isinstance(components, list):
        components = []

    # Build dependency graph membership map for CBOM-013
    dep_refs: set[str] = set()
    dependencies = doc.get("dependencies", [])
    if isinstance(dependencies, list):
        for dep in dependencies:
            if isinstance(dep, dict):
                ref = dep.get("ref")
                if ref:
                    dep_refs.add(str(ref))
                for child in dep.get("dependsOn", []) or []:
                    dep_refs.add(str(child))

    top_props = _extract_properties_map(doc)
    doc_cnsa_mode = str(top_props.get("complianceProfile", "")).upper() in (
        "CNSA-2.0",
        "CNSA_2_0",
        "SOVEREIGN",
        "CLASSIFIED",
    )

    for idx, comp in enumerate(components):
        if not isinstance(comp, dict):
            continue
        comp_type = str(comp.get("type", "")).lower()
        crypto_props = comp.get("cryptoProperties")
        if comp_type != "cryptographic-asset" and not isinstance(crypto_props, dict):
            continue

        crypto_props = crypto_props if isinstance(crypto_props, dict) else {}
        asset_type = str(crypto_props.get("assetType", "algorithm")).lower()
        name = str(comp.get("name", f"component-{idx}"))
        bom_ref = str(comp.get("bom-ref", name))
        name_upper = name.upper()
        props = _extract_properties_map(comp)
        algo_props = (
            crypto_props.get("algorithmProperties", {})
            if isinstance(crypto_props.get("algorithmProperties"), dict)
            else {}
        )
        mat_props = (
            crypto_props.get("relatedCryptoMaterialProperties", {})
            if isinstance(crypto_props.get("relatedCryptoMaterialProperties"), dict)
            else {}
        )
        primitive = str(algo_props.get("primitive", "")).lower()
        mode = str(algo_props.get("mode", "")).lower()
        oid = str(crypto_props.get("oid", "")).strip()
        nist_q_level = algo_props.get("nistQuantumSecurityLevel")
        pqc_target = str(
            props.get("pqcTransitionTarget")
            or props.get("cbom:pqc:transitionTarget")
            or algo_props.get("pqcTransitionTarget")
            or ""
        ).strip()

        # CBOM-006: Missing or malformed OID
        if asset_type in ("algorithm", "certificate") and (not oid or not OID_PATTERN.match(oid)):
            findings.append(
                _make_finding(
                    "CBOM-006",
                    f"Cryptographic asset '{name}' ({asset_type}) has missing or invalid ASN.1 OID '{oid or 'NONE'}'.",
                    resource=bom_ref,
                    file_path=file_path,
                    metadata={"assetType": asset_type, "oid": oid},
                )
            )

        # CBOM-013: Orphaned crypto asset missing dependency graph lineage
        if bom_ref not in dep_refs:
            findings.append(
                _make_finding(
                    "CBOM-013",
                    f"Cryptographic asset '{name}' (bom-ref='{bom_ref}') is orphaned and unlinked in CBOM dependencies graph.",
                    resource=bom_ref,
                    file_path=file_path,
                    metadata={"bomRef": bom_ref},
                )
            )

        # CBOM-015: Missing executionEnvironment or implementationPlatform telemetry
        if asset_type == "algorithm":
            exec_env = str(algo_props.get("executionEnvironment", "")).strip()
            impl_plat = str(algo_props.get("implementationPlatform", "")).strip()
            if not exec_env or not impl_plat:
                findings.append(
                    _make_finding(
                        "CBOM-015",
                        f"Algorithm '{name}' is missing executionEnvironment ('{exec_env}') or implementationPlatform ('{impl_plat}').",
                        resource=bom_ref,
                        file_path=file_path,
                    )
                )

        # CBOM-003: Broken classical primitives
        broken_tokens = ("MD5", "SHA-1", "SHA1", "RC4", "3DES", "TRIPLE-DES", "DES-CBC", "BLOWFISH")
        is_broken = any(tok in name_upper for tok in broken_tokens) or (
            name_upper == "DES" or mode == "ecb" or "ECB" in name_upper
        )
        if is_broken:
            findings.append(
                _make_finding(
                    "CBOM-003",
                    f"Broken classical cryptographic primitive detected: '{name}' (mode='{mode or 'n/a'}').",
                    resource=bom_ref,
                    file_path=file_path,
                    metadata={"algorithm": name, "mode": mode},
                )
            )

        # CBOM-008: Pre-standardization draft PQC algorithm identifiers
        draft_pqc_re = re.compile(
            r"(KYBER|DILITHIUM|SPHINCS\+|CRYSTALS-KYBER|CRYSTALS-DILITHIUM|ROUND3|DRAFT00)",
            re.IGNORECASE,
        )
        if draft_pqc_re.search(name):
            findings.append(
                _make_finding(
                    "CBOM-008",
                    f"Pre-standardization draft PQC algorithm '{name}' detected; migrate to finalized NIST FIPS 203/204/205 parameter sets.",
                    resource=bom_ref,
                    file_path=file_path,
                    metadata={"draftAlgorithm": name},
                )
            )

        # CBOM-001: Quantum-vulnerable RSA
        if "RSA" in name_upper and "ML-KEM" not in name_upper and "ML-DSA" not in name_upper:
            bits = _extract_key_bits(name_upper, algo_props)
            weak_classical = bits is not None and bits < 3072
            lacks_pqc = not pqc_target and (not isinstance(nist_q_level, int) or nist_q_level < 1)
            if weak_classical or lacks_pqc:
                reason = []
                if weak_classical:
                    reason.append(f"modulus {bits}-bit < 3072-bit")
                if lacks_pqc:
                    reason.append("missing pqcTransitionTarget (FIPS 203/204)")
                findings.append(
                    _make_finding(
                        "CBOM-001",
                        f"Quantum-vulnerable RSA asset '{name}': {', '.join(reason)}.",
                        resource=bom_ref,
                        file_path=file_path,
                        metadata={"bits": bits, "pqcTransitionTarget": pqc_target},
                    )
                )

        # CBOM-002: Quantum-vulnerable ECC / FFDH without hybrid or PQC roadmap
        ecc_ffdh_re = re.compile(
            r"\b(ECDSA|ECDHE|ECDH|ED25519|ED448|X25519|X448|SECP256R1|SECP384R1|P-256|P-384|DSA|DH-2048|FFDHE)\b",
            re.IGNORECASE,
        )
        is_hybrid_pqc = any(
            tok in name_upper for tok in ("MLKEM", "ML-KEM", "MLDSA", "ML-DSA", "SLH-DSA", "COMPOSITE")
        )
        if ecc_ffdh_re.search(name_upper) and not is_hybrid_pqc:
            if not pqc_target and (not isinstance(nist_q_level, int) or nist_q_level < 1):
                findings.append(
                    _make_finding(
                        "CBOM-002",
                        f"Shor-vulnerable ECC/FFDH primitive '{name}' lacks hybrid PQC pairing or pqcTransitionTarget roadmap.",
                        resource=bom_ref,
                        file_path=file_path,
                        metadata={"algorithm": name},
                    )
                )

        # CBOM-004: Grover-weakened symmetric ciphers (<256-bit)
        is_symmetric = primitive in ("ae", "block-cipher", "stream-cipher", "symmetric") or any(
            tok in name_upper for tok in ("AES-", "CHACHA", "CAMELLIA-", "ARIA-")
        )
        if is_symmetric and not is_broken:
            sym_bits = _extract_key_bits(name_upper, algo_props)
            if sym_bits is not None and sym_bits < 256:
                findings.append(
                    _make_finding(
                        "CBOM-004",
                        f"Symmetric cipher '{name}' uses {sym_bits}-bit key (<256-bit), reducing post-quantum Grover security below 128-bit.",
                        resource=bom_ref,
                        file_path=file_path,
                        metadata={"keyBits": sym_bits},
                    )
                )

        # CBOM-005: Grover-weakened hash digests
        is_hash = primitive == "hash" or any(
            tok in name_upper for tok in ("SHA-224", "SHA224", "SHA-256", "SHA256", "SHA3-224", "BLAKE2S-128")
        )
        if is_hash and not is_broken:
            cnsa_required = doc_cnsa_mode or str(props.get("cnsa2Required", "")).lower() == "true"
            if any(tok in name_upper for tok in ("224", "128")) or (
                cnsa_required and any(tok in name_upper for tok in ("SHA-256", "SHA256"))
            ):
                findings.append(
                    _make_finding(
                        "CBOM-005",
                        f"Hash digest '{name}' fails post-quantum / CNSA 2.0 digest strength requirements (minimum SHA-384 / SHA-512 / SHA3-384).",
                        resource=bom_ref,
                        file_path=file_path,
                        metadata={"hash": name, "cnsa2Required": cnsa_required},
                    )
                )

        # CBOM-011: Weak KDF parameters
        is_kdf = primitive == "kdf" or any(
            tok in name_upper for tok in ("PBKDF2", "ARGON2", "SCRYPT", "BCRYPT")
        )
        if is_kdf:
            iterations = int(props.get("iterations", algo_props.get("iterations", 0)) or 0)
            mem_kib = int(props.get("memoryKiB", algo_props.get("memoryKiB", 0)) or 0)
            cost = int(props.get("costFactor", algo_props.get("costFactor", 0)) or 0)
            scrypt_n = int(props.get("scryptN", algo_props.get("scryptN", 0)) or 0)
            kdf_weak = False
            kdf_reason = ""
            if "PBKDF2" in name_upper and iterations < 600_000:
                kdf_weak = True
                kdf_reason = f"PBKDF2 iterations={iterations} (< 600000)"
            elif "ARGON2" in name_upper and (mem_kib < 19456 or iterations < 2):
                kdf_weak = True
                kdf_reason = f"Argon2 memoryKiB={mem_kib} (<19456) or iterations={iterations} (<2)"
            elif "SCRYPT" in name_upper and scrypt_n < 32768:
                kdf_weak = True
                kdf_reason = f"scrypt N={scrypt_n} (<32768)"
            elif "BCRYPT" in name_upper and cost < 12:
                kdf_weak = True
                kdf_reason = f"bcrypt cost={cost} (<12)"
            if kdf_weak:
                findings.append(
                    _make_finding(
                        "CBOM-011",
                        f"Weak KDF '{name}': {kdf_reason}.",
                        resource=bom_ref,
                        file_path=file_path,
                        metadata={"kdf": name, "reason": kdf_reason},
                    )
                )

        # CBOM-012: Missing HNDL data shelf-life / confidentiality tag on key-exchange/encryption assets
        requires_hndl_tag = asset_type in ("protocol", "algorithm") and primitive in (
            "kem",
            "key-agree",
            "pke",
            "ae",
            "block-cipher",
            "stream-cipher",
            "signature",
        )
        if requires_hndl_tag:
            hndl_cls = props.get("hndlClassification") or props.get("cbom:hndl:classification")
            retention = props.get("dataRetentionYears") or props.get("cbom:hndl:dataRetentionYears")
            if not hndl_cls or retention is None:
                findings.append(
                    _make_finding(
                        "CBOM-012",
                        f"Cryptographic asset '{name}' lacks mandatory HNDL classification or dataRetentionYears metadata.",
                        resource=bom_ref,
                        file_path=file_path,
                    )
                )

        # Related crypto material rules: CBOM-009, CBOM-010, CBOM-014
        if asset_type == "related-crypto-material":
            creation = mat_props.get("creationDate") or props.get("creationDate")
            expiration = mat_props.get("expirationDate") or props.get("expirationDate")
            rot_days_raw = props.get("rotationIntervalDays", mat_props.get("rotationIntervalDays"))
            rot_days = int(rot_days_raw) if rot_days_raw is not None and str(rot_days_raw).isdigit() else None

            # CBOM-009: Key lifecycle & rotation
            lifecycle_issues: List[str] = []
            if not creation:
                lifecycle_issues.append("missing creationDate")
            if not expiration:
                lifecycle_issues.append("missing expirationDate")
            if rot_days is None:
                lifecycle_issues.append("missing rotationIntervalDays")
            elif rot_days > 365:
                lifecycle_issues.append(f"rotationIntervalDays={rot_days} (>365d limit)")
            if lifecycle_issues:
                findings.append(
                    _make_finding(
                        "CBOM-009",
                        f"Key material '{name}' lifecycle defect: {'; '.join(lifecycle_issues)}.",
                        resource=bom_ref,
                        file_path=file_path,
                        metadata={"rotationIntervalDays": rot_days},
                    )
                )

            # CBOM-010: Plaintext / compromised / unprotected key storage
            state = str(mat_props.get("state", "active")).lower()
            secured_by = mat_props.get("securedBy", {})
            if isinstance(secured_by, dict):
                mechanism = str(secured_by.get("mechanism", "")).lower()
            else:
                mechanism = str(secured_by).lower()
            storage_loc = str(props.get("storageLocation", "")).lower()
            insecure_mech = mechanism in ("", "none", "software-plaintext", "plaintext", "env-var", "source-code")
            insecure_loc = storage_loc in ("plaintext-file", "env-var", "source-code", "git-repo")
            if state == "compromised" or insecure_mech or insecure_loc:
                findings.append(
                    _make_finding(
                        "CBOM-010",
                        f"Key material '{name}' has unsafe protection posture (state='{state}', mechanism='{mechanism or 'NONE'}', storage='{storage_loc or 'unspecified'}').",
                        resource=bom_ref,
                        file_path=file_path,
                        metadata={"state": state, "mechanism": mechanism},
                    )
                )

            # CBOM-014: HSM/KMS key-wrapping hierarchy
            key_role = str(props.get("keyRole", mat_props.get("type", ""))).lower()
            if key_role in ("dek", "data-encryption-key", "secret-key", "symmetric-key"):
                wrap_ref = str(props.get("wrappingKeyRef", "")).strip()
                wrap_algo = str(props.get("wrappingAlgorithm", "")).upper()
                if not wrap_ref or ("RSA" in wrap_algo and "ML-KEM" not in wrap_algo):
                    findings.append(
                        _make_finding(
                            "CBOM-014",
                            f"DEK '{name}' has undocumented wrappingKeyRef ('{wrap_ref or 'NONE'}') or quantum-vulnerable wrapper '{wrap_algo or 'UNSPECIFIED'}'.",
                            resource=bom_ref,
                            file_path=file_path,
                            metadata={"wrappingKeyRef": wrap_ref, "wrappingAlgorithm": wrap_algo},
                        )
                    )

    return findings


def audit_cbom_file(path: Path) -> List[AuditFinding]:
    """Load and audit a CycloneDX CBOM JSON or YAML file."""
    content = path.read_text(encoding="utf-8")
    docs = parse_simple_yaml_or_json(content)
    results: List[AuditFinding] = []
    for doc in docs:
        results.extend(audit_cbom_document(doc, str(path)))
    return results


def audit_cbom_target(target: Path) -> List[AuditFinding]:
    """Recursively audit a file or directory of CBOM JSON/YAML documents."""
    if target.is_file():
        return audit_cbom_file(target)
    findings: List[AuditFinding] = []
    for root, dirs, files in os.walk(target):
        dirs[:] = sorted(d for d in dirs if not d.startswith(".") and d != "__pycache__")
        for fname in sorted(files):
            if fname.endswith((".json", ".yaml", ".yml")):
                fpath = Path(root) / fname
                try:
                    findings.extend(audit_cbom_file(fpath))
                except (OSError, json.JSONDecodeError, ValueError):
                    continue
    return findings


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Pillar I: Zero-Dependency CycloneDX 1.6 CBOM Auditor (CBOM-001..CBOM-015)"
    )
    parser.add_argument("--target", required=True, help="CBOM JSON/YAML file or directory")
    parser.add_argument("--json", dest="json_out", help="Optional path to write JSON report")
    parser.add_argument(
        "--fail-on",
        choices=("LOW", "MEDIUM", "HIGH", "CRITICAL"),
        default="HIGH",
        help="Minimum severity triggering non-zero exit code (default: HIGH)",
    )
    args = parser.parse_args(argv)
    target = Path(args.target)
    if not target.exists():
        print(f"[ERROR] Target path does not exist: {target}", file=sys.stderr)
        return 2

    findings = audit_cbom_target(target)
    report = {
        "tool": "pqc_cbom_inventory_auditor",
        "version": __version__,
        "ecosystem": "LS-128 ($129) | LS-115 ($799) | tool_278",
        "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "target": str(target),
        "finding_count": len(findings),
        "findings": [f.to_dict() for f in findings],
    }
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2), encoding="utf-8")
    else:
        print(json.dumps(report, indent=2))

    threshold = SEVERITY_ORDER[args.fail_on]
    if any(SEVERITY_ORDER.get(f.severity, 0) >= threshold for f in findings):
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
