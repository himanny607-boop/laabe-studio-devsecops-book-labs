#!/usr/bin/env python3
"""
cbom_inventory_auditor.py — Zero-Dependency CycloneDX 1.6 CBOM & PQC Inventory Auditor.

Part of Book185_EN: Post-Quantum Cryptography Migration & CBOM Engineering
Ecosystem mapping: LS-103 (PostQuantumPQCReadinessGuard Pro) | tool_213 | LS-100 ($699 Crown Suite)

Implements 20 deterministic audit rules (CBOM-001 through CBOM-020), Mosca's Theorem
(X + Y > Z) Harvest-Now-Decrypt-Later (HNDL) risk calculation, official NIST FIPS 203
(ML-KEM), FIPS 204 (ML-DSA), and FIPS 205 (SLH-DSA) OID verification, CNSA 2.0
2027/2030/2033 milestone enforcement, and a deterministic CycloneDX 1.6 CBOM builder.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

TOOL_ID = "tool_213"
ENGINE_NAME = "cbom_inventory_auditor"
ENGINE_VERSION = "1.0.0"

SEVERITY_WEIGHTS: dict[str, int] = {
    "CRITICAL": 18,
    "HIGH": 10,
    "MEDIUM": 5,
    "LOW": 2,
    "INFO": 0,
}

# Official NIST CSOR OIDs for FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA)
NIST_PQC_OIDS: dict[str, str] = {
    # FIPS 203 — ML-KEM (2.16.840.1.101.3.4.4.*)
    "ML-KEM-512": "2.16.840.1.101.3.4.4.1",
    "ML-KEM-768": "2.16.840.1.101.3.4.4.2",
    "ML-KEM-1024": "2.16.840.1.101.3.4.4.3",
    # FIPS 204 — ML-DSA (2.16.840.1.101.3.4.3.17..19)
    "ML-DSA-44": "2.16.840.1.101.3.4.3.17",
    "ML-DSA-65": "2.16.840.1.101.3.4.3.18",
    "ML-DSA-87": "2.16.840.1.101.3.4.3.19",
    # FIPS 205 — SLH-DSA (2.16.840.1.101.3.4.3.20..31)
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

NIST_PQC_SECURITY_LEVELS: dict[str, int] = {
    "ML-KEM-512": 1,
    "ML-KEM-768": 3,
    "ML-KEM-1024": 5,
    "ML-DSA-44": 2,
    "ML-DSA-65": 3,
    "ML-DSA-87": 5,
    "SLH-DSA-SHA2-128s": 1,
    "SLH-DSA-SHA2-128f": 1,
    "SLH-DSA-SHA2-192s": 3,
    "SLH-DSA-SHA2-192f": 3,
    "SLH-DSA-SHA2-256s": 5,
    "SLH-DSA-SHA2-256f": 5,
    "SLH-DSA-SHAKE-128s": 1,
    "SLH-DSA-SHAKE-128f": 1,
    "SLH-DSA-SHAKE-192s": 3,
    "SLH-DSA-SHAKE-192f": 3,
    "SLH-DSA-SHAKE-256s": 5,
    "SLH-DSA-SHAKE-256f": 5,
}

QUANTUM_VULNERABLE_ASYMMETRIC: set[str] = {
    "RSA",
    "RSA-1024",
    "RSA-2048",
    "RSA-3072",
    "RSA-4096",
    "ECDSA",
    "ECDSA-P256",
    "ECDSA-P384",
    "ECDH",
    "X25519",
    "ED25519",
    "DSA",
    "DH",
}

VULNERABLE_JWT_ALGS: set[str] = {"RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256", "PS384", "PS512"}

SAFE_SSH_HYBRID_KEX: set[str] = {
    "mlkem768x25519-sha256",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
}


@dataclass(frozen=True)
class CBOMRuleSpec:
    rule_id: str
    title: str
    severity: str
    category: str
    remediation: str


CBOM_RULE_CATALOG: dict[str, CBOMRuleSpec] = {
    "CBOM-001": CBOMRuleSpec(
        rule_id="CBOM-001",
        title="Invalid or Non-1.6 CycloneDX CBOM Schema Header",
        severity="CRITICAL",
        category="Schema Conformance",
        remediation="Generate manifests with bomFormat='CycloneDX' and specVersion='1.6' including cryptoProperties.",
    ),
    "CBOM-002": CBOMRuleSpec(
        rule_id="CBOM-002",
        title="Empty CBOM or Zero Cryptographic-Asset Components Inventoried",
        severity="CRITICAL",
        category="Inventory Coverage",
        remediation="Populate components[] with type='cryptographic-asset' entries discovered from code, PKI, KMS, and runtime.",
    ),
    "CBOM-003": CBOMRuleSpec(
        rule_id="CBOM-003",
        title="Cryptographic Asset Missing Owner Team or System Criticality Metadata",
        severity="MEDIUM",
        category="Governance & Ownership",
        remediation="Tag every cryptographic asset in CBOM with owner_team and criticality (tier-0/tier-1/standard).",
    ),
    "CBOM-004": CBOMRuleSpec(
        rule_id="CBOM-004",
        title="Invalid or Mismatched NIST FIPS 203/204/205 Algorithm OID",
        severity="HIGH",
        category="NIST Standards Compliance",
        remediation="Bind ML-KEM, ML-DSA, and SLH-DSA components to official NIST CSOR OIDs (2.16.840.1.101.3.4.*).",
    ),
    "CBOM-005": CBOMRuleSpec(
        rule_id="CBOM-005",
        title="Insufficient NIST PQC Security Category for Asset Sensitivity",
        severity="HIGH",
        category="Security Margin",
        remediation="Upgrade high-sensitivity/CNSA 2.0 assets to NIST Security Level 3 (ML-KEM-768/ML-DSA-65) or Level 5 (ML-KEM-1024/ML-DSA-87).",
    ),
    "CBOM-006": CBOMRuleSpec(
        rule_id="CBOM-006",
        title="Mosca's Theorem HNDL Breach (X + Y > Z)",
        severity="CRITICAL",
        category="HNDL Risk Exposure",
        remediation="Prioritize immediate hybrid ML-KEM transport and PQC data-at-rest re-wrapping because shelf-life + migration exceeds CRQC horizon.",
    ),
    "CBOM-007": CBOMRuleSpec(
        rule_id="CBOM-007",
        title="CNSA 2.0 2027 Milestone Violation (Software/Firmware/Network PQC)",
        severity="HIGH",
        category="Regulatory Timeline",
        remediation="Transition software/firmware signing to ML-DSA-87 or LMS/XMSS and network KEX to ML-KEM-1024 before 2027.",
    ),
    "CBOM-008": CBOMRuleSpec(
        rule_id="CBOM-008",
        title="CNSA 2.0 2030/2033 Legacy Asymmetric Phase-Out Unscheduled",
        severity="HIGH",
        category="Regulatory Timeline",
        remediation="Assign an explicit migration_target_year <= 2030 (or <= 2033 for legacy web/cloud) for every RSA/ECC/DH asset.",
    ),
    "CBOM-009": CBOMRuleSpec(
        rule_id="CBOM-009",
        title="FIPS 140-3 Level 3/4 HSM Lacks PQC Firmware Support or Upgrade Roadmap",
        severity="CRITICAL",
        category="Hardware Readiness",
        remediation="Validate FIPS 140-3 HSM vendor PQC firmware availability for ML-KEM/ML-DSA or schedule hardware refresh.",
    ),
    "CBOM-010": CBOMRuleSpec(
        rule_id="CBOM-010",
        title="Symmetric Cipher Key Size Below Grover-Resistant 256-Bit Standard",
        severity="HIGH",
        category="Symmetric Strength",
        remediation="Upgrade AES-128 / 3DES symmetric ciphers to AES-256-GCM or ChaCha20-Poly1305 (256-bit key).",
    ),
    "CBOM-011": CBOMRuleSpec(
        rule_id="CBOM-011",
        title="Digest/Hash Algorithm Below 384-Bit Assurance Margin",
        severity="MEDIUM",
        category="Hash Resilience",
        remediation="Eliminate MD5/SHA-1 everywhere and adopt SHA-384 or SHA-512 (or SHAKE256) for CNSA 2.0 high-assurance signing.",
    ),
    "CBOM-012": CBOMRuleSpec(
        rule_id="CBOM-012",
        title="KMS Envelope Encryption Key Wrapping Relies Solely on Quantum-Vulnerable Asymmetric KEK",
        severity="HIGH",
        category="KMS & Envelope Encryption",
        remediation="Adopt symmetric 256-bit KEK wrapping or hybrid ML-KEM-1024 key encapsulation for DEK transport.",
    ),
    "CBOM-013": CBOMRuleSpec(
        rule_id="CBOM-013",
        title="JWT / OIDC Token Signing Uses Quantum-Vulnerable Algorithm Without Crypto-Agility Plan",
        severity="MEDIUM",
        category="Identity & Federation",
        remediation="Implement JWKS multi-algorithm verification and prepare ML-DSA-65 / short-lived token rotation for OIDC issuers.",
    ),
    "CBOM-014": CBOMRuleSpec(
        rule_id="CBOM-014",
        title="SSH Infrastructure Lacks Post-Quantum Hybrid Key Exchange",
        severity="HIGH",
        category="Remote Access Security",
        remediation="Enable OpenSSH mlkem768x25519-sha256 or sntrup761x25519-sha512 hybrid KEX on all bastion and production hosts.",
    ),
    "CBOM-015": CBOMRuleSpec(
        rule_id="CBOM-015",
        title="Long-Retention S3/Backup Archive Protected Only by Classical Key Wrapping",
        severity="HIGH",
        category="Data-at-Rest HNDL",
        remediation="Re-encrypt archives with retention >= 7 years using AES-256-GCM with PQC-protected or symmetric HSM root KEKs.",
    ),
    "CBOM-016": CBOMRuleSpec(
        rule_id="CBOM-016",
        title="Hardcoded Cryptographic Primitive / Low Crypto-Agility Maturity Tier",
        severity="MEDIUM",
        category="Crypto-Agility Architecture",
        remediation="Abstract algorithm selection behind policy-driven crypto providers (crypto_agility_tier >= 2) to avoid code rewrites.",
    ),
    "CBOM-017": CBOMRuleSpec(
        rule_id="CBOM-017",
        title="Missing Key Rotation Policy or Excessive Key Lifespan (> 365 Days)",
        severity="MEDIUM",
        category="Key Lifecycle",
        remediation="Enforce automated cryptographic key rotation <= 365 days for KEKs/signing keys and <= 90 days for TLS leaf keys.",
    ),
    "CBOM-018": CBOMRuleSpec(
        rule_id="CBOM-018",
        title="PQC Algorithm Implementation Lacks Constant-Time / Side-Channel Verification",
        severity="MEDIUM",
        category="Implementation Assurance",
        remediation="Use FIPS-validated or formally verified constant-time PQC libraries (liboqs/BoringSSL/OpenSSL 3.5+) and record attestation.",
    ),
    "CBOM-019": CBOMRuleSpec(
        rule_id="CBOM-019",
        title="Third-Party / SaaS Cryptographic Dependency Missing Vendor PQC Attestation",
        severity="LOW",
        category="Supply Chain Risk",
        remediation="Collect written PQC roadmap attestations and CBOM disclosures from critical third-party/SaaS providers.",
    ),
    "CBOM-020": CBOMRuleSpec(
        rule_id="CBOM-020",
        title="Stale CBOM Manifest (> 30 Days Old) or Manual Non-CI Discovery",
        severity="MEDIUM",
        category="Continuous Visibility",
        remediation="Regenerate CBOM automatically in CI/CD on every release (age <= 30 days) with discovery_source='ci-automated'.",
    ),
}


@dataclass
class MoscaRiskResult:
    shelf_life_years: float
    migration_years: float
    crqc_horizon_years: float
    total_exposure_years: float
    margin_years: float
    is_hndl_breach: bool
    risk_band: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def calculate_mosca_risk(
    shelf_life_years: float,
    migration_years: float,
    crqc_horizon_years: float,
) -> MoscaRiskResult:
    """
    Evaluate Mosca's Theorem: X + Y > Z indicates immediate HNDL risk.
    X = data confidentiality shelf life (years)
    Y = enterprise cryptographic migration time (years)
    Z = estimated years until a Cryptographically Relevant Quantum Computer (CRQC)
    """
    if shelf_life_years < 0 or migration_years < 0 or crqc_horizon_years <= 0:
        raise ValueError("Mosca parameters must satisfy X >= 0, Y >= 0, Z > 0")

    total = round(shelf_life_years + migration_years, 2)
    margin = round(crqc_horizon_years - total, 2)
    breach = total > crqc_horizon_years

    if breach:
        band = "CRITICAL_HNDL_BREACH"
    elif margin <= 2.0:
        band = "HIGH_URGENCY_BUFFER"
    elif margin <= 5.0:
        band = "MODERATE_PLANNING_WINDOW"
    else:
        band = "CONTROLLED_HORIZON"

    return MoscaRiskResult(
        shelf_life_years=shelf_life_years,
        migration_years=migration_years,
        crqc_horizon_years=crqc_horizon_years,
        total_exposure_years=total,
        margin_years=margin,
        is_hndl_breach=breach,
        risk_band=band,
    )


@dataclass
class CBOMFinding:
    rule_id: str
    severity: str
    title: str
    category: str
    asset_ref: str
    evidence: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class CBOMAuditReport:
    tool_id: str
    engine: str
    version: str
    generated_at: str
    components_audited: int
    hndl_breach_count: int
    score: int
    grade: str
    severity_counts: dict[str, int]
    findings: list[CBOMFinding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool_id": self.tool_id,
            "engine": self.engine,
            "version": self.version,
            "generated_at": self.generated_at,
            "components_audited": self.components_audited,
            "hndl_breach_count": self.hndl_breach_count,
            "score": self.score,
            "grade": self.grade,
            "severity_counts": self.severity_counts,
            "findings": [f.to_dict() for f in self.findings],
        }


def compute_grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def _make_finding(rule_id: str, asset_ref: str, evidence: str) -> CBOMFinding:
    spec = CBOM_RULE_CATALOG[rule_id]
    return CBOMFinding(
        rule_id=spec.rule_id,
        severity=spec.severity,
        title=spec.title,
        category=spec.category,
        asset_ref=asset_ref,
        evidence=evidence,
        remediation=spec.remediation,
    )


def build_cyclonedx_16_cbom(
    system_name: str,
    assets: list[dict[str, Any]],
    timestamp: str | None = None,
) -> dict[str, Any]:
    """Build a deterministic CycloneDX 1.6 CBOM JSON document from normalized asset records."""
    ts = timestamp or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    fingerprint = hashlib.sha256(
        f"{system_name}:{len(assets)}:{','.join(sorted(str(a.get('name', '')) for a in assets))}".encode("utf-8")
    ).hexdigest()[:32]
    serial = f"urn:uuid:{fingerprint[:8]}-{fingerprint[8:12]}-4{fingerprint[13:16]}-a{fingerprint[17:20]}-{fingerprint[20:32]}"

    components: list[dict[str, Any]] = []
    for idx, asset in enumerate(assets, start=1):
        alg = str(asset.get("algorithm", "ML-KEM-768"))
        oid = str(asset.get("oid", NIST_PQC_OIDS.get(alg, "")))
        sec_level = asset.get("nist_quantum_security_level", NIST_PQC_SECURITY_LEVELS.get(alg, 0))
        bom_ref = str(asset.get("bom_ref", f"crypto-asset-{idx:03d}"))

        component: dict[str, Any] = {
            "type": "cryptographic-asset",
            "bom-ref": bom_ref,
            "name": str(asset.get("name", f"asset-{idx}")),
            "version": str(asset.get("version", "1.0.0")),
            "cryptoProperties": {
                "assetType": str(asset.get("asset_type", "algorithm")),
                "oid": oid,
                "algorithmProperties": {
                    "primitive": str(asset.get("primitive", "kem")),
                    "parameterSetIdentifier": alg,
                    "nistQuantumSecurityLevel": int(sec_level),
                    "classicalSecurityLevel": int(asset.get("classical_security_bits", 256)),
                },
            },
            "properties": [
                {"name": "pqc:owner_team", "value": str(asset.get("owner_team", ""))},
                {"name": "pqc:criticality", "value": str(asset.get("criticality", ""))},
                {"name": "pqc:shelf_life_years", "value": str(asset.get("shelf_life_years", 5))},
                {"name": "pqc:migration_years", "value": str(asset.get("migration_years", 2))},
                {"name": "pqc:crqc_horizon_years", "value": str(asset.get("crqc_horizon_years", 10))},
                {"name": "pqc:domain", "value": str(asset.get("domain", "general"))},
            ],
        }
        # Preserve optional audit attributes cleanly in extension block
        if "pqc_meta" in asset and isinstance(asset["pqc_meta"], dict):
            component["pqcMeta"] = asset["pqc_meta"]
        components.append(component)

    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": serial,
        "version": 1,
        "metadata": {
            "timestamp": ts,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "PostQuantumPQCReadinessGuard",
                        "version": ENGINE_VERSION,
                        "bom-ref": TOOL_ID,
                    }
                ]
            },
            "component": {
                "type": "application",
                "name": system_name,
                "bom-ref": f"system:{system_name}",
            },
            "properties": [
                {"name": "pqc:discovery_source", "value": "ci-automated"},
                {"name": "pqc:ecosystem_sku", "value": "LS-103"},
            ],
        },
        "components": components,
    }


def _extract_prop(component: dict[str, Any], key: str, default: Any = None) -> Any:
    meta = component.get("pqcMeta", {})
    if isinstance(meta, dict) and key in meta:
        return meta[key]
    for prop in component.get("properties", []):
        if isinstance(prop, dict) and prop.get("name") in {key, f"pqc:{key}"}:
            return prop.get("value")
    return default


def audit_cbom_manifest(
    cbom: dict[str, Any],
    reference_time: datetime | None = None,
) -> CBOMAuditReport:
    """Audit a CycloneDX 1.6 CBOM dictionary against CBOM-001..CBOM-020."""
    findings: list[CBOMFinding] = []
    now = reference_time or datetime.now(timezone.utc)
    hndl_breaches = 0

    # CBOM-001: Invalid or non-1.6 CycloneDX header
    bom_format = str(cbom.get("bomFormat", ""))
    spec_version = str(cbom.get("specVersion", ""))
    if bom_format != "CycloneDX" or spec_version != "1.6":
        findings.append(
            _make_finding(
                "CBOM-001",
                "manifest:header",
                f"Expected bomFormat='CycloneDX' and specVersion='1.6', got bomFormat={bom_format!r}, specVersion={spec_version!r}",
            )
        )

    # CBOM-020: Stale CBOM timestamp (> 30 days) or non-CI manual discovery
    metadata = cbom.get("metadata", {}) if isinstance(cbom.get("metadata"), dict) else {}
    ts_str = str(metadata.get("timestamp", ""))
    discovery_source = "manual"
    for prop in metadata.get("properties", []):
        if isinstance(prop, dict) and prop.get("name") in {"discovery_source", "pqc:discovery_source"}:
            discovery_source = str(prop.get("value", "manual"))
    age_days = 999
    if ts_str:
        try:
            parsed_ts = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
            age_days = max(0, int((now - parsed_ts).total_seconds() // 86400))
        except ValueError:
            age_days = 999
    if age_days > 30 or discovery_source != "ci-automated":
        findings.append(
            _make_finding(
                "CBOM-020",
                "manifest:metadata",
                f"CBOM freshness/automation check failed: age_days={age_days}, discovery_source={discovery_source!r}",
            )
        )

    raw_components = cbom.get("components", [])
    crypto_components = [
        c for c in raw_components if isinstance(c, dict) and c.get("type") == "cryptographic-asset"
    ]

    # CBOM-002: Missing cryptographic-asset components
    if not crypto_components:
        findings.append(
            _make_finding(
                "CBOM-002",
                "manifest:components",
                f"No components with type='cryptographic-asset' found (total components={len(raw_components)})",
            )
        )

    for comp in crypto_components:
        ref = str(comp.get("bom-ref", comp.get("name", "unknown-asset")))
        cprops = comp.get("cryptoProperties", {}) if isinstance(comp.get("cryptoProperties"), dict) else {}
        aprops = (
            cprops.get("algorithmProperties", {})
            if isinstance(cprops.get("algorithmProperties"), dict)
            else {}
        )
        alg = str(aprops.get("parameterSetIdentifier", comp.get("name", "")))
        alg_upper = alg.upper()
        primitive = str(aprops.get("primitive", "")).lower()
        oid = str(cprops.get("oid", ""))
        nist_level = int(aprops.get("nistQuantumSecurityLevel", 0) or 0)
        classical_bits = int(aprops.get("classicalSecurityLevel", 0) or 0)

        owner = str(_extract_prop(comp, "owner_team", "") or "").strip()
        criticality = str(_extract_prop(comp, "criticality", "") or "").strip().lower()
        domain = str(_extract_prop(comp, "domain", "general") or "general").lower()

        # CBOM-003: Missing owner or criticality metadata
        if not owner or not criticality:
            findings.append(
                _make_finding(
                    "CBOM-003",
                    ref,
                    f"Missing governance metadata: owner_team={owner!r}, criticality={criticality!r}",
                )
            )

        # CBOM-004: Official NIST FIPS 203/204/205 OID verification
        if alg in NIST_PQC_OIDS:
            expected_oid = NIST_PQC_OIDS[alg]
            if oid != expected_oid:
                findings.append(
                    _make_finding(
                        "CBOM-004",
                        ref,
                        f"Algorithm {alg} requires NIST OID {expected_oid}, found {oid!r}",
                    )
                )
        elif any(p in alg_upper for p in ("ML-KEM", "ML-DSA", "SLH-DSA", "KYBER", "DILITHIUM", "SPHINCS")):
            findings.append(
                _make_finding(
                    "CBOM-004",
                    ref,
                    f"Non-standard or draft PQC algorithm identifier {alg!r} with OID {oid!r}",
                )
            )

        # CBOM-005: Insufficient NIST security level for high-criticality / CNSA 2.0 assets
        cnsa_regulated = bool(_extract_prop(comp, "cnsa2_scope", False))
        if alg in NIST_PQC_SECURITY_LEVELS:
            effective_level = nist_level or NIST_PQC_SECURITY_LEVELS[alg]
            required_level = 5 if cnsa_regulated else (3 if criticality in {"tier-0", "tier-1", "high", "critical"} else 1)
            if effective_level < required_level:
                findings.append(
                    _make_finding(
                        "CBOM-005",
                        ref,
                        f"Algorithm {alg} provides NIST Level {effective_level}, below required Level {required_level} (cnsa2={cnsa_regulated}, criticality={criticality!r})",
                    )
                )

        # CBOM-006: Mosca's Theorem HNDL breach (X + Y > Z)
        shelf_life = float(_extract_prop(comp, "shelf_life_years", 0) or 0)
        migration_yrs = float(_extract_prop(comp, "migration_years", 0) or 0)
        crqc_horizon = float(_extract_prop(comp, "crqc_horizon_years", 10) or 10)
        is_quantum_vuln = any(v in alg_upper for v in QUANTUM_VULNERABLE_ASYMMETRIC) and alg not in NIST_PQC_OIDS
        if is_quantum_vuln and crqc_horizon > 0:
            mosca = calculate_mosca_risk(shelf_life, migration_yrs, crqc_horizon)
            if mosca.is_hndl_breach:
                hndl_breaches += 1
                findings.append(
                    _make_finding(
                        "CBOM-006",
                        ref,
                        f"Mosca HNDL breach on quantum-vulnerable {alg}: X({shelf_life}) + Y({migration_yrs}) = {mosca.total_exposure_years} > Z({crqc_horizon})",
                    )
                )

        # CBOM-007: CNSA 2.0 2027 milestone violation (firmware/software signing & network gear)
        if cnsa_regulated and domain in {"firmware-signing", "software-signing", "network-equipment"}:
            if alg not in {"ML-DSA-87", "ML-KEM-1024", "LMS", "XMSS"}:
                findings.append(
                    _make_finding(
                        "CBOM-007",
                        ref,
                        f"CNSA 2.0 2027 milestone domain={domain!r} still uses {alg!r} instead of ML-DSA-87/ML-KEM-1024/LMS/XMSS",
                    )
                )

        # CBOM-008: CNSA 2.0 2030/2033 legacy phase-out unscheduled
        target_year = int(_extract_prop(comp, "migration_target_year", 0) or 0)
        if is_quantum_vuln and (target_year == 0 or target_year > 2033 or (cnsa_regulated and target_year > 2030)):
            findings.append(
                _make_finding(
                    "CBOM-008",
                    ref,
                    f"Quantum-vulnerable asset {alg} lacks compliant sunset deadline (migration_target_year={target_year}, cnsa2={cnsa_regulated})",
                )
            )

        # CBOM-009: FIPS 140-3 Level 3/4 HSM firmware PQC readiness
        asset_type = str(cprops.get("assetType", "")).lower()
        if domain == "hsm" or asset_type == "hardware-security-module":
            fips_level = int(_extract_prop(comp, "fips_140_3_level", 0) or 0)
            pqc_fw_ready = bool(_extract_prop(comp, "hsm_pqc_firmware_ready", False))
            if fips_level < 3 or not pqc_fw_ready:
                findings.append(
                    _make_finding(
                        "CBOM-009",
                        ref,
                        f"HSM readiness gap: fips_140_3_level={fips_level}, hsm_pqc_firmware_ready={pqc_fw_ready}",
                    )
                )

        # CBOM-010: Symmetric cipher key size below 256-bit Grover-resistant standard
        if primitive in {"ae", "block-cipher", "stream-cipher", "symmetric"}:
            if classical_bits < 256 or "128" in alg_upper or "3DES" in alg_upper or "DES" in alg_upper:
                findings.append(
                    _make_finding(
                        "CBOM-010",
                        ref,
                        f"Symmetric primitive {alg} ({classical_bits}-bit) is below 256-bit Grover-resistant threshold",
                    )
                )

        # CBOM-011: Hash function below 384-bit margin
        if primitive == "hash":
            if any(h in alg_upper for h in ("MD5", "SHA-1", "SHA1")) or (
                (cnsa_regulated or criticality in {"tier-0", "critical"}) and "256" in alg_upper and "SHAKE256" not in alg_upper
            ):
                findings.append(
                    _make_finding(
                        "CBOM-011",
                        ref,
                        f"Hash primitive {alg} fails quantum collision/CNSA 2.0 384-bit assurance policy",
                    )
                )

        # CBOM-012: KMS envelope encryption wrapping solely with quantum-vulnerable asymmetric KEK
        if domain == "kms-envelope":
            kek_mode = str(_extract_prop(comp, "kek_wrapping_mode", "rsa-oaep")).lower()
            if kek_mode in {"rsa-oaep", "rsa-pkcs1", "ecdh-classical"}:
                findings.append(
                    _make_finding(
                        "CBOM-012",
                        ref,
                        f"KMS envelope DEK wrapping uses classical-only mode {kek_mode!r}",
                    )
                )

        # CBOM-013: Quantum-vulnerable JWT / OIDC signing without crypto-agility plan
        if domain in {"jwt", "oidc"}:
            jwt_alg = str(_extract_prop(comp, "jwt_alg", alg)).upper()
            dual_verify = bool(_extract_prop(comp, "dual_jwks_agility", False))
            if jwt_alg in VULNERABLE_JWT_ALGS and not dual_verify:
                findings.append(
                    _make_finding(
                        "CBOM-013",
                        ref,
                        f"Identity token issuer uses {jwt_alg} with dual_jwks_agility=False",
                    )
                )

        # CBOM-014: SSH missing hybrid post-quantum KEX
        if domain == "ssh":
            ssh_kex = _extract_prop(comp, "ssh_kex_algorithms", [])
            if isinstance(ssh_kex, str):
                ssh_kex = [x.strip() for x in ssh_kex.split(",") if x.strip()]
            if not any(k in SAFE_SSH_HYBRID_KEX for k in ssh_kex):
                findings.append(
                    _make_finding(
                        "CBOM-014",
                        ref,
                        f"SSH service lacks mlkem768x25519-sha256 or sntrup761x25519-sha512 in {ssh_kex}",
                    )
                )

        # CBOM-015: S3 / backup long-retention archive using classical-only KEK
        if domain in {"s3-archive", "backup-storage"}:
            retention_years = float(_extract_prop(comp, "retention_years", shelf_life) or 0)
            pqc_kek = bool(_extract_prop(comp, "pqc_or_symmetric_256_kek", False))
            if retention_years >= 7 and not pqc_kek:
                findings.append(
                    _make_finding(
                        "CBOM-015",
                        ref,
                        f"Long-retention archive ({retention_years}y >= 7y) lacks PQC or symmetric-256 HSM root KEK",
                    )
                )

        # CBOM-016: Hardcoded primitive / crypto-agility tier < 2
        agility_tier = int(_extract_prop(comp, "crypto_agility_tier", 2) if _extract_prop(comp, "crypto_agility_tier", None) is not None else 2)
        if agility_tier < 2:
            findings.append(
                _make_finding(
                    "CBOM-016",
                    ref,
                    f"Asset has crypto_agility_tier={agility_tier} (< 2 policy-driven abstraction threshold)",
                )
            )

        # CBOM-017: Missing or excessive key rotation (> 365 days)
        rot_raw = _extract_prop(comp, "rotation_days", None)
        if rot_raw is not None:
            rot_days = int(rot_raw)
            if rot_days <= 0 or rot_days > 365:
                findings.append(
                    _make_finding(
                        "CBOM-017",
                        ref,
                        f"Key rotation interval rotation_days={rot_days} violates 1..365 day policy",
                    )
                )

        # CBOM-018: PQC implementation lacks constant-time / side-channel verification
        if alg in NIST_PQC_OIDS:
            ct_verified = _extract_prop(comp, "constant_time_verified", True)
            if ct_verified is False or str(ct_verified).lower() == "false":
                findings.append(
                    _make_finding(
                        "CBOM-018",
                        ref,
                        f"PQC implementation for {alg} has constant_time_verified=False",
                    )
                )

        # CBOM-019: Third-party / SaaS vendor PQC attestation missing
        if bool(_extract_prop(comp, "third_party_vendor", False)):
            attested = bool(_extract_prop(comp, "vendor_pqc_attested", False))
            if not attested:
                findings.append(
                    _make_finding(
                        "CBOM-019",
                        ref,
                        "Third-party cryptographic dependency lacks vendor_pqc_attested=True disclosure",
                    )
                )

    severity_counts: dict[str, int] = {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
    }
    for f in findings:
        if f.severity in severity_counts:
            severity_counts[f.severity] += 1

    divisor = max(len(crypto_components), 1)
    raw_penalty = sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in findings)
    # Manifesto-level structural errors (CBOM-001/002) should weigh heavily even with many components
    structural_penalty = sum(
        SEVERITY_WEIGHTS.get(f.severity, 0) for f in findings if f.rule_id in {"CBOM-001", "CBOM-002"}
    )
    asset_penalty = raw_penalty - structural_penalty
    normalized_penalty = structural_penalty + round(asset_penalty / divisor)
    score = max(0, min(100, 100 - normalized_penalty))

    return CBOMAuditReport(
        tool_id=TOOL_ID,
        engine=ENGINE_NAME,
        version=ENGINE_VERSION,
        generated_at=now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        components_audited=len(crypto_components),
        hndl_breach_count=hndl_breaches,
        score=score,
        grade=compute_grade(score),
        severity_counts=severity_counts,
        findings=findings,
    )


def _cli(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="CBOM 20-Rule CycloneDX 1.6 Post-Quantum Inventory Auditor (tool_213)"
    )
    parser.add_argument("--input", required=True, help="Path to CycloneDX 1.6 CBOM JSON manifest")
    parser.add_argument("--json-out", help="Optional path to write JSON audit report")
    args = parser.parse_args(argv)

    try:
        cbom = json.loads(Path(args.input).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"[ERROR] Failed to read CBOM JSON: {exc}", file=sys.stderr)
        return 1

    report = audit_cbom_manifest(cbom)
    payload = json.dumps(report.to_dict(), indent=2)
    if args.json_out:
        Path(args.json_out).write_text(payload + "\n", encoding="utf-8")
    else:
        print(payload)
    return 0 if report.score >= 80 and report.severity_counts["CRITICAL"] == 0 else 2


if __name__ == "__main__":
    raise SystemExit(_cli())
