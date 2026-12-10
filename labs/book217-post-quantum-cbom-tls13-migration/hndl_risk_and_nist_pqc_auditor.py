#!/usr/bin/env python3
"""
Pillar III: HNDL Mosca Inequality Risk Scorer & NIST FIPS 203/204/205 Auditor
=============================================================================
Zero-dependency Python 3.11+ static security auditor for Book217_EN:
"Post-Quantum Cryptography, CBOM & TLS 1.3 Migration Engineering".

Implements:
  - Quantitative Mosca Inequality engine (x + y > z):
      x = Data confidentiality shelf-life (years)
      y = Enterprise cryptographic migration & re-encryption horizon (years)
      z = Estimated Cryptographically Relevant Quantum Computer (CRQC) threat window (years)
  - 15 deterministic rules (HNDL-001 through HNDL-015) covering:
      * Mosca breach & regulated long-shelf-life HNDL exposure
      * NIST FIPS 203 (ML-KEM-512/768/1024), FIPS 204 (ML-DSA-44/65/87), FIPS 205 (SLH-DSA)
      * NSA CNSA 2.0 (2025-2033) & NIST IR 8547 (2030/2035) timeline gates
      * FIPS 140-3 256-bit DRBG entropy, HSM/KMS firmware readiness, envelope encryption
      * SSH hybrid KEX (mlkem768x25519-sha256), code signing, JWT/COSE agility, mesh/VPN & CBOM freshness

Ecosystem alignment: LS-128 ($129) | LS-115 ($799) | tool_278
Execution contract: PYTHONDONTWRITEBYTECODE=1 python3 -B (PYC_COUNT = 0)
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from pqc_cbom_inventory_auditor import (
    SEVERITY_ORDER,
    AuditFinding,
    parse_simple_yaml_or_json,
)

__version__ = "1.0.0"

HNDL_RULE_CATALOG: Dict[str, Dict[str, Any]] = {
    "HNDL-001": {
        "title": "Mosca Inequality Breached (x + y > z) on Unmigrated Classical Asset",
        "severity": "CRITICAL",
        "cwe": "CWE-327",
        "frameworks": ["NIST_FIPS_203_204_205", "NSA_CNSA_2_0", "EU_DORA_NIS2_BSI"],
        "remediation": "Deploy hybrid ML-KEM key exchange (X25519MLKEM768) immediately; data captured today will still require confidentiality when CRQCs mature.",
    },
    "HNDL-002": {
        "title": "High-Sensitivity Long-Shelf-Life Data (>=10y) Exposed Over Classical Transit/Storage",
        "severity": "CRITICAL",
        "cwe": "CWE-311",
        "frameworks": ["NSA_CNSA_2_0", "ISO_27001_2022_A8_24", "EU_DORA_NIS2_BSI"],
        "remediation": "Enforce hybrid FIPS 203 transit protection and 256-bit PQC-wrapped envelope encryption for healthcare, sovereign, defense, and core financial records.",
    },
    "HNDL-003": {
        "title": "NIST FIPS 203 (ML-KEM) Security Category Under-Provisioned",
        "severity": "HIGH",
        "cwe": "CWE-326",
        "frameworks": ["NIST_FIPS_203_204_205", "NSA_CNSA_2_0"],
        "remediation": "Use at least ML-KEM-768 (NIST Category 3) for enterprise TLS/apps and ML-KEM-1024 (Category 5) for CNSA 2.0 or long-term key wrapping.",
    },
    "HNDL-004": {
        "title": "NIST FIPS 204 (ML-DSA) Parameter, Hedged Signing, or Context-String Violation",
        "severity": "HIGH",
        "cwe": "CWE-347",
        "frameworks": ["NIST_FIPS_203_204_205", "NSA_CNSA_2_0"],
        "remediation": "Select ML-DSA-65 (enterprise) or ML-DSA-87 (CNSA 2.0 / Root CA), enable hedged signing against fault attacks, and keep context strings <=255 bytes.",
    },
    "HNDL-005": {
        "title": "NIST FIPS 205 (SLH-DSA) Parameter Set Misalignment for Root CA / Firmware",
        "severity": "HIGH",
        "cwe": "CWE-347",
        "frameworks": ["NIST_FIPS_203_204_205", "NSA_CNSA_2_0"],
        "remediation": "Use SLH-DSA-SHA2-192s/256s or SLH-DSA-SHAKE-192s/256s for CNSA 2.0 / long-lived Root CAs and firmware verification.",
    },
    "HNDL-006": {
        "title": "NSA CNSA 2.0 / NIST IR 8547 Regulatory Transition Deadline Breach",
        "severity": "HIGH",
        "cwe": "CWE-693",
        "frameworks": ["NSA_CNSA_2_0", "NIST_FIPS_203_204_205", "EU_DORA_NIS2_BSI"],
        "remediation": "Align workload cutover target year with CNSA 2.0 milestones (2025 signing, 2026 web/cloud/network, 2030 exclusive, 2033 legacy phase-out) and NIST IR 8547 (2030/2035).",
    },
    "HNDL-007": {
        "title": "Non-Compliant Entropy Source or Sub-256-Bit DRBG for PQC Key Generation",
        "severity": "CRITICAL",
        "cwe": "CWE-338",
        "frameworks": ["NIST_FIPS_203_204_205", "ISO_27001_2022_A8_24"],
        "remediation": "Seed ML-KEM and ML-DSA key generation exclusively from a FIPS 140-3 SP 800-90A/B/C DRBG delivering >=256-bit security strength.",
    },
    "HNDL-008": {
        "title": "HSM / Cloud KMS Hardware Lacks PQC Firmware Support or Upgrade Path",
        "severity": "HIGH",
        "cwe": "CWE-1104",
        "frameworks": ["NSA_CNSA_2_0", "ISO_27001_2022_A8_24", "EU_DORA_NIS2_BSI"],
        "remediation": "Schedule FIPS 140-3 Level 3 HSM firmware upgrades supporting native FIPS 203/204/205 before legacy hardware end-of-life.",
    },
    "HNDL-009": {
        "title": "Envelope Encryption At-Rest Vulnerable to Grover (<256-Bit DEK) or Classical RSA KEK",
        "severity": "HIGH",
        "cwe": "CWE-326",
        "frameworks": ["NSA_CNSA_2_0", "ISO_27001_2022_A8_24"],
        "remediation": "Upgrade data-at-rest DEKs to AES-256-GCM and wrap DEKs with AES-256-KW or ML-KEM-1024 hybrid KMS KEKs.",
    },
    "HNDL-010": {
        "title": "SSH Administrative Transport Missing Hybrid PQC Key Exchange",
        "severity": "HIGH",
        "cwe": "CWE-327",
        "frameworks": ["NIST_FIPS_203_204_205", "NSA_CNSA_2_0", "ISO_27001_2022_A8_24"],
        "remediation": "Enable OpenSSH mlkem768x25519-sha256 (OpenSSH 9.9+) or sntrup761x25519-sha512@openssh.com as primary KexAlgorithms.",
    },
    "HNDL-011": {
        "title": "Software Supply-Chain & Firmware Code Signing Lacks Post-Quantum Readiness",
        "severity": "HIGH",
        "cwe": "CWE-347",
        "frameworks": ["NSA_CNSA_2_0", "NIST_FIPS_203_204_205", "EU_DORA_NIS2_BSI"],
        "remediation": "Adopt dual-signing with ML-DSA-87, SLH-DSA, or LMS/XMSS for firmware, container images, and software artifacts per CNSA 2.0 2025 guidance.",
    },
    "HNDL-012": {
        "title": "JWT / OIDC / COSE Token Issuer Lacks Crypto-Agility or Uses Long-Lived Classical Keys",
        "severity": "MEDIUM",
        "cwe": "CWE-327",
        "frameworks": ["ISO_27001_2022_A8_24", "EU_DORA_NIS2_BSI"],
        "remediation": "Enforce strict alg allowlists, short access token TTL (<=1h), automated JWKS kid rotation, and dual-key ML-DSA readiness.",
    },
    "HNDL-013": {
        "title": "East-West Service Mesh mTLS or WAN IPsec/WireGuard Lacks PQC Key Exchange / PPK",
        "severity": "HIGH",
        "cwe": "CWE-327",
        "frameworks": ["NSA_CNSA_2_0", "NIST_SP_800_52_TLS13", "EU_DORA_NIS2_BSI"],
        "remediation": "Enable hybrid ML-KEM in mesh mTLS, RFC 9370 IKEv2 multiple key exchanges, or Rosenpass post-quantum PSKs on WireGuard tunnels.",
    },
    "HNDL-014": {
        "title": "Insufficient Cryptographic Agility Architecture (Hardcoded Algorithms / Untested Rollback)",
        "severity": "MEDIUM",
        "cwe": "CWE-693",
        "frameworks": ["CYCLONEDX_1_6_CBOM", "EU_DORA_NIS2_BSI"],
        "remediation": "Abstract cryptographic providers behind policy configuration, eliminate hardcoded algorithm constants, and verify feature-flagged rollback.",
    },
    "HNDL-015": {
        "title": "Stale CBOM Inventory (>30 Days) or Missing Automated CI/CD PQC Gate",
        "severity": "HIGH",
        "cwe": "CWE-1059",
        "frameworks": ["CYCLONEDX_1_6_CBOM", "EU_DORA_NIS2_BSI", "ISO_27001_2022_A8_24"],
        "remediation": "Regenerate CycloneDX 1.6 CBOMs automatically in CI/CD (cbomAgeDays <= 30) and enforce a fail-closed SARIF 2.1.0 merge gate.",
    },
}

# CNSA 2.0 mandatory "prefer/start" and "exclusive" milestones by workload domain
CNSA2_DEADLINES: Dict[str, Tuple[int, int]] = {
    "software_signing": (2025, 2030),
    "firmware_signing": (2025, 2030),
    "web_cloud": (2025, 2033),
    "networking": (2026, 2030),
    "operating_systems": (2027, 2033),
    "enterprise_tls": (2026, 2033),
    "custom_apps": (2027, 2033),
}


@dataclass(frozen=True)
class MoscaAssessment:
    """Quantitative Mosca Inequality (x + y > z) risk computation result."""

    x_shelf_life_years: float
    y_migration_years: float
    z_crqc_horizon_years: float
    mosca_sum: float
    mosca_delta: float
    breached: bool
    risk_tier: str
    urgency_score: int

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def calculate_mosca_risk(
    x_shelf_life_years: float,
    y_migration_years: float,
    z_crqc_horizon_years: float = 10.0,
) -> MoscaAssessment:
    """
    Evaluate Michele Mosca's Post-Quantum Risk Inequality: x + y > z.

    - x: Years data must remain confidential after transmission/storage.
    - y: Years required to discover, test, migrate, and verify PQC deployment.
    - z: Estimated years until a Cryptographically Relevant Quantum Computer (CRQC) exists.

    If x + y > z (mosca_delta > 0), Harvest-Now-Decrypt-Later (HNDL) compromise
    is ALREADY active today.
    """
    x = max(0.0, float(x_shelf_life_years))
    y = max(0.0, float(y_migration_years))
    z = max(0.5, float(z_crqc_horizon_years))
    mosca_sum = round(x + y, 2)
    delta = round(mosca_sum - z, 2)
    breached = mosca_sum > z

    if delta >= 5.0:
        tier = "CRITICAL_IMMEDIATE"
    elif delta > 0.0:
        tier = "HIGH_URGENT"
    elif delta >= -3.0:
        tier = "ELEVATED_WATCH"
    else:
        tier = "CONTROLLED"

    # Normalized urgency score 0..100 centered at 65 when delta == 0
    raw_score = 65.0 + (delta * 7.0)
    urgency = int(max(0, min(100, round(raw_score))))

    return MoscaAssessment(
        x_shelf_life_years=x,
        y_migration_years=y,
        z_crqc_horizon_years=z,
        mosca_sum=mosca_sum,
        mosca_delta=delta,
        breached=breached,
        risk_tier=tier,
        urgency_score=urgency,
    )


def _make_hndl_finding(
    rule_id: str,
    message: str,
    resource: str,
    file_path: str,
    metadata: Optional[Dict[str, Any]] = None,
) -> AuditFinding:
    spec = HNDL_RULE_CATALOG[rule_id]
    return AuditFinding(
        rule_id=rule_id,
        pillar="PILLAR_III_HNDL_NIST",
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


def audit_hndl_profile(doc: Dict[str, Any], file_path: str = "<memory>") -> List[AuditFinding]:
    """Audit a single HNDL / NIST FIPS 203/204/205 workload profile against HNDL-001..HNDL-015."""
    findings: List[AuditFinding] = []
    if not isinstance(doc, dict):
        return findings

    if isinstance(doc.get("workloads"), list):
        for wl in doc["workloads"]:
            if isinstance(wl, dict):
                findings.extend(audit_hndl_profile(wl, file_path))
        return findings

    is_hndl_doc = (
        str(doc.get("kind", "")).lower() in ("hndlprofile", "pqcworkload", "pqcmigrationprofile", "nistpqcprofile")
        or doc.get("artifactType") == "hndl"
        or any(
            k in doc
            for k in (
                "mosca",
                "xShelfLifeYears",
                "nistPqc",
                "cnsa2",
                "hsmKms",
                "sshKexAlgorithms",
                "codeSigning",
                "jwtPolicy",
                "cbomAgeDays",
            )
        )
    )
    if not is_hndl_doc:
        return findings

    resource = str(doc.get("name") or doc.get("workload") or Path(file_path).name)
    compliance_tier = str(doc.get("complianceTier", "enterprise")).lower()
    is_cnsa_high = compliance_tier in ("cnsa2", "cnsa-2.0", "sovereign", "classified", "defense", "critical_infra")

    # HNDL-001: Mosca inequality x + y > z
    mosca_cfg = doc.get("mosca") if isinstance(doc.get("mosca"), dict) else {}
    x_years = mosca_cfg.get("xShelfLifeYears", doc.get("xShelfLifeYears"))
    y_years = mosca_cfg.get("yMigrationYears", doc.get("yMigrationYears"))
    z_years = mosca_cfg.get("zCrqcHorizonYears", doc.get("zCrqcHorizonYears", 10.0))
    pqc_active = bool(doc.get("pqcTransitActive", mosca_cfg.get("pqcTransitActive", False)))

    if x_years is not None and y_years is not None:
        assessment = calculate_mosca_risk(float(x_years), float(y_years), float(z_years))
        if assessment.breached and not pqc_active:
            findings.append(
                _make_hndl_finding(
                    "HNDL-001",
                    f"Workload '{resource}' breaches Mosca inequality (x={assessment.x_shelf_life_years} + y={assessment.y_migration_years} = {assessment.mosca_sum} > z={assessment.z_crqc_horizon_years}, delta=+{assessment.mosca_delta}y, tier={assessment.risk_tier}) without active PQC transit.",
                    resource=resource,
                    file_path=file_path,
                    metadata=assessment.to_dict(),
                )
            )

    # HNDL-002: Regulated long-shelf-life data (>=10y) exposed over classical crypto
    data_class = str(doc.get("dataClassification", "")).lower()
    shelf_val = float(x_years) if x_years is not None else float(doc.get("dataRetentionYears", 0) or 0)
    sensitive_classes = ("phi", "healthcare", "sovereign", "classified", "defense", "core_banking", "pii_long_term", "ip_trade_secret")
    if (data_class in sensitive_classes or shelf_val >= 10.0) and (
        not pqc_active or not bool(doc.get("pqcAtRestReady", True))
    ):
        findings.append(
            _make_hndl_finding(
                "HNDL-002",
                f"High-sensitivity workload '{resource}' (class='{data_class or 'long-lived'}', retention={shelf_val}y) lacks active PQC transit or at-rest protection.",
                resource=resource,
                file_path=file_path,
                metadata={"dataClassification": data_class, "retentionYears": shelf_val},
            )
        )

    # NIST FIPS 203/204/205 parameter checks: HNDL-003, HNDL-004, HNDL-005
    nist_cfg = doc.get("nistPqc") if isinstance(doc.get("nistPqc"), dict) else {}
    ml_kem = str(nist_cfg.get("mlKemParameterSet", doc.get("mlKemParameterSet", ""))).upper()
    if ml_kem:
        if ml_kem not in ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"):
            findings.append(
                _make_hndl_finding(
                    "HNDL-003",
                    f"Workload '{resource}' specifies non-standard FIPS 203 ML-KEM parameter set '{ml_kem}'.",
                    resource=resource,
                    file_path=file_path,
                )
            )
        elif (is_cnsa_high and ml_kem != "ML-KEM-1024") or (
            not is_cnsa_high and ml_kem == "ML-KEM-512" and compliance_tier in ("enterprise", "regulated", "financial")
        ):
            findings.append(
                _make_hndl_finding(
                    "HNDL-003",
                    f"Workload '{resource}' under-provisions FIPS 203 '{ml_kem}' for complianceTier='{compliance_tier}' (requires ML-KEM-768+ or ML-KEM-1024 for CNSA 2.0).",
                    resource=resource,
                    file_path=file_path,
                    metadata={"mlKem": ml_kem, "complianceTier": compliance_tier},
                )
            )

    ml_dsa = str(nist_cfg.get("mlDsaParameterSet", doc.get("mlDsaParameterSet", ""))).upper()
    if ml_dsa:
        hedged = nist_cfg.get("mlDsaHedged", True)
        ctx_len = int(nist_cfg.get("mlDsaContextBytes", 0) or 0)
        dsa_issues: List[str] = []
        if ml_dsa not in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87"):
            dsa_issues.append(f"non-standard parameter '{ml_dsa}'")
        elif is_cnsa_high and ml_dsa != "ML-DSA-87":
            dsa_issues.append(f"'{ml_dsa}' below CNSA 2.0 ML-DSA-87 requirement")
        elif compliance_tier in ("enterprise", "regulated", "financial") and ml_dsa == "ML-DSA-44":
            dsa_issues.append("ML-DSA-44 below enterprise ML-DSA-65 minimum")
        if hedged is False:
            dsa_issues.append("hedged signing disabled (fault-injection exposure)")
        if ctx_len > 255:
            dsa_issues.append(f"FIPS 204 context string length {ctx_len} > 255 byte limit")
        if dsa_issues:
            findings.append(
                _make_hndl_finding(
                    "HNDL-004",
                    f"Workload '{resource}' FIPS 204 ML-DSA violation: {'; '.join(dsa_issues)}.",
                    resource=resource,
                    file_path=file_path,
                    metadata={"mlDsa": ml_dsa, "hedged": hedged, "ctxBytes": ctx_len},
                )
            )

    slh_dsa = str(nist_cfg.get("slhDsaParameterSet", doc.get("slhDsaParameterSet", ""))).upper()
    if slh_dsa:
        valid_slh = (
            "SLH-DSA-SHA2-128S", "SLH-DSA-SHA2-128F",
            "SLH-DSA-SHA2-192S", "SLH-DSA-SHA2-192F",
            "SLH-DSA-SHA2-256S", "SLH-DSA-SHA2-256F",
            "SLH-DSA-SHAKE-128S", "SLH-DSA-SHAKE-128F",
            "SLH-DSA-SHAKE-192S", "SLH-DSA-SHAKE-192F",
            "SLH-DSA-SHAKE-256S", "SLH-DSA-SHAKE-256F",
        )
        if slh_dsa not in valid_slh or (is_cnsa_high and "128" in slh_dsa):
            findings.append(
                _make_hndl_finding(
                    "HNDL-005",
                    f"Workload '{resource}' FIPS 205 SLH-DSA parameter '{slh_dsa}' is invalid or under-strength for tier '{compliance_tier}'.",
                    resource=resource,
                    file_path=file_path,
                    metadata={"slhDsa": slh_dsa},
                )
            )

    # HNDL-006: NSA CNSA 2.0 / NIST IR 8547 deadline gate
    cnsa_cfg = doc.get("cnsa2") if isinstance(doc.get("cnsa2"), dict) else {}
    if cnsa_cfg:
        domain = str(cnsa_cfg.get("domain", "enterprise_tls")).lower()
        target_year = int(cnsa_cfg.get("plannedExclusiveYear", 0) or 0)
        _, mandatory_excl = CNSA2_DEADLINES.get(domain, (2026, 2033))
        if target_year == 0 or target_year > mandatory_excl:
            findings.append(
                _make_hndl_finding(
                    "HNDL-006",
                    f"Workload '{resource}' (domain='{domain}') planned exclusive PQC year {target_year or 'UNSET'} exceeds CNSA 2.0 deadline {mandatory_excl}.",
                    resource=resource,
                    file_path=file_path,
                    metadata={"domain": domain, "plannedExclusiveYear": target_year, "deadline": mandatory_excl},
                )
            )

    # HNDL-007: FIPS 140-3 256-bit DRBG entropy
    entropy_cfg = doc.get("entropy") if isinstance(doc.get("entropy"), dict) else {}
    if entropy_cfg:
        bits = int(entropy_cfg.get("drbgSecurityBits", 0) or 0)
        fips_val = bool(entropy_cfg.get("fips140_3Validated", False))
        source = str(entropy_cfg.get("source", "")).lower()
        if bits < 256 or not fips_val or source in ("math.random", "lcg", "insecure", "unseeded"):
            findings.append(
                _make_hndl_finding(
                    "HNDL-007",
                    f"Workload '{resource}' uses non-compliant DRBG entropy (bits={bits}, fips140_3={fips_val}, source='{source or 'unknown'}').",
                    resource=resource,
                    file_path=file_path,
                    metadata={"drbgSecurityBits": bits, "fips140_3Validated": fips_val},
                )
            )

    # HNDL-008: HSM / Cloud KMS PQC firmware readiness
    hsm_cfg = doc.get("hsmKms") if isinstance(doc.get("hsmKms"), dict) else {}
    if hsm_cfg:
        pqc_fw = bool(hsm_cfg.get("pqcFirmwareReady", False))
        fips_lvl = int(hsm_cfg.get("fips140Level", 0) or 0)
        if not pqc_fw or fips_lvl < 2:
            findings.append(
                _make_hndl_finding(
                    "HNDL-008",
                    f"Workload '{resource}' HSM/KMS lacks PQC firmware readiness (pqcFirmwareReady={pqc_fw}, fips140Level={fips_lvl}).",
                    resource=resource,
                    file_path=file_path,
                    metadata={"pqcFirmwareReady": pqc_fw, "fips140Level": fips_lvl},
                )
            )

    # HNDL-009: Envelope encryption at-rest
    env_cfg = doc.get("envelopeEncryption") if isinstance(doc.get("envelopeEncryption"), dict) else {}
    if env_cfg:
        dek_alg = str(env_cfg.get("dekAlgorithm", "")).upper()
        kek_alg = str(env_cfg.get("kekWrapAlgorithm", "")).upper()
        dek_weak = "128" in dek_alg or "192" in dek_alg or "3DES" in dek_alg or not dek_alg
        kek_weak = ("RSA" in kek_alg and "ML-KEM" not in kek_alg) or "128" in kek_alg or not kek_alg
        if dek_weak or kek_weak:
            findings.append(
                _make_hndl_finding(
                    "HNDL-009",
                    f"Workload '{resource}' envelope encryption is Grover/Shor vulnerable (DEK='{dek_alg or 'NONE'}', KEK='{kek_alg or 'NONE'}').",
                    resource=resource,
                    file_path=file_path,
                    metadata={"dekAlgorithm": dek_alg, "kekWrapAlgorithm": kek_alg},
                )
            )

    # HNDL-010: SSH hybrid PQC KEX
    if "sshKexAlgorithms" in doc:
        ssh_kex = doc.get("sshKexAlgorithms") or []
        if isinstance(ssh_kex, str):
            ssh_kex = [k.strip() for k in ssh_kex.split(",") if k.strip()]
        kex_lower = [str(k).lower() for k in ssh_kex]
        has_pqc_ssh = any(
            tok in k
            for k in kex_lower
            for tok in ("mlkem768x25519-sha256", "sntrup761x25519-sha512")
        )
        if not has_pqc_ssh:
            findings.append(
                _make_hndl_finding(
                    "HNDL-010",
                    f"Workload '{resource}' SSH KexAlgorithms {ssh_kex} lack hybrid PQC key exchange (mlkem768x25519-sha256).",
                    resource=resource,
                    file_path=file_path,
                    metadata={"sshKexAlgorithms": ssh_kex},
                )
            )

    # HNDL-011: Software supply-chain / firmware code signing
    sign_cfg = doc.get("codeSigning") if isinstance(doc.get("codeSigning"), dict) else {}
    if sign_cfg:
        sig_algs = sign_cfg.get("algorithms", [])
        if isinstance(sig_algs, str):
            sig_algs = [sig_algs]
        sig_upper = [str(s).upper() for s in sig_algs]
        has_pqc_sign = any(
            any(tok in s for tok in ("ML-DSA", "SLH-DSA", "LMS", "XMSS", "HSS"))
            for s in sig_upper
        )
        if not has_pqc_sign:
            findings.append(
                _make_hndl_finding(
                    "HNDL-011",
                    f"Workload '{resource}' software/firmware code signing ({sig_algs}) lacks PQC algorithms (ML-DSA-87/SLH-DSA/LMS/XMSS).",
                    resource=resource,
                    file_path=file_path,
                    metadata={"algorithms": sig_algs},
                )
            )

    # HNDL-012: JWT / OIDC / COSE crypto-agility
    jwt_cfg = doc.get("jwtPolicy") if isinstance(doc.get("jwtPolicy"), dict) else {}
    if jwt_cfg:
        ttl_min = int(jwt_cfg.get("accessTokenTtlMinutes", 60) or 60)
        kid_rot = bool(jwt_cfg.get("kidRotationEnabled", False))
        alg_allow = jwt_cfg.get("allowedAlgorithms", [])
        if ttl_min > 60 or not kid_rot or not alg_allow or "none" in [str(a).lower() for a in alg_allow]:
            findings.append(
                _make_hndl_finding(
                    "HNDL-012",
                    f"Workload '{resource}' JWT/COSE issuer fails crypto-agility controls (ttl={ttl_min}m, kidRotation={kid_rot}, allowedAlgs={alg_allow}).",
                    resource=resource,
                    file_path=file_path,
                    metadata={"accessTokenTtlMinutes": ttl_min, "kidRotationEnabled": kid_rot},
                )
            )

    # HNDL-013: East-west service mesh mTLS / WAN VPN PQC protection
    mesh_cfg = doc.get("meshVpnTransit") if isinstance(doc.get("meshVpnTransit"), dict) else {}
    if mesh_cfg:
        mesh_pqc = bool(mesh_cfg.get("hybridMtlsEnabled", False))
        vpn_pqc = bool(mesh_cfg.get("ikev2Rfc9370OrRosenpass", False))
        if not mesh_pqc and not vpn_pqc:
            findings.append(
                _make_hndl_finding(
                    "HNDL-013",
                    f"Workload '{resource}' east-west service mesh / WAN VPN lacks hybrid mTLS, RFC 9370 IKEv2, or Rosenpass PQC PSK protection.",
                    resource=resource,
                    file_path=file_path,
                )
            )

    # HNDL-014: Cryptographic agility architecture
    agility_cfg = doc.get("cryptoAgility") if isinstance(doc.get("cryptoAgility"), dict) else {}
    if agility_cfg:
        hardcoded = bool(agility_cfg.get("hardcodedAlgorithms", False))
        rollback_tested = bool(agility_cfg.get("rollbackTested", False))
        feature_flag = bool(agility_cfg.get("featureFlagCutover", False))
        if hardcoded or not rollback_tested or not feature_flag:
            findings.append(
                _make_hndl_finding(
                    "HNDL-014",
                    f"Workload '{resource}' lacks cryptographic agility readiness (hardcoded={hardcoded}, featureFlag={feature_flag}, rollbackTested={rollback_tested}).",
                    resource=resource,
                    file_path=file_path,
                    metadata=agility_cfg,
                )
            )

    # HNDL-015: CBOM freshness & CI/CD automation
    if "cbomAgeDays" in doc or "ciCdPqcGateEnabled" in doc:
        age = int(doc.get("cbomAgeDays", 999) or 0)
        ci_gate = bool(doc.get("ciCdPqcGateEnabled", False))
        if age > 30 or not ci_gate:
            findings.append(
                _make_hndl_finding(
                    "HNDL-015",
                    f"Workload '{resource}' has stale CBOM governance (cbomAgeDays={age} > 30 or ciCdPqcGateEnabled={ci_gate}).",
                    resource=resource,
                    file_path=file_path,
                    metadata={"cbomAgeDays": age, "ciCdPqcGateEnabled": ci_gate},
                )
            )

    return findings


def audit_hndl_file(path: Path) -> List[AuditFinding]:
    content = path.read_text(encoding="utf-8")
    docs = parse_simple_yaml_or_json(content)
    results: List[AuditFinding] = []
    for doc in docs:
        results.extend(audit_hndl_profile(doc, str(path)))
    return results


def audit_hndl_target(target: Path) -> List[AuditFinding]:
    if target.is_file():
        return audit_hndl_file(target)
    findings: List[AuditFinding] = []
    for root, dirs, files in os.walk(target):
        dirs[:] = sorted(d for d in dirs if not d.startswith(".") and d != "__pycache__")
        for fname in sorted(files):
            if fname.endswith((".json", ".yaml", ".yml")):
                fpath = Path(root) / fname
                try:
                    findings.extend(audit_hndl_file(fpath))
                except (OSError, json.JSONDecodeError, ValueError):
                    continue
    return findings


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Pillar III: HNDL Mosca Risk & NIST FIPS 203/204/205 Auditor (HNDL-001..HNDL-015)"
    )
    parser.add_argument("--target", required=True, help="HNDL/NIST profile JSON/YAML file or directory")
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

    findings = audit_hndl_target(target)
    report = {
        "tool": "hndl_risk_and_nist_pqc_auditor",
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
