"""Domain 3 Auditor: Post-Quantum Cryptography (NIST FIPS 203 ML-KEM, FIPS 204
ML-DSA, FIPS 205 SLH-DSA), CycloneDX 1.6 CBOM Inventory, TLS 1.3 Hybrid Key
Exchange, Harvest-Now-Decrypt-Later (HNDL) Mitigation, and HSM Crypto-Agility.

Implements 12 deterministic rules: PQ-CBOM-001 through PQ-CBOM-012.
Zero third-party dependencies. Compatible with Python 3.11+.
"""

from __future__ import annotations

from typing import Any

from core_engine import (
    FW_EU_DORA,
    FW_EU_NIS2,
    FW_HIPAA,
    FW_ISO27001,
    FW_PCI_DSS,
    FW_SOC2,
    Finding,
    FrameworkControl,
    Severity,
)

DOMAIN_NAME = "POST_QUANTUM_CBOM_TLS13"

APPROVED_HYBRID_KEMS = {
    "X25519MLKEM768",
    "SecP256r1MLKEM768",
    "SecP384r1MLKEM1024",
    "ML-KEM-768",
    "ML-KEM-1024",
}
APPROVED_PQC_SIGNATURES = {
    "ML-DSA-65",
    "ML-DSA-87",
    "ML-DSA-44",
    "ECDSA-P384+ML-DSA-65",
    "Ed25519+ML-DSA-65",
}
APPROVED_SLH_DSA = {
    "SLH-DSA-SHA2-128s",
    "SLH-DSA-SHA2-192s",
    "SLH-DSA-SHA2-256s",
    "SLH-DSA-SHAKE-128s",
    "SLH-DSA-SHAKE-256s",
}
BROKEN_OR_WEAK_ALGORITHMS = {
    "MD5",
    "SHA-1",
    "SHA1",
    "DES",
    "3DES",
    "RC4",
    "RSA-1024",
    "DSA-1024",
    "TLS_RSA_WITH_AES_128_CBC_SHA",
}
MAX_DEK_ROTATION_DAYS = 90
MAX_SIGNING_KEY_ROTATION_DAYS = 180
MAX_CERT_VALIDITY_DAYS = 90


def _parse_version_tuple(version_str: str) -> tuple[int, ...]:
    parts: list[int] = []
    for token in str(version_str).strip().split("."):
        digits = "".join(ch for ch in token if ch.isdigit())
        if digits:
            parts.append(int(digits))
    return tuple(parts) if parts else (0, 0)


def audit_pqc_cbom(config: dict[str, Any]) -> list[Finding]:
    """Audit Post-Quantum Cryptography, CycloneDX 1.6 CBOM, TLS 1.3 hybrid KEM, and HSM agility."""
    findings: list[Finding] = []
    section = config.get("pqc_cbom", config)
    file_path = str(section.get("source_file", "cyclonedx-1.6-cbom.json"))

    tls_endpoints = section.get("tls_endpoints", [])
    hndl_assets = section.get("hndl_data_assets", [])
    pqc_signing = section.get("pqc_signing", {})
    cbom = section.get("cyclonedx_cbom", {})
    hsm = section.get("hsm_agility", {})

    # PQ-CBOM-001 & PQ-CBOM-002: TLS 1.3 Enforcement & FIPS 203 ML-KEM Hybrid Key Exchange
    for idx, ep in enumerate(tls_endpoints, start=1):
        host = str(ep.get("hostname", f"endpoint-{idx}"))
        min_tls = str(ep.get("min_tls_version", "1.2"))
        legacy_allowed = bool(ep.get("allow_legacy_tls_fallback", False))
        kems = {str(k) for k in ep.get("key_exchange_groups", [])}

        # PQ-CBOM-001: TLS 1.3 Mandatory Minimum
        if _parse_version_tuple(min_tls) < (1, 3) or legacy_allowed:
            findings.append(
                Finding(
                    rule_id="PQ-CBOM-001",
                    domain=DOMAIN_NAME,
                    title="TLS 1.3 Not Enforced as Minimum Transport Version on Sovereign Endpoint",
                    severity=Severity.HIGH,
                    resource=f"tls/{host}",
                    message=(
                        f"Endpoint '{host}' permits min_tls_version='{min_tls}' "
                        f"(allow_legacy_tls_fallback={legacy_allowed}), blocking PQC hybrid handshake guarantees."
                    ),
                    remediation=(
                        "Enforce TLS 1.3 strictly (min_tls_version='1.3') across Cloudflare Edge, Ingress "
                        "controllers, and internal mTLS meshes; disable TLS 1.0/1.1/1.2 fallback."
                    ),
                    file_path=file_path,
                    line=idx * 10,
                    frameworks=(
                        FrameworkControl(FW_PCI_DSS, "Req.4.2.1", "Strong cryptography and TLS 1.3 for data in transit"),
                        FrameworkControl(FW_HIPAA, "164.312(e)(1)", "Transmission security for electronic PHI"),
                        FrameworkControl(FW_EU_DORA, "Art.9(2)", "State-of-the-art transport cryptographic protection"),
                        FrameworkControl(FW_ISO27001, "A.8.24", "Enforce modern TLS cryptographic protocol policies"),
                    ),
                )
            )

        # PQ-CBOM-002: NIST FIPS 203 ML-KEM Hybrid Key Exchange
        if not kems.intersection(APPROVED_HYBRID_KEMS):
            findings.append(
                Finding(
                    rule_id="PQ-CBOM-002",
                    domain=DOMAIN_NAME,
                    title="Missing NIST FIPS 203 (ML-KEM) Hybrid Key Exchange on TLS 1.3 Ingress",
                    severity=Severity.HIGH,
                    resource=f"tls/{host}",
                    message=(
                        f"Endpoint '{host}' negotiates only classical key exchange groups {sorted(kems)} "
                        "without NIST FIPS 203 hybrid KEM (X25519MLKEM768 / SecP256r1MLKEM768)."
                    ),
                    remediation=(
                        "Enable X25519MLKEM768 (RFC/IETF hybrid TLS 1.3 key share) on edge proxies and "
                        "BoringSSL/OpenSSL 3.5+ termination layers to defeat passive traffic harvesting."
                    ),
                    file_path=file_path,
                    line=idx * 10 + 2,
                    frameworks=(
                        FrameworkControl(FW_EU_NIS2, "Art.21(2)(h)", "Post-quantum ready cryptography adoption"),
                        FrameworkControl(FW_EU_DORA, "Art.9(4)(d)", "Cryptographic standards aligned with emerging threats"),
                        FrameworkControl(FW_ISO27001, "A.8.24", "Quantum-resistant key establishment controls"),
                    ),
                )
            )

    # PQ-CBOM-003: Harvest-Now-Decrypt-Later (HNDL) Long-Retention Data Protection
    for idx, asset in enumerate(hndl_assets, start=1):
        a_name = str(asset.get("asset_name", f"data-asset-{idx}"))
        retention_years = int(asset.get("retention_years", 0))
        kem_protected = bool(asset.get("pqc_kem_or_hybrid_envelope", False))
        sym_bits = int(asset.get("symmetric_key_bits", 128))
        if retention_years >= 5 and (not kem_protected or sym_bits < 256):
            findings.append(
                Finding(
                    rule_id="PQ-CBOM-003",
                    domain=DOMAIN_NAME,
                    title="Harvest-Now-Decrypt-Later (HNDL) Exposure on Long-Retention Sovereign Data",
                    severity=Severity.CRITICAL,
                    resource=f"hndl/{a_name}",
                    message=(
                        f"Long-retention asset '{a_name}' ({retention_years} years retention) lacks "
                        f"PQC KEM envelope ({kem_protected}) or Grover-resilient 256-bit symmetric keys ({sym_bits}-bit)."
                    ),
                    remediation=(
                        "Upgrade long-lived sensitive datasets (>=5-year secrecy horizon) to AES-256-GCM / "
                        "ChaCha20-Poly1305 with ML-KEM-768/1024 hybrid key wrapping."
                    ),
                    file_path=file_path,
                    line=100 + idx,
                    frameworks=(
                        FrameworkControl(FW_HIPAA, "164.312(a)(2)(iv)", "Long-term confidentiality of clinical ePHI"),
                        FrameworkControl(FW_EU_DORA, "Art.9(2)", "Long-horizon cryptographic data resilience"),
                        FrameworkControl(FW_PCI_DSS, "Req.3.5.1", "Strong key strength for stored regulated data"),
                        FrameworkControl(FW_SOC2, "CC6.7", "Protect confidential data across full retention horizon"),
                    ),
                )
            )

    # PQ-CBOM-004 & PQ-CBOM-005: FIPS 204 ML-DSA & FIPS 205 SLH-DSA Dual-Root Resilience
    if pqc_signing:
        pki_name = str(pqc_signing.get("pki_domain", "sovereign-pki"))
        active_sigs = {str(s) for s in pqc_signing.get("code_and_pki_algorithms", [])}
        slh_backup = {str(s) for s in pqc_signing.get("backup_root_algorithms", [])}
        dual_root_tested = bool(pqc_signing.get("dual_root_failover_tested", False))

        # PQ-CBOM-004: NIST FIPS 204 ML-DSA readiness
        if not active_sigs.intersection(APPROVED_PQC_SIGNATURES):
            findings.append(
                Finding(
                    rule_id="PQ-CBOM-004",
                    domain=DOMAIN_NAME,
                    title="Missing NIST FIPS 204 (ML-DSA) Post-Quantum Signing & PKI Readiness",
                    severity=Severity.HIGH,
                    resource=f"pki/{pki_name}",
                    message=(
                        f"PKI domain '{pki_name}' relies exclusively on quantum-vulnerable classical signatures "
                        f"{sorted(active_sigs)} without NIST FIPS 204 ML-DSA-65/87 composite or native profiles."
                    ),
                    remediation=(
                        "Deploy hybrid/composite ECDSA+ML-DSA-65 or native ML-DSA-87 profiles for internal CA "
                        "hierarchies, JWT issuers, and software release attestation."
                    ),
                    file_path=file_path,
                    line=150,
                    frameworks=(
                        FrameworkControl(FW_ISO27001, "A.8.24", "Digital signature algorithm modernization"),
                        FrameworkControl(FW_EU_NIS2, "Art.21(2)(h)", "Post-quantum digital authentication roadmap"),
                        FrameworkControl(FW_SOC2, "CC6.1", "Quantum-resilient identity and artifact signatures"),
                    ),
                )
            )

        # PQ-CBOM-005: NIST FIPS 205 SLH-DSA Stateless Hash-Based Backup Root
        if not slh_backup.intersection(APPROVED_SLH_DSA) or not dual_root_tested:
            findings.append(
                Finding(
                    rule_id="PQ-CBOM-005",
                    domain=DOMAIN_NAME,
                    title="Missing NIST FIPS 205 (SLH-DSA) Hash-Based Backup Root or Failover Verification",
                    severity=Severity.MEDIUM,
                    resource=f"pki/{pki_name}",
                    message=(
                        f"PKI domain '{pki_name}' lacks a stateless hash-based FIPS 205 SLH-DSA backup root "
                        f"(configured={sorted(slh_backup)}, dual_root_failover_tested={dual_root_tested})."
                    ),
                    remediation=(
                        "Establish an offline SLH-DSA-SHA2-256s backup root CA to hedge against lattice "
                        "cryptanalysis breakthroughs and validate dual-root failover quarterly."
                    ),
                    file_path=file_path,
                    line=155,
                    frameworks=(
                        FrameworkControl(FW_EU_DORA, "Art.11", "Cryptographic business continuity and fallback resilience"),
                        FrameworkControl(FW_ISO27001, "A.5.30", "ICT readiness for business continuity"),
                    ),
                )
            )

    # PQ-CBOM-006..008: CycloneDX 1.6 CBOM Spec, Weak Primitives & Asset Coverage
    if cbom:
        bom_ref = str(cbom.get("serial_number", "urn:uuid:sovereign-cbom"))
        spec_version = str(cbom.get("specVersion", "1.4"))
        components = cbom.get("components", []) or []
        coverage_pct = float(cbom.get("asset_discovery_coverage_pct", 0.0))

        # PQ-CBOM-006: Broken/weak cryptographic primitives active
        weak_found: list[str] = []
        missing_crypto_props = 0
        for comp in components:
            c_name = str(comp.get("name", "unknown"))
            c_props = comp.get("cryptoProperties")
            if not isinstance(c_props, dict) or not c_props.get("assetType") or not c_props.get("algorithmProperties"):
                missing_crypto_props += 1
            alg_name = str(
                (c_props or {}).get("algorithmProperties", {}).get("primitive_name", c_name)
            ).upper()
            oid = str((c_props or {}).get("oid", ""))
            if not oid:
                missing_crypto_props += 1
            if any(weak in alg_name or weak in c_name.upper() for weak in BROKEN_OR_WEAK_ALGORITHMS):
                weak_found.append(c_name)

        if weak_found:
            findings.append(
                Finding(
                    rule_id="PQ-CBOM-006",
                    domain=DOMAIN_NAME,
                    title="Broken or Quantum-Weak Classical Cryptographic Primitives Active in CBOM",
                    severity=Severity.CRITICAL,
                    resource=f"cbom/{bom_ref}",
                    message=(
                        f"CycloneDX CBOM '{bom_ref}' contains deprecated or broken algorithms: "
                        f"{', '.join(sorted(set(weak_found)))}."
                    ),
                    remediation=(
                        "Decommission MD5, SHA-1, DES/3DES, RC4, and RSA-1024 immediately; replace with "
                        "SHA-384/SHA-512, AES-256-GCM, and FIPS 203/204 PQC algorithms."
                    ),
                    file_path=file_path,
                    line=200,
                    frameworks=(
                        FrameworkControl(FW_PCI_DSS, "Req.4.2.1", "Eliminate weak ciphers and broken hash algorithms"),
                        FrameworkControl(FW_HIPAA, "164.312(e)(2)(ii)", "Strong NIST-approved encryption mechanisms"),
                        FrameworkControl(FW_ISO27001, "A.8.24", "Ban deprecated cryptographic algorithms"),
                        FrameworkControl(FW_SOC2, "CC6.1", "Enforce cryptographic baselines across services"),
                    ),
                )
            )

        # PQ-CBOM-007: CycloneDX 1.6 Specification & Mandatory cryptoProperties Metadata
        if _parse_version_tuple(spec_version) < (1, 6) or missing_crypto_props > 0 or not components:
            findings.append(
                Finding(
                    rule_id="PQ-CBOM-007",
                    domain=DOMAIN_NAME,
                    title="CycloneDX CBOM Outdated (< 1.6) or Missing Mandatory cryptoProperties Schema",
                    severity=Severity.HIGH,
                    resource=f"cbom/{bom_ref}",
                    message=(
                        f"CBOM '{bom_ref}' uses specVersion='{spec_version}' (requires >= 1.6) with "
                        f"{missing_crypto_props} metadata gap(s) across {len(components)} component(s)."
                    ),
                    remediation=(
                        "Generate standard CycloneDX 1.6 CBOM documents containing full cryptoProperties "
                        "(assetType, oid, algorithmProperties, quantumSecurityLevel) on every CI build."
                    ),
                    file_path=file_path,
                    line=210,
                    frameworks=(
                        FrameworkControl(FW_EU_DORA, "Art.8(4)", "Complete ICT cryptographic asset inventory"),
                        FrameworkControl(FW_EU_NIS2, "Art.21(2)(h)", "Cryptographic asset visibility and governance"),
                        FrameworkControl(FW_ISO27001, "A.5.9", "Inventory of information and cryptographic assets"),
                    ),
                )
            )

        # PQ-CBOM-008: Automated Cryptographic Asset Discovery Coverage >= 95%
        if coverage_pct < 95.0:
            findings.append(
                Finding(
                    rule_id="PQ-CBOM-008",
                    domain=DOMAIN_NAME,
                    title="Incomplete Automated Cryptographic Asset Discovery Coverage (< 95%)",
                    severity=Severity.MEDIUM if coverage_pct >= 80.0 else Severity.HIGH,
                    resource=f"cbom/{bom_ref}",
                    message=(
                        f"Automated CBOM discovery covers only {coverage_pct:.1f}% of TLS endpoints, KMS keys, "
                        "JWT issuers, and SSH hosts (sovereign threshold >= 95.0%)."
                    ),
                    remediation=(
                        "Integrate passive TLS fingerprinting, cloud KMS enumeration, and static binary CBOM "
                        "scanners to achieve >= 95% continuous cryptographic estate visibility."
                    ),
                    file_path=file_path,
                    line=215,
                    frameworks=(
                        FrameworkControl(FW_ISO27001, "A.5.9", "Comprehensive asset inventory coverage"),
                        FrameworkControl(FW_SOC2, "CC7.1", "Continuous discovery of cryptographic surfaces"),
                        FrameworkControl(FW_EU_DORA, "Art.8(1)", "Identify and classify all critical ICT assets"),
                    ),
                )
            )

    # PQ-CBOM-009..012: HSM FIPS 140-3 Hardware Attestation, Crypto-Agility, Key Rotation & Zero-Downtime Cutover
    if hsm:
        hsm_name = str(hsm.get("hsm_cluster", "sovereign-hsm"))
        fips_140_3_l3 = bool(hsm.get("fips_140_3_level3_attested", False))
        software_root_keys = bool(hsm.get("software_only_root_keys", False))
        policy_driven_agility = bool(hsm.get("policy_driven_crypto_agility", False))
        hardcoded_oids = bool(hsm.get("hardcoded_algorithm_oids", False))
        dek_rotation_days = int(hsm.get("dek_rotation_days", 365))
        signing_rotation_days = int(hsm.get("signing_key_rotation_days", 365))
        cert_validity_days = int(hsm.get("cert_validity_days", 398))
        mtu_validated = bool(hsm.get("pqc_handshake_mtu_validated", False))
        cutover_telemetry = bool(hsm.get("dual_stack_cutover_telemetry_enabled", False))

        # PQ-CBOM-009: HSM FIPS 140-3 Level 3 Hardware Attestation
        if not fips_140_3_l3 or software_root_keys:
            findings.append(
                Finding(
                    rule_id="PQ-CBOM-009",
                    domain=DOMAIN_NAME,
                    title="Root Cryptographic Keys Not Protected in FIPS 140-3 Level 3 Attested HSM",
                    severity=Severity.CRITICAL,
                    resource=f"hsm/{hsm_name}",
                    message=(
                        f"HSM cluster '{hsm_name}' fails hardware root-of-trust validation "
                        f"(fips_140_3_level3_attested={fips_140_3_l3}, software_only_root_keys={software_root_keys})."
                    ),
                    remediation=(
                        "Migrate all CA roots, KEKs, and sovereign signing keys into FIPS 140-3 Level 3 "
                        "hardware security modules with PQC firmware attestation and non-exportable key handles."
                    ),
                    file_path=file_path,
                    line=260,
                    frameworks=(
                        FrameworkControl(FW_PCI_DSS, "Req.3.6.1", "HSM hardware protection for cryptographic root keys"),
                        FrameworkControl(FW_ISO27001, "A.8.24", "Hardware-backed cryptographic key lifecycle"),
                        FrameworkControl(FW_EU_DORA, "Art.9(2)", "Hardware-isolated cryptographic security controls"),
                    ),
                )
            )

        # PQ-CBOM-010: Policy-Driven Crypto-Agility Abstraction
        if not policy_driven_agility or hardcoded_oids:
            findings.append(
                Finding(
                    rule_id="PQ-CBOM-010",
                    domain=DOMAIN_NAME,
                    title="Insufficient Crypto-Agility Abstraction or Hardcoded Algorithm OIDs",
                    severity=Severity.HIGH,
                    resource=f"hsm/{hsm_name}",
                    message=(
                        f"Cryptographic platform '{hsm_name}' lacks policy-driven crypto-agility "
                        f"(policy_driven={policy_driven_agility}, hardcoded_oids={hardcoded_oids})."
                    ),
                    remediation=(
                        "Decouple application services from hardcoded cipher/OID bindings via a centralized "
                        "crypto-agility policy envelope enabling 24-hour algorithm cutover without code rewrites."
                    ),
                    file_path=file_path,
                    line=265,
                    frameworks=(
                        FrameworkControl(FW_EU_DORA, "Art.11", "Rapid cryptographic algorithm replacement resilience"),
                        FrameworkControl(FW_EU_NIS2, "Art.21(2)(h)", "Crypto-agile security architecture"),
                        FrameworkControl(FW_ISO27001, "A.8.24", "Maintainable cryptographic algorithm governance"),
                    ),
                )
            )

        # PQ-CBOM-011: Key-Rotation & Short-Lived Certificate Ceilings
        if (
            dek_rotation_days > MAX_DEK_ROTATION_DAYS
            or signing_rotation_days > MAX_SIGNING_KEY_ROTATION_DAYS
            or cert_validity_days > MAX_CERT_VALIDITY_DAYS
        ):
            findings.append(
                Finding(
                    rule_id="PQ-CBOM-011",
                    domain=DOMAIN_NAME,
                    title="Cryptographic Key-Rotation or Certificate Validity Ceiling Exceeded",
                    severity=Severity.HIGH,
                    resource=f"hsm/{hsm_name}",
                    message=(
                        f"Rotation ceilings exceeded on '{hsm_name}': DEK={dek_rotation_days}d (max {MAX_DEK_ROTATION_DAYS}d), "
                        f"signing={signing_rotation_days}d (max {MAX_SIGNING_KEY_ROTATION_DAYS}d), "
                        f"cert_validity={cert_validity_days}d (max {MAX_CERT_VALIDITY_DAYS}d)."
                    ),
                    remediation=(
                        f"Enforce automated rotation <= {MAX_DEK_ROTATION_DAYS} days for DEKs/KEKs, "
                        f"<= {MAX_SIGNING_KEY_ROTATION_DAYS} days for signing keys, and <= {MAX_CERT_VALIDITY_DAYS} days "
                        "for TLS leaf certificates via ACME/SPIFFE."
                    ),
                    file_path=file_path,
                    line=270,
                    frameworks=(
                        FrameworkControl(FW_PCI_DSS, "Req.3.6.1.2", "Defined cryptoperiods and timely key rotation"),
                        FrameworkControl(FW_SOC2, "CC6.1", "Automated key and certificate lifecycle enforcement"),
                        FrameworkControl(FW_HIPAA, "164.312(a)(2)(iv)", "Periodic rotation of ePHI encryption keys"),
                    ),
                )
            )

        # PQ-CBOM-012: Zero-Downtime PQC Cutover & MTU Fragmentation Validation
        if not mtu_validated or not cutover_telemetry:
            findings.append(
                Finding(
                    rule_id="PQ-CBOM-012",
                    domain=DOMAIN_NAME,
                    title="Zero-Downtime PQC Cutover Telemetry or Handshake MTU Validation Missing",
                    severity=Severity.MEDIUM,
                    resource=f"hsm/{hsm_name}",
                    message=(
                        f"PQC cutover readiness on '{hsm_name}' is incomplete: "
                        f"pqc_handshake_mtu_validated={mtu_validated}, dual_stack_cutover_telemetry={cutover_telemetry}."
                    ),
                    remediation=(
                        "Validate Path MTU / ClientHello multi-packet handling for ML-KEM-768 (~1.2 KB shares) "
                        "across middleboxes and deploy dual-stack handshake telemetry before global cutover."
                    ),
                    file_path=file_path,
                    line=275,
                    frameworks=(
                        FrameworkControl(FW_EU_DORA, "Art.25", "Pre-production operational resilience testing"),
                        FrameworkControl(FW_SOC2, "CC8.1", "Validated zero-downtime cryptographic change rollout"),
                    ),
                )
            )

    return findings
