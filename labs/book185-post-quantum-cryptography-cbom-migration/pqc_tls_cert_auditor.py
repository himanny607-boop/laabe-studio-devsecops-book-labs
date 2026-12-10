#!/usr/bin/env python3
"""
pqc_tls_cert_auditor.py — Zero-Dependency Post-Quantum TLS 1.3 & Certificate Readiness Auditor.

Part of Book185_EN: Post-Quantum Cryptography Migration & CBOM Engineering
Ecosystem mapping: LS-103 (PostQuantumPQCReadinessGuard Pro) | tool_213 | LS-100 ($699 Crown Suite)

Implements 20 deterministic audit rules (PQCTLS-001 through PQCTLS-020) using only
the Python 3.11+ standard library. Evaluates TLS 1.3 posture, NIST FIPS 203 hybrid
ML-KEM key exchange groups, certificate lifetimes, RSA/ECDSA sunset risk, OCSP/CT
hygiene, composite ML-DSA/SLH-DSA PKI readiness, and MTU/KeyShare fragmentation safety.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

TOOL_ID = "tool_213"
ENGINE_NAME = "pqc_tls_cert_auditor"
ENGINE_VERSION = "1.0.0"

SEVERITY_WEIGHTS: dict[str, int] = {
    "CRITICAL": 18,
    "HIGH": 10,
    "MEDIUM": 5,
    "LOW": 2,
    "INFO": 0,
}

STANDARD_HYBRID_GROUPS: set[str] = {
    "X25519MLKEM768",
    "SecP256r1MLKEM768",
    "SecP384r1MLKEM1024",
    "MLKEM768",
    "MLKEM1024",
    "MLKEM512",
}

DEPRECATED_DRAFT_GROUPS: set[str] = {
    "X25519Kyber768Draft00",
    "X25519Kyber512Draft00",
    "P256Kyber768Draft00",
    "Kyber768",
    "Kyber1024",
    "Kyber512",
}

LEGACY_PROTOCOLS: set[str] = {"SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1", "TLS1.0", "TLS1.1"}

WEAK_CIPHER_TOKENS: tuple[str, ...] = (
    "RC4",
    "3DES",
    "DES-CBC",
    "EXPORT",
    "NULL",
    "MD5",
    "CBC",
    "TLS_RSA_WITH_",
)

WEAK_HASH_ALGS: set[str] = {"MD5", "SHA1", "SHA-1", "SHA1WITHRSA", "MD5WITHRSA"}

PQC_SIGNATURE_ALGS: set[str] = {
    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87",
    "SLH-DSA-SHA2-128s",
    "SLH-DSA-SHA2-128f",
    "SLH-DSA-SHA2-192s",
    "SLH-DSA-SHA2-256s",
    "SLH-DSA-SHAKE-256s",
    "MLDSA65-ECDSA-P256",
    "MLDSA87-ECDSA-P384",
    "COMPOSITE-ML-DSA-65",
    "COMPOSITE-ML-DSA-87",
}


@dataclass(frozen=True)
class RuleSpec:
    rule_id: str
    title: str
    severity: str
    category: str
    remediation: str


RULE_CATALOG: dict[str, RuleSpec] = {
    "PQCTLS-001": RuleSpec(
        rule_id="PQCTLS-001",
        title="Legacy SSL/TLS Protocol Version Enabled (SSLv3/TLS 1.0/TLS 1.1)",
        severity="CRITICAL",
        category="Protocol Downgrade",
        remediation="Disable SSLv2, SSLv3, TLS 1.0, and TLS 1.1 across all edge load balancers and ingress controllers.",
    ),
    "PQCTLS-002": RuleSpec(
        rule_id="PQCTLS-002",
        title="TLS 1.3 Not Enforced as Minimum Protocol for PQC Hybrid Handshake",
        severity="HIGH",
        category="Protocol Downgrade",
        remediation="Enforce TLS 1.3 as the minimum protocol version on PQC-protected listeners to prevent classical TLS 1.2 downgrade.",
    ),
    "PQCTLS-003": RuleSpec(
        rule_id="PQCTLS-003",
        title="Missing Standardized NIST FIPS 203 ML-KEM Hybrid Key Exchange Group",
        severity="CRITICAL",
        category="Hybrid Key Exchange",
        remediation="Enable standardized hybrid groups such as X25519MLKEM768 or SecP256r1MLKEM768 (RFC 9794 / FIPS 203).",
    ),
    "PQCTLS-004": RuleSpec(
        rule_id="PQCTLS-004",
        title="Classical Key Exchange Prioritized Ahead of Hybrid ML-KEM Group",
        severity="HIGH",
        category="Hybrid Key Exchange",
        remediation="Place X25519MLKEM768 or SecP256r1MLKEM768 first in the server supported_groups preference order.",
    ),
    "PQCTLS-005": RuleSpec(
        rule_id="PQCTLS-005",
        title="Deprecated Pre-Standard Kyber Draft Group Configured",
        severity="MEDIUM",
        category="Standards Compliance",
        remediation="Replace draft Kyber codepoints (e.g., X25519Kyber768Draft00) with finalized FIPS 203 ML-KEM groups (X25519MLKEM768).",
    ),
    "PQCTLS-006": RuleSpec(
        rule_id="PQCTLS-006",
        title="Weak or Non-AEAD Cipher Suite Configured",
        severity="HIGH",
        category="Cipher Hygiene",
        remediation="Restrict cipher suites to TLS 1.3 AEAD suites (TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256).",
    ),
    "PQCTLS-007": RuleSpec(
        rule_id="PQCTLS-007",
        title="RSA Leaf Key Exposed to Classical/Quantum Sunset (< 3072-bit or Unplanned RSA-2048)",
        severity="HIGH",
        category="Asymmetric Key Strength",
        remediation="Eliminate RSA-1024 immediately, migrate RSA-2048 to ECDSA P-384 / dual-cert PQC, and plan composite ML-DSA transition.",
    ),
    "PQCTLS-008": RuleSpec(
        rule_id="PQCTLS-008",
        title="Classical-Only Certificate Without PQC Dual-Cert or Composite Migration Readiness",
        severity="MEDIUM",
        category="Certificate Agility",
        remediation="Enable dual-certificate serving or document a composite ML-DSA/ECDSA certificate profile in PKI automation.",
    ),
    "PQCTLS-009": RuleSpec(
        rule_id="PQCTLS-009",
        title="Weak Certificate Signature Hash Algorithm (MD5 or SHA-1)",
        severity="CRITICAL",
        category="Hash Integrity",
        remediation="Re-issue certificates signed with SHA-384 or SHA-512 (or ML-DSA intrinsic hashing).",
    ),
    "PQCTLS-010": RuleSpec(
        rule_id="PQCTLS-010",
        title="Excessive Leaf Certificate Lifetime (> 90 Days)",
        severity="HIGH",
        category="Certificate Lifecycle",
        remediation="Reduce leaf certificate validity to <= 90 days (target <= 47 days) via automated ACME renewal.",
    ),
    "PQCTLS-011": RuleSpec(
        rule_id="PQCTLS-011",
        title="OCSP Stapling Disabled on Public TLS Listener",
        severity="MEDIUM",
        category="Revocation Hygiene",
        remediation="Enable OCSP stapling and short-lived certificates to eliminate client-side revocation latency and privacy leaks.",
    ),
    "PQCTLS-012": RuleSpec(
        rule_id="PQCTLS-012",
        title="Certificate Transparency (SCT) Verification Missing",
        severity="MEDIUM",
        category="Transparency & Monitoring",
        remediation="Require embedded SCTs or TLS extension SCT delivery for all publicly trusted leaf certificates.",
    ),
    "PQCTLS-013": RuleSpec(
        rule_id="PQCTLS-013",
        title="Root/Intermediate PKI Lacks Composite ML-DSA or SLH-DSA Readiness",
        severity="MEDIUM",
        category="PKI Modernization",
        remediation="Establish a parallel FIPS 204 (ML-DSA) / FIPS 205 (SLH-DSA) private root CA hierarchy for enterprise services.",
    ),
    "PQCTLS-014": RuleSpec(
        rule_id="PQCTLS-014",
        title="Hybrid TLS ClientHello MTU / KeyShare Fragmentation Unvalidated",
        severity="HIGH",
        category="Network Reliability",
        remediation="Validate middleboxes, DPI firewalls, and TCP MSS/PMTUD for ~1.5 KB+ ML-KEM hybrid ClientHello messages.",
    ),
    "PQCTLS-015": RuleSpec(
        rule_id="PQCTLS-015",
        title="TLS Session Ticket Key Rotation Exceeds 24 Hours or Disabled",
        severity="MEDIUM",
        category="Forward Secrecy",
        remediation="Rotate TLS session ticket encryption keys (STEK) every <= 24 hours (ideally 4-12 hours) to preserve forward secrecy.",
    ),
    "PQCTLS-016": RuleSpec(
        rule_id="PQCTLS-016",
        title="TLS 1.3 0-RTT Early Data Enabled Without Replay Protection",
        severity="HIGH",
        category="Replay Resistance",
        remediation="Disable 0-RTT early data on non-idempotent endpoints or enforce strict single-use anti-replay strike registers.",
    ),
    "PQCTLS-017": RuleSpec(
        rule_id="PQCTLS-017",
        title="Missing or Weak HTTP Strict-Transport-Security (HSTS) Policy",
        severity="LOW",
        category="Transport Hardening",
        remediation="Set Strict-Transport-Security max-age >= 31536000 (1 year) with includeSubDomains.",
    ),
    "PQCTLS-018": RuleSpec(
        rule_id="PQCTLS-018",
        title="Wildcard Certificate Deployed on High-Sensitivity PQC Boundary",
        severity="MEDIUM",
        category="Blast Radius Control",
        remediation="Issue dedicated single-FQDN certificates per microservice or sensitive ingress to limit private key blast radius.",
    ),
    "PQCTLS-019": RuleSpec(
        rule_id="PQCTLS-019",
        title="Unconstrained Classical Root CA Trust Store",
        severity="MEDIUM",
        category="Trust Anchor Governance",
        remediation="Curate and pin minimal trust stores (<= 50 CAs for internal mTLS; explicit trust anchor pinning for critical links).",
    ),
    "PQCTLS-020": RuleSpec(
        rule_id="PQCTLS-020",
        title="Automated Certificate Renewal Pipeline (ACME/PKI) Not Enabled",
        severity="HIGH",
        category="Operational Agility",
        remediation="Enable zero-touch ACME / cert-manager / SPIRE rotation before migrating to larger PQC certificate chains.",
    ),
}


@dataclass
class TLSFinding:
    rule_id: str
    severity: str
    title: str
    category: str
    endpoint: str
    evidence: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class TLSAuditReport:
    tool_id: str
    engine: str
    version: str
    generated_at: str
    endpoints_audited: int
    score: int
    grade: str
    severity_counts: dict[str, int]
    findings: list[TLSFinding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool_id": self.tool_id,
            "engine": self.engine,
            "version": self.version,
            "generated_at": self.generated_at,
            "endpoints_audited": self.endpoints_audited,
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


def _make_finding(rule_id: str, endpoint: str, evidence: str) -> TLSFinding:
    spec = RULE_CATALOG[rule_id]
    return TLSFinding(
        rule_id=spec.rule_id,
        severity=spec.severity,
        title=spec.title,
        category=spec.category,
        endpoint=endpoint,
        evidence=evidence,
        remediation=spec.remediation,
    )


def audit_tls_endpoint(config: dict[str, Any]) -> list[TLSFinding]:
    """Evaluate a single TLS endpoint dictionary against PQCTLS-001..PQCTLS-020."""
    findings: list[TLSFinding] = []
    endpoint = str(config.get("endpoint", "unknown-endpoint"))

    protocols = [str(p) for p in config.get("protocols", [])]
    min_protocol = str(config.get("min_protocol", ""))
    groups = [str(g) for g in config.get("key_exchange_groups", [])]
    ciphers = [str(c) for c in config.get("cipher_suites", [])]
    cert = config.get("certificate", {}) if isinstance(config.get("certificate"), dict) else {}

    # PQCTLS-001: Legacy SSL/TLS protocols enabled
    bad_protos = [p for p in protocols if p in LEGACY_PROTOCOLS]
    if bad_protos or min_protocol in LEGACY_PROTOCOLS:
        findings.append(
            _make_finding(
                "PQCTLS-001",
                endpoint,
                f"Legacy protocols detected: protocols={bad_protos}, min_protocol={min_protocol!r}",
            )
        )

    # PQCTLS-002: TLS 1.3 not enforced as minimum protocol
    normalized_min = min_protocol.upper().replace("V", "")
    has_tls13 = any("1.3" in p for p in protocols) or "1.3" in normalized_min
    if not has_tls13 or "1.3" not in normalized_min:
        findings.append(
            _make_finding(
                "PQCTLS-002",
                endpoint,
                f"TLS 1.3 not enforced as minimum: min_protocol={min_protocol!r}, protocols={protocols}",
            )
        )

    # PQCTLS-003: Missing standardized NIST FIPS 203 hybrid ML-KEM group
    std_hybrids_present = [g for g in groups if g in STANDARD_HYBRID_GROUPS]
    if not std_hybrids_present:
        findings.append(
            _make_finding(
                "PQCTLS-003",
                endpoint,
                f"No standardized FIPS 203 ML-KEM group found in key_exchange_groups={groups}",
            )
        )

    # PQCTLS-004: Classical group prioritized ahead of hybrid ML-KEM group
    if std_hybrids_present and groups and groups[0] not in STANDARD_HYBRID_GROUPS:
        findings.append(
            _make_finding(
                "PQCTLS-004",
                endpoint,
                f"First preferred group is {groups[0]!r} instead of a standardized ML-KEM hybrid group ({std_hybrids_present})",
            )
        )

    # PQCTLS-005: Deprecated pre-standard Kyber draft group configured
    drafts = [g for g in groups if g in DEPRECATED_DRAFT_GROUPS]
    if drafts:
        findings.append(
            _make_finding(
                "PQCTLS-005",
                endpoint,
                f"Deprecated pre-standard Kyber draft group(s) configured: {drafts}",
            )
        )

    # PQCTLS-006: Weak or non-AEAD cipher suite configured
    weak_ciphers = [
        c for c in ciphers if any(tok in c.upper() for tok in WEAK_CIPHER_TOKENS)
    ]
    if weak_ciphers or not ciphers:
        findings.append(
            _make_finding(
                "PQCTLS-006",
                endpoint,
                f"Weak or missing cipher suites: weak={weak_ciphers}, configured={ciphers}",
            )
        )

    # PQCTLS-007: RSA key size < 3072 or legacy RSA-2048 without sunset waiver
    key_alg = str(cert.get("key_algorithm", "")).upper()
    key_bits = int(cert.get("key_bits", 0) or 0)
    rsa_sunset_plan = bool(cert.get("pqc_migration_plan", False))
    if key_alg == "RSA" and (key_bits < 3072 and not (key_bits >= 2048 and rsa_sunset_plan)):
        findings.append(
            _make_finding(
                "PQCTLS-007",
                endpoint,
                f"RSA leaf key ({key_bits}-bit) fails PQC sunset threshold (rsa_sunset_plan={rsa_sunset_plan})",
            )
        )
    elif key_alg == "RSA" and key_bits < 2048:
        findings.append(
            _make_finding(
                "PQCTLS-007",
                endpoint,
                f"Critically weak RSA-{key_bits} leaf key detected",
            )
        )

    # PQCTLS-008: Classical-only certificate without PQC dual-cert or composite readiness
    sig_alg = str(cert.get("signature_algorithm", ""))
    dual_cert_enabled = bool(cert.get("dual_cert_pqc_enabled", False))
    is_pqc_sig = sig_alg in PQC_SIGNATURE_ALGS or any(
        sig_alg.upper().startswith(prefix) for prefix in ("ML-DSA", "SLH-DSA", "COMPOSITE-ML-DSA")
    )
    if not is_pqc_sig and not dual_cert_enabled:
        findings.append(
            _make_finding(
                "PQCTLS-008",
                endpoint,
                f"Leaf certificate uses classical signature {sig_alg!r} with dual_cert_pqc_enabled=False",
            )
        )

    # PQCTLS-009: Weak certificate signature hash algorithm (MD5/SHA-1)
    sig_hash = str(cert.get("signature_hash", "")).upper()
    if sig_hash in WEAK_HASH_ALGS or any(w in sig_alg.upper() for w in ("MD5", "SHA1", "SHA-1")):
        findings.append(
            _make_finding(
                "PQCTLS-009",
                endpoint,
                f"Weak certificate hash detected: signature_hash={sig_hash!r}, signature_algorithm={sig_alg!r}",
            )
        )

    # PQCTLS-010: Excessive leaf certificate lifetime (> 90 days)
    validity_days = int(cert.get("validity_days", 0) or 0)
    if validity_days <= 0 or validity_days > 90:
        findings.append(
            _make_finding(
                "PQCTLS-010",
                endpoint,
                f"Leaf certificate validity_days={validity_days} violates <= 90-day agility threshold",
            )
        )

    # PQCTLS-011: OCSP stapling disabled on public listener
    is_public = bool(config.get("public_facing", True))
    ocsp_stapling = bool(config.get("ocsp_stapling", False))
    if is_public and not ocsp_stapling:
        findings.append(
            _make_finding(
                "PQCTLS-011",
                endpoint,
                "Public-facing TLS listener has ocsp_stapling=False",
            )
        )

    # PQCTLS-012: Certificate Transparency (SCT) missing on public listener
    ct_sct_present = bool(cert.get("ct_sct_present", False))
    if is_public and not ct_sct_present:
        findings.append(
            _make_finding(
                "PQCTLS-012",
                endpoint,
                "Public-facing leaf certificate lacks embedded/TLS Certificate Transparency SCT",
            )
        )

    # PQCTLS-013: Root/Intermediate PKI lacks composite ML-DSA or SLH-DSA readiness
    pki_pqc_ready = bool(cert.get("ca_pqc_composite_ready", False))
    if not pki_pqc_ready:
        findings.append(
            _make_finding(
                "PQCTLS-013",
                endpoint,
                "Issuing PKI hierarchy has ca_pqc_composite_ready=False (no FIPS 204/205 migration CA)",
            )
        )

    # PQCTLS-014: Hybrid ClientHello MTU / KeyShare fragmentation unvalidated
    client_hello_bytes = int(config.get("estimated_client_hello_bytes", 1600) or 1600)
    mtu_validated = bool(config.get("mtu_fragmentation_validated", False))
    if std_hybrids_present and client_hello_bytes > 1400 and not mtu_validated:
        findings.append(
            _make_finding(
                "PQCTLS-014",
                endpoint,
                f"Hybrid ClientHello (~{client_hello_bytes}B > 1400B) lacks middlebox MTU/PMTUD validation",
            )
        )

    # PQCTLS-015: Session ticket key rotation > 24h or disabled
    ticket_rotation_hours = int(config.get("session_ticket_rotation_hours", 0) or 0)
    session_tickets_enabled = bool(config.get("session_tickets_enabled", True))
    if session_tickets_enabled and (ticket_rotation_hours <= 0 or ticket_rotation_hours > 24):
        findings.append(
            _make_finding(
                "PQCTLS-015",
                endpoint,
                f"TLS session ticket rotation ({ticket_rotation_hours}h) exceeds 24-hour forward-secrecy cap",
            )
        )

    # PQCTLS-016: 0-RTT early data enabled without replay protection
    early_data = bool(config.get("early_data_0rtt_enabled", False))
    anti_replay = bool(config.get("early_data_replay_protection", False))
    if early_data and not anti_replay:
        findings.append(
            _make_finding(
                "PQCTLS-016",
                endpoint,
                "TLS 1.3 0-RTT early data enabled with early_data_replay_protection=False",
            )
        )

    # PQCTLS-017: Missing or weak HSTS header
    hsts_max_age = int(config.get("hsts_max_age_seconds", 0) or 0)
    if is_public and hsts_max_age < 31536000:
        findings.append(
            _make_finding(
                "PQCTLS-017",
                endpoint,
                f"HSTS max-age ({hsts_max_age}s) is below 31536000s (1 year)",
            )
        )

    # PQCTLS-018: Wildcard certificate on high-sensitivity boundary
    is_wildcard = bool(cert.get("is_wildcard", False))
    sensitivity = str(config.get("data_sensitivity", "standard")).lower()
    if is_wildcard and sensitivity in {"high", "critical", "regulated"}:
        findings.append(
            _make_finding(
                "PQCTLS-018",
                endpoint,
                f"Wildcard certificate deployed on {sensitivity!r}-sensitivity PQC boundary",
            )
        )

    # PQCTLS-019: Unconstrained classical root CA trust store
    trust_store_pinned = bool(config.get("trust_store_pinned", False))
    trusted_root_count = int(config.get("trusted_root_ca_count", 150) or 0)
    if not trust_store_pinned and trusted_root_count > 50:
        findings.append(
            _make_finding(
                "PQCTLS-019",
                endpoint,
                f"Unpinned trust store permits {trusted_root_count} root CAs (> 50 threshold)",
            )
        )

    # PQCTLS-020: Automated certificate renewal pipeline not enabled
    auto_renewal = bool(cert.get("auto_renewal_enabled", False))
    if not auto_renewal:
        findings.append(
            _make_finding(
                "PQCTLS-020",
                endpoint,
                "Automated certificate lifecycle renewal (ACME/cert-manager/SPIRE) is disabled",
            )
        )

    return findings


def audit_tls_configs(configs: list[dict[str, Any]]) -> TLSAuditReport:
    """Audit a list of TLS endpoint configurations and compute deterministic score/grade."""
    all_findings: list[TLSFinding] = []
    for cfg in configs:
        all_findings.extend(audit_tls_endpoint(cfg))

    severity_counts: dict[str, int] = {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
    }
    for f in all_findings:
        if f.severity in severity_counts:
            severity_counts[f.severity] += 1

    # Deterministic per-endpoint normalized penalty so multi-endpoint audits remain fair and predictable
    divisor = max(len(configs), 1)
    raw_penalty = sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in all_findings)
    normalized_penalty = round(raw_penalty / divisor)
    score = max(0, min(100, 100 - normalized_penalty))

    return TLSAuditReport(
        tool_id=TOOL_ID,
        engine=ENGINE_NAME,
        version=ENGINE_VERSION,
        generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        endpoints_audited=len(configs),
        score=score,
        grade=compute_grade(score),
        severity_counts=severity_counts,
        findings=all_findings,
    )


def _cli(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="PQCTLS 20-Rule Post-Quantum TLS 1.3 & Certificate Readiness Auditor (tool_213)"
    )
    parser.add_argument("--input", required=True, help="Path to JSON file containing TLS endpoint config(s)")
    parser.add_argument("--json-out", help="Optional path to write JSON audit report")
    args = parser.parse_args(argv)

    try:
        raw = json.loads(Path(args.input).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"[ERROR] Failed to read TLS config JSON: {exc}", file=sys.stderr)
        return 1

    configs = raw if isinstance(raw, list) else raw.get("tls_endpoints", [raw])
    report = audit_tls_configs(configs)
    payload = json.dumps(report.to_dict(), indent=2)
    if args.json_out:
        Path(args.json_out).write_text(payload + "\n", encoding="utf-8")
    else:
        print(payload)
    return 0 if report.score >= 80 and report.severity_counts["CRITICAL"] == 0 else 2


if __name__ == "__main__":
    raise SystemExit(_cli())
