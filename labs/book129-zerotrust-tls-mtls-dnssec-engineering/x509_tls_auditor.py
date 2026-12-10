#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Zero-Dependency X.509 & TLS 1.3 Security Auditor (Book129 / LS-61 / tool_101).
Implements rules TLS-001 through TLS-020 using Python 3 standard library only,
including pure-Python ASN.1 DER TLV parsing, PEM decoding, SPKI SHA-256 hashing,
certificate chain verification, and TLS/HSTS/PQC policy analysis.
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import ipaddress
import re
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Tuple


@dataclass
class AuditFinding:
    rule_id: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW, INFO
    domain: str    # TLS, MTLS, DNSSEC, XBND
    target: str
    message: str
    remediation: str
    evidence: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


# ---- Pure-Python ASN.1 DER TLV Parser ----

def parse_der_tlv(data: bytes, offset: int = 0) -> Tuple[int, bytes, int]:
    """Decode a single ASN.1 DER Tag-Length-Value tuple starting at offset."""
    if offset >= len(data):
        raise ValueError("DER buffer truncated at tag")
    tag = data[offset]
    offset += 1
    if offset >= len(data):
        raise ValueError("DER buffer truncated at length")
    first_len = data[offset]
    offset += 1
    if first_len < 0x80:
        length = first_len
    else:
        num_octets = first_len & 0x7F
        if num_octets == 0 or offset + num_octets > len(data):
            raise ValueError("Invalid or indefinite DER length")
        length = int.from_bytes(data[offset : offset + num_octets], "big")
        offset += num_octets
    if offset + length > len(data):
        raise ValueError("DER value exceeds buffer length")
    value = data[offset : offset + length]
    return tag, value, offset + length


def decode_oid(oid_bytes: bytes) -> str:
    """Decode an ASN.1 OBJECT IDENTIFIER value into dotted-decimal form."""
    if not oid_bytes:
        raise ValueError("Empty OID")
    first = oid_bytes[0]
    arcs = [first // 40, first % 40]
    val = 0
    for b in oid_bytes[1:]:
        val = (val << 7) | (b & 0x7F)
        if not (b & 0x80):
            arcs.append(val)
            val = 0
    return ".".join(str(a) for a in arcs)


def decode_pem_blocks(pem_text: str) -> List[Tuple[str, bytes]]:
    """Extract (label, raw_der_bytes) tuples from PEM text."""
    pattern = re.compile(
        r"-----BEGIN ([A-Z0-9 ]+)-----\s*([A-Za-z0-9+/=\s]+?)\s*-----END \1-----",
        re.MULTILINE,
    )
    blocks: List[Tuple[str, bytes]] = []
    for m in pattern.finditer(pem_text):
        label = m.group(1).strip()
        b64 = re.sub(r"\s+", "", m.group(2))
        blocks.append((label, base64.b64decode(b64)))
    return blocks


def compute_spki_pin_sha256(spki_der: bytes) -> str:
    """Compute RFC 7469 / DANE TLSA 3-1-1 SHA-256 fingerprint of SubjectPublicKeyInfo."""
    return hashlib.sha256(spki_der).hexdigest()


WEAK_CIPHER_TOKENS = (
    "NULL", "EXPORT", "DES", "3DES", "RC4", "MD5", "ANON", "ADH", "AECDH",
    "CBC", "IDEA", "SEED", "CAMELLIA128-SHA", "RSA_WITH_AES",
)
DEPRECATED_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1", "TLS1.0", "TLS1.1"}
WEAK_SIG_ALGS = {"md5", "md5withrsa", "sha1", "sha1withrsa", "ecdsa-with-sha1", "dsa-with-sha1"}
PQC_HYBRID_GROUPS = {"X25519MLKEM768", "SecP256r1MLKEM768", "X25519Kyber768Draft00"}
APPROVED_TLS13_CIPHERS = {
    "TLS_AES_256_GCM_SHA384",
    "TLS_CHACHA20_POLY1305_SHA256",
    "TLS_AES_128_GCM_SHA256",
}


def _parse_iso_utc(ts: str) -> datetime.datetime:
    s = ts.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    dt = datetime.datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    return dt.astimezone(datetime.timezone.utc)


def audit_tls_endpoint(
    config: Dict[str, Any],
    now: Optional[datetime.datetime] = None,
) -> List[AuditFinding]:
    """
    Audit a TLS/X.509 endpoint specification against rules TLS-001 through TLS-020.

    Expected config schema (all fields optional with secure-by-default inspection):
      endpoint: str
      protocols: list[str]
      ciphers: list[str]
      key_exchange_groups: list[str]
      early_data_0rtt: bool
      early_data_replay_protection: bool
      ocsp_stapling: bool
      ocsp_must_staple: bool
      hsts_header: str
      ct_sct_count: int
      alpn_protocols: list[str]
      session_ticket_rotation_hours: float
      pem_bundle: str (optional raw PEM text to scan for leaked private keys)
      cert: dict (subject_cn, issuer, san, key_type, key_bits, sig_alg,
                  not_before, not_after, is_ca, path_len, key_usage, ext_key_usage,
                  aki, ski, spki_sha256, self_signed)
      chain: list[dict] (intermediate/root certs with subject_cn, issuer, is_ca,
                         not_after, sig_alg, key_bits, ski, aki)
    """
    now = now or datetime.datetime(2027, 3, 15, 0, 0, 0, tzinfo=datetime.timezone.utc)
    target = str(config.get("endpoint", "unknown-endpoint"))
    findings: List[AuditFinding] = []

    protocols = [str(p) for p in config.get("protocols", [])]
    ciphers = [str(c) for c in config.get("ciphers", [])]
    kex_groups = [str(g) for g in config.get("key_exchange_groups", [])]
    cert = config.get("cert", {}) or {}
    chain = config.get("chain", []) or []

    # TLS-001: Deprecated SSL/TLS protocol versions
    bad_protos = [p for p in protocols if p in DEPRECATED_PROTOCOLS]
    if bad_protos:
        findings.append(AuditFinding(
            rule_id="TLS-001", severity="CRITICAL", domain="TLS", target=target,
            message=f"Deprecated transport protocols enabled: {', '.join(bad_protos)}",
            remediation="Disable SSLv2/SSLv3/TLSv1.0/TLSv1.1 and restrict listeners to TLSv1.3 (or hardened TLSv1.2 fallback).",
            evidence={"protocols": bad_protos},
        ))

    # TLS-002: TLS 1.3 not offered
    if protocols and not any(p in ("TLSv1.3", "TLS1.3") for p in protocols):
        findings.append(AuditFinding(
            rule_id="TLS-002", severity="HIGH", domain="TLS", target=target,
            message="TLS 1.3 is not enabled on this endpoint.",
            remediation="Enable TLSv1.3 with AEAD cipher suites (TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256).",
            evidence={"protocols": protocols},
        ))

    # TLS-003: Weak or non-AEAD / non-PFS cipher suites
    weak_ciphers = []
    for c in ciphers:
        cu = c.upper()
        if any(tok in cu for tok in WEAK_CIPHER_TOKENS):
            weak_ciphers.append(c)
        elif cu not in APPROVED_TLS13_CIPHERS and "ECDHE" not in cu and "DHE" not in cu:
            weak_ciphers.append(c)
    if weak_ciphers:
        findings.append(AuditFinding(
            rule_id="TLS-003", severity="HIGH", domain="TLS", target=target,
            message=f"Weak, CBC, or non-PFS cipher suites configured: {', '.join(weak_ciphers[:5])}",
            remediation="Remove CBC/RC4/3DES/static-RSA suites; permit only TLS 1.3 AEAD and ECDHE-GCM/CHACHA20 suites.",
            evidence={"weak_ciphers": weak_ciphers},
        ))

    # TLS-004: Weak certificate signature algorithm
    sig_alg = str(cert.get("sig_alg", "")).lower().strip()
    if sig_alg and any(w in sig_alg for w in WEAK_SIG_ALGS):
        findings.append(AuditFinding(
            rule_id="TLS-004", severity="CRITICAL", domain="TLS", target=target,
            message=f"Leaf certificate signed with deprecated digest algorithm: {cert.get('sig_alg')}",
            remediation="Reissue leaf certificate using SHA-256 or SHA-384 (ECDSA P-256/P-384 or RSA-PSS).",
            evidence={"sig_alg": cert.get("sig_alg")},
        ))

    # TLS-005: Insufficient asymmetric key strength
    key_type = str(cert.get("key_type", "")).upper()
    key_bits = int(cert.get("key_bits", 0) or 0)
    if key_type == "RSA" and 0 < key_bits < 2048:
        findings.append(AuditFinding(
            rule_id="TLS-005", severity="CRITICAL", domain="TLS", target=target,
            message=f"RSA public key size {key_bits} bits is below 2048-bit minimum.",
            remediation="Rotate to ECDSA P-256/P-384 or RSA >= 3072 bits.",
            evidence={"key_type": key_type, "key_bits": key_bits},
        ))
    elif key_type in ("EC", "ECDSA") and 0 < key_bits < 256:
        findings.append(AuditFinding(
            rule_id="TLS-005", severity="CRITICAL", domain="TLS", target=target,
            message=f"ECDSA curve size {key_bits} bits is below P-256 minimum.",
            remediation="Rotate to NIST P-256 (secp256r1), P-384, or Ed25519.",
            evidence={"key_type": key_type, "key_bits": key_bits},
        ))

    # TLS-006: Certificate expired or not yet valid / expiring soon
    if cert.get("not_before") and cert.get("not_after"):
        nb = _parse_iso_utc(cert["not_before"])
        na = _parse_iso_utc(cert["not_after"])
        if now < nb or now > na:
            findings.append(AuditFinding(
                rule_id="TLS-006", severity="CRITICAL", domain="TLS", target=target,
                message=f"Leaf certificate outside validity window ({cert['not_before']} to {cert['not_after']}).",
                remediation="Trigger automated ACME/PKI renewal immediately and verify system NTP synchronization.",
                evidence={"not_before": cert["not_before"], "not_after": cert["not_after"]},
            ))
        elif (na - now).days < 14:
            findings.append(AuditFinding(
                rule_id="TLS-006", severity="HIGH", domain="TLS", target=target,
                message=f"Leaf certificate expires within {(na - now).days} days.",
                remediation="Ensure automated certificate renewal triggers at <= 30 days remaining.",
                evidence={"days_remaining": (na - now).days},
            ))

        # TLS-007: Excessive certificate lifetime (> 398 days CA/B Forum limit, or > 90 days recommended)
        lifetime_days = (na - nb).days
        if lifetime_days > 398:
            findings.append(AuditFinding(
                rule_id="TLS-007", severity="HIGH", domain="TLS", target=target,
                message=f"Certificate lifetime {lifetime_days} days exceeds CA/B Forum 398-day maximum.",
                remediation="Enforce <= 90-day automated ACME/short-lived issuance.",
                evidence={"lifetime_days": lifetime_days},
            ))

    # TLS-008: Missing Subject Alternative Name (SAN) extension
    sans = [str(s) for s in cert.get("san", [])]
    if cert and not sans:
        findings.append(AuditFinding(
            rule_id="TLS-008", severity="HIGH", domain="TLS", target=target,
            message="Leaf certificate lacks Subject Alternative Name (SAN) entries (RFC 2818/6125 violation).",
            remediation="Populate DNS/IP SAN entries on all leaf certificates; never rely solely on Common Name (CN).",
            evidence={"subject_cn": cert.get("subject_cn")},
        ))

    # TLS-009: Overbroad multi-level or apex wildcard SAN
    bad_wildcards = [s for s in sans if s.count("*") > 1 or s.startswith("*.") and len(s.split(".")) < 3 or s == "*"]
    if bad_wildcards:
        findings.append(AuditFinding(
            rule_id="TLS-009", severity="HIGH", domain="TLS", target=target,
            message=f"Invalid or overbroad wildcard SAN detected: {', '.join(bad_wildcards)}",
            remediation="Replace broad wildcards with explicit per-service SAN hostnames via automated ACME.",
            evidence={"bad_wildcards": bad_wildcards},
        ))

    # TLS-010: Self-signed leaf certificate on production endpoint
    if cert.get("self_signed") is True or (
        cert.get("subject_cn") and cert.get("issuer") and cert.get("subject_cn") == cert.get("issuer") and not cert.get("is_ca")
    ):
        findings.append(AuditFinding(
            rule_id="TLS-010", severity="CRITICAL", domain="TLS", target=target,
            message="Self-signed leaf certificate detected in production TLS config.",
            remediation="Issue leaf certificates from an internal Enterprise CA or trusted public ACME CA.",
            evidence={"subject_cn": cert.get("subject_cn"), "issuer": cert.get("issuer")},
        ))

    # TLS-011: Leaf certificate has CA=TRUE BasicConstraints
    if cert.get("is_ca") is True:
        findings.append(AuditFinding(
            rule_id="TLS-011", severity="CRITICAL", domain="TLS", target=target,
            message="Leaf server certificate erroneously sets BasicConstraints CA:TRUE.",
            remediation="Reissue leaf certificate with BasicConstraints critical, CA:FALSE.",
            evidence={"is_ca": True},
        ))

    # TLS-012: Missing serverAuth Extended Key Usage
    ekus = [str(e) for e in cert.get("ext_key_usage", [])]
    if cert and "serverAuth" not in ekus and "1.3.6.1.5.5.7.3.1" not in ekus:
        findings.append(AuditFinding(
            rule_id="TLS-012", severity="MEDIUM", domain="TLS", target=target,
            message="Leaf certificate omits serverAuth Extended Key Usage (1.3.6.1.5.5.7.3.1).",
            remediation="Include id-kp-serverAuth in EKU for TLS server certificates.",
            evidence={"ext_key_usage": ekus},
        ))

    # TLS-013: OCSP Stapling disabled
    if config.get("ocsp_stapling") is False:
        findings.append(AuditFinding(
            rule_id="TLS-013", severity="MEDIUM", domain="TLS", target=target,
            message="OCSP stapling is disabled, increasing client latency and privacy exposure.",
            remediation="Enable OCSP stapling on edge proxies and configure automated responder caching.",
            evidence={"ocsp_stapling": False},
        ))

    # TLS-014: Missing or weak HSTS header
    hsts = str(config.get("hsts_header", ""))
    if "hsts_header" in config:
        m_age = re.search(r"max-age\s*=\s*(\d+)", hsts, re.IGNORECASE)
        max_age = int(m_age.group(1)) if m_age else 0
        if max_age < 31536000 or "includesubdomains" not in hsts.lower():
            findings.append(AuditFinding(
                rule_id="TLS-014", severity="MEDIUM", domain="TLS", target=target,
                message=f"HSTS policy weak or missing includeSubDomains (max-age={max_age}).",
                remediation="Serve Strict-Transport-Security: max-age=63072000; includeSubDomains; preload.",
                evidence={"hsts_header": hsts},
            ))

    # TLS-015: TLS 1.3 0-RTT early data enabled without anti-replay protection
    if config.get("early_data_0rtt") is True and not config.get("early_data_replay_protection", False):
        findings.append(AuditFinding(
            rule_id="TLS-015", severity="HIGH", domain="TLS", target=target,
            message="TLS 1.3 0-RTT early data enabled without single-use ticket anti-replay guardrails.",
            remediation="Disable 0-RTT for non-idempotent routes or enforce distributed anti-replay caches.",
            evidence={"early_data_0rtt": True, "early_data_replay_protection": False},
        ))

    # TLS-016: Insufficient Certificate Transparency SCT count (< 2)
    if "ct_sct_count" in config and int(config["ct_sct_count"]) < 2:
        findings.append(AuditFinding(
            rule_id="TLS-016", severity="MEDIUM", domain="TLS", target=target,
            message=f"Only {config['ct_sct_count']} Certificate Transparency SCTs present (minimum 2 required).",
            remediation="Embed >= 2 independent CT log SCTs via X.509 extension or TLS extension.",
            evidence={"ct_sct_count": config["ct_sct_count"]},
        ))

    # TLS-017: Broken or weak intermediate certificate chain
    if chain:
        expected_issuer = cert.get("issuer")
        for idx, ca in enumerate(chain):
            if ca.get("is_ca") is False:
                findings.append(AuditFinding(
                    rule_id="TLS-017", severity="HIGH", domain="TLS", target=target,
                    message=f"Chain certificate #{idx + 1} ({ca.get('subject_cn')}) lacks CA:TRUE flag.",
                    remediation="Supply a valid intermediate CA bundle with BasicConstraints CA:TRUE.",
                    evidence={"chain_index": idx, "subject_cn": ca.get("subject_cn")},
                ))
            if expected_issuer and ca.get("subject_cn") and ca.get("subject_cn") != expected_issuer:
                findings.append(AuditFinding(
                    rule_id="TLS-017", severity="HIGH", domain="TLS", target=target,
                    message=f"Certificate chain linkage mismatch: expected issuer '{expected_issuer}', got '{ca.get('subject_cn')}'.",
                    remediation="Order PEM chain leaf -> intermediate -> root with contiguous issuer-subject linkage.",
                    evidence={"expected": expected_issuer, "actual": ca.get("subject_cn")},
                ))
            expected_issuer = ca.get("issuer")

    # TLS-018: Long-lived session ticket encryption key (STEK) rotation (> 24h)
    stek_h = config.get("session_ticket_rotation_hours")
    if stek_h is not None and float(stek_h) > 24.0:
        findings.append(AuditFinding(
            rule_id="TLS-018", severity="MEDIUM", domain="TLS", target=target,
            message=f"TLS session ticket key (STEK) rotates every {stek_h}h, weakening forward secrecy.",
            remediation="Rotate STEK keys every 1–6 hours in volatile memory without writing keys to disk.",
            evidence={"session_ticket_rotation_hours": stek_h},
        ))

    # TLS-019: Post-Quantum Hybrid Key Exchange readiness check
    if kex_groups and not any(g in PQC_HYBRID_GROUPS for g in kex_groups):
        findings.append(AuditFinding(
            rule_id="TLS-019", severity="LOW", domain="TLS", target=target,
            message="No Post-Quantum hybrid key exchange group (e.g., X25519MLKEM768) advertised.",
            remediation="Enable X25519MLKEM768 alongside X25519 to defend against Harvest-Now-Decrypt-Later.",
            evidence={"key_exchange_groups": kex_groups},
        ))

    # TLS-020: Private key material accidentally bundled inside public PEM chain
    pem_bundle = str(config.get("pem_bundle", ""))
    if pem_bundle and re.search(r"-----BEGIN (?:RSA |EC |ENCRYPTED )?PRIVATE KEY-----", pem_bundle):
        findings.append(AuditFinding(
            rule_id="TLS-020", severity="CRITICAL", domain="TLS", target=target,
            message="Private key block detected inside public TLS certificate bundle.",
            remediation="Immediately revoke and rotate the exposed keypair; store private keys in HSM/KMS or 0600 secret stores.",
            evidence={"private_key_exposed": True},
        ))

    return findings


def validate_ip_or_dns_san(san_entry: str) -> Tuple[bool, str]:
    """Validate whether a SAN entry is a well-formed DNS hostname or IP address."""
    if san_entry.startswith("IP:"):
        try:
            ipaddress.ip_address(san_entry[3:])
            return True, "IP"
        except ValueError:
            return False, "INVALID_IP"
    host = san_entry[4:] if san_entry.startswith("DNS:") else san_entry
    if host.startswith("*."):
        host = host[2:]
    if len(host) > 253 or not host:
        return False, "INVALID_DNS"
    labels = host.split(".")
    label_re = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
    if all(label_re.match(lb) for lb in labels):
        return True, "DNS"
    return False, "INVALID_DNS"
