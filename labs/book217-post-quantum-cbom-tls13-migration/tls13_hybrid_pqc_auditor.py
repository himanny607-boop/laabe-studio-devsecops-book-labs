#!/usr/bin/env python3
"""
Pillar II: Hybrid TLS 1.3 (X25519MLKEM768) & Post-Quantum PKI Auditor
=====================================================================
Zero-dependency Python 3.11+ static security auditor for Book217_EN:
"Post-Quantum Cryptography, CBOM & TLS 1.3 Migration Engineering".

Implements 15 deterministic rules (TLSQ-001 through TLSQ-015) inspecting:
  - OpenSSL 3.5+, BoringSSL, Nginx, Envoy, HAProxy, Go/Java TLS profiles (JSON/YAML/conf)
  - TLS protocol downgrade exposure (SSLv3/TLS 1.0/1.1/1.2 fallback)
  - Hybrid PQC key-exchange groups (X25519MLKEM768 / 0x11EC, SecP256r1MLKEM768 / 0x11EB)
  - Deprecated draft Kyber codepoints (0x6399 / X25519Kyber768Draft00)
  - HelloRetryRequest (HRR) amplification & ClientHello/cert-chain MTU fragmentation
  - X.509 certificate chains, OCSP stapling, SCT/HSTS, 0-RTT anti-replay, mTLS & STEK rotation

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
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from pqc_cbom_inventory_auditor import (
    SEVERITY_ORDER,
    AuditFinding,
    parse_simple_yaml_or_json,
)

__version__ = "1.0.0"

STANDARD_HYBRID_GROUPS = {
    "X25519MLKEM768",
    "SECP256R1MLKEM768",
    "SECP384R1MLKEM1024",
    "MLKEM768",
    "MLKEM1024",
    "0X11EC",
    "0X11EB",
    "0X11ED",
}

DRAFT_HYBRID_GROUPS = {
    "X25519KYBER768DRAFT00",
    "X25519KYBER512DRAFT00",
    "P256_KYBER768",
    "0X6399",
    "0XFE31",
    "0XFE32",
}

TLSQ_RULE_CATALOG: Dict[str, Dict[str, Any]] = {
    "TLSQ-001": {
        "title": "Legacy TLS Protocol Fallback Permitted (SSLv3/TLS 1.0/1.1 or Missing TLS 1.3)",
        "severity": "CRITICAL",
        "cwe": "CWE-327",
        "frameworks": ["NIST_SP_800_52_TLS13", "ISO_27001_2022_A8_24", "NSA_CNSA_2_0"],
        "remediation": "Set minVersion to TLSv1.3 (or disable SSLv3/TLS 1.0/1.1 and enable TLS 1.3 for hybrid PQC key exchange).",
    },
    "TLSQ-002": {
        "title": "Missing Standardized Hybrid PQC Key-Exchange Group (X25519MLKEM768 / 0x11EC)",
        "severity": "CRITICAL",
        "cwe": "CWE-327",
        "frameworks": ["NIST_FIPS_203_204_205", "NIST_SP_800_52_TLS13", "NSA_CNSA_2_0"],
        "remediation": "Enable X25519MLKEM768 (IANA 0x11EC) and/or SecP256r1MLKEM768 (0x11EB) in TLS 1.3 supported_groups / ssl_ecdh_curve.",
    },
    "TLSQ-003": {
        "title": "Deprecated Draft Kyber TLS Group Enabled (X25519Kyber768Draft00 / 0x6399)",
        "severity": "HIGH",
        "cwe": "CWE-327",
        "frameworks": ["NIST_FIPS_203_204_205", "NIST_SP_800_52_TLS13"],
        "remediation": "Replace draft Kyber codepoints (0x6399/0xFE31) with finalized NIST FIPS 203 X25519MLKEM768 (0x11EC).",
    },
    "TLSQ-004": {
        "title": "Weak Non-AEAD Cipher Suite or Missing 256-Bit TLS 1.3 AEAD Suite",
        "severity": "HIGH",
        "cwe": "CWE-326",
        "frameworks": ["NIST_SP_800_52_TLS13", "NSA_CNSA_2_0", "ISO_27001_2022_A8_24"],
        "remediation": "Remove CBC/RC4/3DES/NULL/EXPORT suites and prioritize TLS_AES_256_GCM_SHA384 and TLS_CHACHA20_POLY1305_SHA256.",
    },
    "TLSQ-005": {
        "title": "HelloRetryRequest (HRR) Amplification or Classical-First Group Preference",
        "severity": "HIGH",
        "cwe": "CWE-757",
        "frameworks": ["NIST_SP_800_52_TLS13", "NIST_FIPS_203_204_205"],
        "remediation": "Place X25519MLKEM768 first in server preferred key-exchange group order to avoid extra RTT HelloRetryRequest loops and silent classical fallback.",
    },
    "TLSQ-006": {
        "title": "Oversized PQC Handshake / Certificate Chain MTU Fragmentation Hazard",
        "severity": "HIGH",
        "cwe": "CWE-400",
        "frameworks": ["NIST_SP_800_52_TLS13", "EU_DORA_NIS2_BSI"],
        "remediation": "Keep certificate chains <=9000 bytes, enable RFC 8879 TLS certificate compression (brotli/zlib), and verify TCP initcwnd >= 10.",
    },
    "TLSQ-007": {
        "title": "Classical-Only X.509 Certificate Chain Without PQC/Composite Transition Plan",
        "severity": "HIGH",
        "cwe": "CWE-295",
        "frameworks": ["NIST_FIPS_203_204_205", "NSA_CNSA_2_0", "EU_DORA_NIS2_BSI"],
        "remediation": "Shorten classical leaf lifetimes (<=90d) and register a dual-track ML-DSA-65/87, SLH-DSA, Catalyst, or Composite PKI migration plan.",
    },
    "TLSQ-008": {
        "title": "TLS 1.3 0-RTT Early Data Enabled Without Anti-Replay Protection",
        "severity": "MEDIUM",
        "cwe": "CWE-294",
        "frameworks": ["NIST_SP_800_52_TLS13", "ISO_27001_2022_A8_24"],
        "remediation": "Disable 0-RTT early data on state-changing routes or enforce strict single-use anti-replay tokens and idempotent method filtering.",
    },
    "TLSQ-009": {
        "title": "Mutual TLS (mTLS) Disabled or Optional on High-Trust East-West/B2B Endpoint",
        "severity": "HIGH",
        "cwe": "CWE-287",
        "frameworks": ["ISO_27001_2022_A8_24", "NIST_SP_800_52_TLS13", "NSA_CNSA_2_0"],
        "remediation": "Set clientAuth/mtlsMode to 'require' on internal service, B2B, and administrative TLS listeners.",
    },
    "TLSQ-010": {
        "title": "Missing OCSP Stapling or Oversized Unpartitioned CRL Revocation Risk",
        "severity": "MEDIUM",
        "cwe": "CWE-299",
        "frameworks": ["NIST_SP_800_52_TLS13", "EU_DORA_NIS2_BSI"],
        "remediation": "Enable OCSP stapling or short-lived automated certificates (ACME <=7d) to avoid multi-megabyte PQC CRL bloat.",
    },
    "TLSQ-011": {
        "title": "Missing HSTS Preload/Max-Age or Certificate Transparency (SCT) on Public Edge",
        "severity": "HIGH",
        "cwe": "CWE-319",
        "frameworks": ["NIST_SP_800_52_TLS13", "ISO_27001_2022_A8_24"],
        "remediation": "Configure Strict-Transport-Security with max-age >= 31536000 (1 year) and require SCT verification on public HTTPS edges.",
    },
    "TLSQ-012": {
        "title": "Insecure Upstream/Backend TLS Verification Disabled on Edge Proxy",
        "severity": "CRITICAL",
        "cwe": "CWE-295",
        "frameworks": ["ISO_27001_2022_A8_24", "NIST_SP_800_52_TLS13", "NSA_CNSA_2_0"],
        "remediation": "Enable upstream TLS verification (proxy_ssl_verify on, insecureSkipVerify=false) with pinned internal CA trust bundles.",
    },
    "TLSQ-013": {
        "title": "Static or Missing TLS Session Ticket Key (STEK) Rotation Breaking Forward Secrecy",
        "severity": "HIGH",
        "cwe": "CWE-324",
        "frameworks": ["NIST_SP_800_52_TLS13", "NSA_CNSA_2_0"],
        "remediation": "Rotate TLS session ticket encryption keys at least every 24 hours or disable stateless session tickets for HNDL-sensitive endpoints.",
    },
    "TLSQ-014": {
        "title": "Outdated TLS Cryptographic Runtime Lacking Native FIPS 203/204 Support",
        "severity": "MEDIUM",
        "cwe": "CWE-1104",
        "frameworks": ["NIST_FIPS_203_204_205", "EU_DORA_NIS2_BSI"],
        "remediation": "Upgrade cryptographic runtime to OpenSSL >=3.5, Go >=1.24, BoringSSL (2024-10+), or Java >=24 / BouncyCastle >=1.79.",
    },
    "TLSQ-015": {
        "title": "Missing Negotiated Hybrid Group & Downgrade Telemetry Logging",
        "severity": "MEDIUM",
        "cwe": "CWE-778",
        "frameworks": ["NIST_SP_800_52_TLS13", "EU_DORA_NIS2_BSI"],
        "remediation": "Log negotiated TLS key-exchange group ($ssl_curve / tls.negotiated_group) and HelloRetryRequest counts to detect silent downgrade attacks.",
    },
}


def _make_tlsq_finding(
    rule_id: str,
    message: str,
    resource: str,
    file_path: str,
    metadata: Optional[Dict[str, Any]] = None,
) -> AuditFinding:
    spec = TLSQ_RULE_CATALOG[rule_id]
    return AuditFinding(
        rule_id=rule_id,
        pillar="PILLAR_II_TLS13",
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


def _norm_list(val: Any) -> List[str]:
    if isinstance(val, list):
        return [str(x).strip() for x in val if str(x).strip()]
    if isinstance(val, str):
        return [p.strip() for p in re.split(r"[:,\s]+", val) if p.strip()]
    return []


def _parse_semver(ver: str) -> Tuple[int, int]:
    nums = re.findall(r"\d+", str(ver))
    if not nums:
        return (0, 0)
    if len(nums) == 1:
        return (int(nums[0]), 0)
    return (int(nums[0]), int(nums[1]))


def parse_nginx_or_openssl_conf(content: str, file_path: str) -> Dict[str, Any]:
    """Extract normalized TLS profile dictionary from raw Nginx/HAProxy/OpenSSL config text."""
    profile: Dict[str, Any] = {
        "kind": "TLSProfile",
        "name": Path(file_path).name,
        "exposure": "public",
    }
    proto_m = re.search(r"ssl_protocols\s+([^;]+);", content)
    if proto_m:
        profile["protocols"] = proto_m.group(1).split()
    groups_m = re.search(r"(?:ssl_ecdh_curve|Groups)\s*=?\s*([^;\n]+)", content)
    if groups_m:
        profile["supportedGroups"] = [
            g.strip() for g in re.split(r"[:,\s]+", groups_m.group(1)) if g.strip()
        ]
    ciphers_m = re.search(r"(?:ssl_ciphers|Ciphersuites)\s*=?\s*['\"]?([^;'\n\"]+)", content)
    if ciphers_m:
        profile["cipherSuites"] = [
            c.strip() for c in re.split(r"[:,\s]+", ciphers_m.group(1)) if c.strip()
        ]
    if re.search(r"ssl_early_data\s+on\s*;", content):
        profile["earlyData0RTT"] = True
        profile["replayProtection"] = "Early-Data" in content and "425" in content
    if re.search(r"proxy_ssl_verify\s+off\s*;", content):
        profile["upstreamTlsVerify"] = False
    elif re.search(r"proxy_ssl_verify\s+on\s*;", content):
        profile["upstreamTlsVerify"] = True
    if re.search(r"ssl_stapling\s+on\s*;", content):
        profile["ocspStapling"] = True
    elif re.search(r"ssl_stapling\s+off\s*;", content):
        profile["ocspStapling"] = False
    hsts_m = re.search(r"Strict-Transport-Security[^;\n]*max-age=(\d+)", content, re.IGNORECASE)
    if hsts_m:
        profile["hstsMaxAge"] = int(hsts_m.group(1))
    if re.search(r"ssl_session_tickets\s+on\s*;", content):
        profile["sessionTickets"] = True
        if "ssl_session_ticket_key" not in content:
            profile["ticketRotationHours"] = 0
    if "$ssl_curve" in content or "tls.negotiated_group" in content:
        profile["logNegotiatedGroup"] = True
    return profile


def audit_tls_profile(doc: Dict[str, Any], file_path: str = "<memory>") -> List[AuditFinding]:
    """Audit a single parsed TLS 1.3 / PKI configuration document against TLSQ-001..TLSQ-015."""
    findings: List[AuditFinding] = []
    if not isinstance(doc, dict):
        return findings

    # Support wrapper with multiple endpoints/listeners
    if isinstance(doc.get("endpoints"), list):
        for ep in doc["endpoints"]:
            if isinstance(ep, dict):
                findings.extend(audit_tls_profile(ep, file_path))
        return findings

    is_tls_doc = (
        str(doc.get("kind", "")).lower() in ("tlsprofile", "tlsconfig", "edgegateway", "envoytls", "nginxtls")
        or doc.get("artifactType") == "tls"
        or any(
            k in doc
            for k in (
                "supportedGroups",
                "protocols",
                "minVersion",
                "cipherSuites",
                "certificateChain",
                "upstreamTlsVerify",
                "insecureSkipVerify",
            )
        )
    )
    if not is_tls_doc:
        return findings

    resource = str(doc.get("name") or doc.get("endpoint") or Path(file_path).name)

    # TLSQ-001: Legacy protocol fallback / missing TLS 1.3
    protocols = [p.upper() for p in _norm_list(doc.get("protocols", []))]
    min_ver = str(doc.get("minVersion", "")).upper()
    legacy_protos = {"SSLV2", "SSLV3", "TLSV1", "TLSV1.0", "TLSV1.1", "TLS1.0", "TLS1.1"}
    has_legacy = any(p in legacy_protos for p in protocols) or min_ver in legacy_protos
    lacks_tls13 = (bool(protocols) and not any("1.3" in p for p in protocols)) or (
        min_ver in ("TLSV1.2", "TLS1.2") and doc.get("maxVersion", "").upper() in ("TLSV1.2", "TLS1.2")
    )
    if has_legacy or lacks_tls13:
        findings.append(
            _make_tlsq_finding(
                "TLSQ-001",
                f"Endpoint '{resource}' permits legacy protocols ({protocols or [min_ver]}) or fails to enable TLS 1.3.",
                resource=resource,
                file_path=file_path,
                metadata={"protocols": protocols, "minVersion": min_ver},
            )
        )

    # TLSQ-002 & TLSQ-003 & TLSQ-005: Hybrid PQC groups, draft groups, and HRR ordering
    groups_raw = _norm_list(doc.get("supportedGroups") or doc.get("keyExchangeGroups") or [])
    groups_upper = [g.upper() for g in groups_raw]
    has_std_hybrid = any(g in STANDARD_HYBRID_GROUPS for g in groups_upper)
    draft_found = [g for g in groups_upper if g in DRAFT_HYBRID_GROUPS]

    if "supportedGroups" in doc or "keyExchangeGroups" in doc or protocols:
        if not has_std_hybrid:
            findings.append(
                _make_tlsq_finding(
                    "TLSQ-002",
                    f"Endpoint '{resource}' lacks standardized FIPS 203 hybrid key exchange (X25519MLKEM768 / 0x11EC); configured groups={groups_raw}.",
                    resource=resource,
                    file_path=file_path,
                    metadata={"supportedGroups": groups_raw},
                )
            )
    if draft_found:
        findings.append(
            _make_tlsq_finding(
                "TLSQ-003",
                f"Endpoint '{resource}' enables deprecated draft Kyber group(s) {draft_found}; migrate to standardized X25519MLKEM768 (0x11EC).",
                resource=resource,
                file_path=file_path,
                metadata={"draftGroups": draft_found},
            )
        )

    # TLSQ-005: HRR amplification / classical-first ordering
    if has_std_hybrid and groups_upper:
        first_group = groups_upper[0]
        prefer_server = bool(doc.get("preferServerGroups", True))
        if prefer_server and first_group not in STANDARD_HYBRID_GROUPS:
            findings.append(
                _make_tlsq_finding(
                    "TLSQ-005",
                    f"Endpoint '{resource}' prioritizes classical group '{groups_raw[0]}' ahead of hybrid PQC group, triggering HelloRetryRequest loops or classical downgrade.",
                    resource=resource,
                    file_path=file_path,
                    metadata={"firstGroup": groups_raw[0], "supportedGroups": groups_raw},
                )
            )

    # TLSQ-004: Weak cipher suites / missing 256-bit AEAD
    ciphers = [c.upper() for c in _norm_list(doc.get("cipherSuites", []))]
    if ciphers:
        weak_tokens = ("CBC", "RC4", "3DES", "DES", "NULL", "EXPORT", "MD5", "SHA1", "TLS_RSA_")
        weak_found = [c for c in ciphers if any(tok in c for tok in weak_tokens)]
        has_256_aead = any(
            c in ("TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256")
            or ("AES_256_GCM" in c or "CHACHA20_POLY1305" in c)
            for c in ciphers
        )
        if weak_found or not has_256_aead:
            findings.append(
                _make_tlsq_finding(
                    "TLSQ-004",
                    f"Endpoint '{resource}' has weak cipher suites ({weak_found}) or lacks 256-bit TLS 1.3 AEAD suite (TLS_AES_256_GCM_SHA384).",
                    resource=resource,
                    file_path=file_path,
                    metadata={"weakCiphers": weak_found, "has256Aead": has_256_aead},
                )
            )

    # TLSQ-006: MTU / Certificate-chain fragmentation hazard
    cert_chain_bytes = int(doc.get("certificateChainBytes", 0) or 0)
    cert_compression = bool(doc.get("tlsCertCompression", False))
    tcp_initcwnd = int(doc.get("tcpInitCwnd", 10) or 10)
    client_hello_bytes = int(doc.get("clientHelloBytes", 0) or 0)
    if (cert_chain_bytes > 9000 and not cert_compression) or tcp_initcwnd < 10 or (
        client_hello_bytes > 4096 and not doc.get("middleboxFallbackTested", False)
    ):
        findings.append(
            _make_tlsq_finding(
                "TLSQ-006",
                f"Endpoint '{resource}' faces PQC handshake MTU/IW10 fragmentation risk (certChainBytes={cert_chain_bytes}, compression={cert_compression}, tcpInitCwnd={tcp_initcwnd}).",
                resource=resource,
                file_path=file_path,
                metadata={
                    "certificateChainBytes": cert_chain_bytes,
                    "tlsCertCompression": cert_compression,
                    "tcpInitCwnd": tcp_initcwnd,
                },
            )
        )

    # TLSQ-007: Classical-only X.509 certificate chain without PQC transition roadmap
    cert_info = doc.get("certificateChain")
    if isinstance(cert_info, dict):
        leaf_alg = str(cert_info.get("leafAlgorithm", "")).upper()
        ca_alg = str(cert_info.get("intermediateAlgorithm", leaf_alg)).upper()
        leaf_days = int(cert_info.get("leafValidityDays", 90) or 90)
        pqc_pki_plan = str(cert_info.get("pqcSignatureRoadmap", "")).strip()
        is_pqc_sig = any(
            tok in (leaf_alg + " " + ca_alg)
            for tok in ("ML-DSA", "MLDSA", "SLH-DSA", "SLHDSA", "COMPOSITE", "CATALYST")
        )
        if not is_pqc_sig and (leaf_days > 90 or not pqc_pki_plan):
            findings.append(
                _make_tlsq_finding(
                    "TLSQ-007",
                    f"Endpoint '{resource}' uses classical-only certificate chain (leaf='{leaf_alg}', validity={leaf_days}d) without PQC/Composite PKI roadmap.",
                    resource=resource,
                    file_path=file_path,
                    metadata={"leafAlgorithm": leaf_alg, "leafValidityDays": leaf_days},
                )
            )

    # TLSQ-008: 0-RTT early data without anti-replay guardrails
    if bool(doc.get("earlyData0RTT", False)) and not bool(doc.get("replayProtection", False)):
        findings.append(
            _make_tlsq_finding(
                "TLSQ-008",
                f"Endpoint '{resource}' enables TLS 1.3 0-RTT early data without anti-replay protection.",
                resource=resource,
                file_path=file_path,
            )
        )

    # TLSQ-009: mTLS enforcement on internal / east-west / B2B endpoints
    exposure = str(doc.get("exposure", "public")).lower()
    mtls_mode = str(doc.get("mtlsMode", doc.get("clientAuth", ""))).lower()
    if exposure in ("internal", "east-west", "b2b", "admin", "mesh"):
        if mtls_mode not in ("require", "strict", "mandatory", "verify_and_require"):
            findings.append(
                _make_tlsq_finding(
                    "TLSQ-009",
                    f"High-trust '{exposure}' endpoint '{resource}' does not enforce strict mTLS (mtlsMode='{mtls_mode or 'NONE'}').",
                    resource=resource,
                    file_path=file_path,
                    metadata={"exposure": exposure, "mtlsMode": mtls_mode},
                )
            )

    # TLSQ-010: Missing OCSP stapling or oversized CRL risk
    ocsp = doc.get("ocspStapling")
    crl_kb = int(doc.get("crlSizeKB", 0) or 0)
    short_lived_acme = bool(doc.get("shortLivedCerts", False))
    if (ocsp is False and not short_lived_acme) or crl_kb > 2048:
        findings.append(
            _make_tlsq_finding(
                "TLSQ-010",
                f"Endpoint '{resource}' lacks OCSP stapling (ocspStapling={ocsp}) or exposes oversized CRL ({crl_kb} KB).",
                resource=resource,
                file_path=file_path,
                metadata={"ocspStapling": ocsp, "crlSizeKB": crl_kb},
            )
        )

    # TLSQ-011: HSTS & Certificate Transparency SCT on public edge
    if exposure == "public":
        hsts_max_age = doc.get("hstsMaxAge")
        sct_required = doc.get("certificateTransparencySCT")
        issues_11: List[str] = []
        if hsts_max_age is not None and int(hsts_max_age) < 31_536_000:
            issues_11.append(f"hstsMaxAge={hsts_max_age} (<31536000)")
        if hsts_max_age is None and "hstsMaxAge" in doc:
            issues_11.append("hstsMaxAge missing")
        if sct_required is False:
            issues_11.append("certificateTransparencySCT disabled")
        if issues_11:
            findings.append(
                _make_tlsq_finding(
                    "TLSQ-011",
                    f"Public edge '{resource}' downgrade protection gap: {'; '.join(issues_11)}.",
                    resource=resource,
                    file_path=file_path,
                    metadata={"hstsMaxAge": hsts_max_age, "sct": sct_required},
                )
            )

    # TLSQ-012: Insecure upstream/backend TLS verification
    if doc.get("upstreamTlsVerify") is False or doc.get("insecureSkipVerify") is True:
        findings.append(
            _make_tlsq_finding(
                "TLSQ-012",
                f"Edge proxy '{resource}' disables upstream/backend TLS certificate verification (insecureSkipVerify/proxy_ssl_verify off).",
                resource=resource,
                file_path=file_path,
            )
        )

    # TLSQ-013: Session ticket key (STEK) rotation
    if doc.get("sessionTickets") is True:
        rot_hrs = int(doc.get("ticketRotationHours", 0) or 0)
        if rot_hrs <= 0 or rot_hrs > 24:
            findings.append(
                _make_tlsq_finding(
                    "TLSQ-013",
                    f"Endpoint '{resource}' enables TLS session tickets with unsafe STEK rotation ({rot_hrs}h; must be 1..24h).",
                    resource=resource,
                    file_path=file_path,
                    metadata={"ticketRotationHours": rot_hrs},
                )
            )

    # TLSQ-014: Outdated TLS cryptographic runtime engine
    runtime = doc.get("cryptoRuntime")
    if isinstance(runtime, dict):
        eng = str(runtime.get("engine", "")).lower()
        ver = str(runtime.get("version", "0.0"))
        ver_t = _parse_semver(ver)
        outdated = False
        if eng == "openssl" and ver_t < (3, 5):
            outdated = True
        elif eng == "go" and ver_t < (1, 24):
            outdated = True
        elif eng == "java" and ver_t < (24, 0) and not bool(runtime.get("bouncyCastlePqc", False)):
            outdated = True
        elif eng == "boringssl" and ver_t < (2024, 10):
            outdated = True
        if outdated:
            findings.append(
                _make_tlsq_finding(
                    "TLSQ-014",
                    f"Endpoint '{resource}' runs outdated cryptographic engine {eng} {ver} lacking native FIPS 203/204 support.",
                    resource=resource,
                    file_path=file_path,
                    metadata={"engine": eng, "version": ver},
                )
            )

    # TLSQ-015: Missing hybrid key-exchange telemetry / downgrade logging
    if doc.get("logNegotiatedGroup") is False:
        findings.append(
            _make_tlsq_finding(
                "TLSQ-015",
                f"Endpoint '{resource}' does not log negotiated TLS key-exchange groups ($ssl_curve / tls.negotiated_group), blinding downgrade detection.",
                resource=resource,
                file_path=file_path,
            )
        )

    return findings


def audit_tls_file(path: Path) -> List[AuditFinding]:
    content = path.read_text(encoding="utf-8")
    if path.suffix.lower() in (".conf", ".cfg", ".cnf"):
        profile = parse_nginx_or_openssl_conf(content, str(path))
        return audit_tls_profile(profile, str(path))
    docs = parse_simple_yaml_or_json(content)
    results: List[AuditFinding] = []
    for doc in docs:
        results.extend(audit_tls_profile(doc, str(path)))
    return results


def audit_tls_target(target: Path) -> List[AuditFinding]:
    if target.is_file():
        return audit_tls_file(target)
    findings: List[AuditFinding] = []
    for root, dirs, files in os.walk(target):
        dirs[:] = sorted(d for d in dirs if not d.startswith(".") and d != "__pycache__")
        for fname in sorted(files):
            if fname.endswith((".json", ".yaml", ".yml", ".conf", ".cfg", ".cnf")):
                fpath = Path(root) / fname
                try:
                    findings.extend(audit_tls_file(fpath))
                except (OSError, json.JSONDecodeError, ValueError):
                    continue
    return findings


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Pillar II: Hybrid TLS 1.3 & PQC PKI Auditor (TLSQ-001..TLSQ-015)"
    )
    parser.add_argument("--target", required=True, help="TLS config JSON/YAML/conf file or directory")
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

    findings = audit_tls_target(target)
    report = {
        "tool": "tls13_hybrid_pqc_auditor",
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
