#!/usr/bin/env python3
"""
Book174 Pillar 3 Auditor — PCI-DSS v4.0 / v4.0.1 Compliance-as-Code & Payment Security Architecture.
Companion Tool: LS-96 (PCI-DSS 4.0 ComplianceGuard Pro) / tool_191.
Rules: PCI4-001 through PCI4-020 (20 deterministic zero-dependency compliance rules).
Python 3.11+ standard library only. Never emits bytecode when run with python3 -B.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

TOOL_ID = "tool_191"
SKU_ID = "LS-96"
PRODUCT_NAME = "PCI-DSS 4.0 ComplianceGuard Pro"
PILLAR = "PCI-DSS v4.0.1 Compliance-as-Code"
VERSION = "1.0.0"

RULE_METADATA: dict[str, dict[str, str]] = {
    "PCI4-001": {
        "title": "Req 1.2/1.3 — Unsegmented CDE or Public 0.0.0.0/0 Ingress to Cardholder Data Systems",
        "severity": "CRITICAL",
        "cwe": "CWE-284",
        "remediation": "Isolate the Cardholder Data Environment (CDE) in dedicated private subnets/VPCs and block all 0.0.0.0/0 ingress to CDE hosts and databases.",
    },
    "PCI4-002": {
        "title": "Req 1.3.2/1.4 — Unrestricted Outbound Egress (0.0.0.0/0 Allow-All) from CDE",
        "severity": "HIGH",
        "cwe": "CWE-284",
        "remediation": "Enforce explicit egress allowlists for payment processors and block arbitrary outbound internet connections from the CDE.",
    },
    "PCI4-003": {
        "title": "Req 3.3.1/3.3.2 — Prohibited Post-Authorization Storage of Sensitive Authentication Data (SAD)",
        "severity": "CRITICAL",
        "cwe": "CWE-312",
        "remediation": "Never store CVV/CVC/CAV2, full magnetic stripe track data, or PIN blocks after authorization under any circumstances.",
    },
    "PCI4-004": {
        "title": "Req 3.5.1 — Unencrypted PAN at Rest or Deprecated Cryptographic Algorithm (MD5/SHA-1/DES/3DES)",
        "severity": "CRITICAL",
        "cwe": "CWE-311",
        "remediation": "Protect stored PAN with AES-256-GCM strong cryptography, HMAC-SHA-256 keyed hashes, or vaulted format-preserving tokenization.",
    },
    "PCI4-005": {
        "title": "Req 3.6/3.7 — Missing Cryptographic Key Management Controls (Rotation, Split Knowledge, HSM/KMS)",
        "severity": "HIGH",
        "cwe": "CWE-320",
        "remediation": "Back DEK/KEK encryption with FIPS 140-3 HSM/KMS, enforce annual cryptoperiod rotation, and apply dual-control / split-knowledge procedures.",
    },
    "PCI4-006": {
        "title": "Req 4.2.1 — Weak Transport Encryption (TLS 1.0/1.1, Plaintext HTTP, or Weak Ciphers) for CHD",
        "severity": "CRITICAL",
        "cwe": "CWE-326",
        "remediation": "Enforce TLS 1.2+ (prefer TLS 1.3) with AEAD ciphers (AES-GCM / ChaCha20-Poly1305) across all open public and internal CDE paths.",
    },
    "PCI4-007": {
        "title": "Req 4.2.1.1 — Missing Trusted Certificate Inventory or Self-Signed/Expired TLS Certs in CDE",
        "severity": "HIGH",
        "cwe": "CWE-295",
        "remediation": "Maintain an automated inventory of trusted CA-issued keys/certificates and prohibit self-signed or unverified TLS certificates.",
    },
    "PCI4-008": {
        "title": "Req 6.4.3 (2025-03-31) — Payment Page Client Scripts Missing Inventory, SRI, or Strict CSP",
        "severity": "CRITICAL",
        "cwe": "CWE-829",
        "remediation": "Inventory and authorize every payment page script, enforce Subresource Integrity (integrity=sha384-...), and deploy strict CSP without unsafe-inline/unsafe-eval.",
    },
    "PCI4-009": {
        "title": "Req 6.4.2 (2025-03-31) — Missing Automated Blocking WAF / Technical Solution for Payment Apps",
        "severity": "HIGH",
        "cwe": "CWE-693",
        "remediation": "Deploy an automated technical solution (WAF in active blocking mode, not detection-only) continuously inspecting public payment traffic.",
    },
    "PCI4-010": {
        "title": "Req 7.2.4/7.2.5 — Shared Accounts, Overbroad Privileges, or Stale (> 6 Months) CDE Access Reviews",
        "severity": "HIGH",
        "cwe": "CWE-269",
        "remediation": "Eliminate shared/generic IDs, enforce least-privilege RBAC, and complete documented user & application access reviews at least every 6 months.",
    },
    "PCI4-011": {
        "title": "Req 8.3.6 (2025-03-31) — Password Policy Below 12 Characters or Missing Complexity",
        "severity": "CRITICAL",
        "cwe": "CWE-521",
        "remediation": "Enforce minimum password length >= 12 characters containing both numeric and alphabetic characters for all human CDE accounts.",
    },
    "PCI4-012": {
        "title": "Req 8.4.2 (2025-03-31) — Missing Multi-Factor Authentication (MFA) for All Access into the CDE",
        "severity": "CRITICAL",
        "cwe": "CWE-308",
        "remediation": "Require phishing-resistant MFA (FIDO2/WebAuthn or TOTP/hardware token) for every non-console and administrative access into the CDE.",
    },
    "PCI4-013": {
        "title": "Req 8.3.4/8.2.8 — Weak Lockout Threshold (> 10 Attempts), Lockout Duration (< 30m), or Idle Timeout (> 15m)",
        "severity": "HIGH",
        "cwe": "CWE-307",
        "remediation": "Configure lockout <= 10 invalid attempts for >= 30 minutes (or admin unlock) and idle session timeout <= 15 minutes.",
    },
    "PCI4-014": {
        "title": "Req 10.2/10.5.1 — Insufficient Audit Log Coverage or Retention Below 12 Months (3 Months Online)",
        "severity": "HIGH",
        "cwe": "CWE-778",
        "remediation": "Log all CDE access, admin actions, and auth events; retain audit logs >= 12 months with >= 3 months immediately queryable.",
    },
    "PCI4-015": {
        "title": "Req 10.4.1.1 (2025-03-31) — Missing Automated Audit Log Review & SIEM Alerting",
        "severity": "HIGH",
        "cwe": "CWE-778",
        "remediation": "Deploy automated SIEM correlation and log-review mechanisms to surface CDE anomalies and security control failures daily.",
    },
    "PCI4-016": {
        "title": "Req 10.6.1/10.6.2 — Missing Authenticated NTP / Chrony Time Synchronization Across CDE",
        "severity": "MEDIUM",
        "cwe": "CWE-693",
        "remediation": "Synchronize all CDE hosts via cryptographically authenticated NTP/NTS or Chrony against trusted internal time sources.",
    },
    "PCI4-017": {
        "title": "Req 11.3.1.2 (2025-03-31) — Missing Authenticated Internal Vulnerability Scans or Quarterly ASV Scans",
        "severity": "HIGH",
        "cwe": "CWE-693",
        "remediation": "Execute authenticated internal vulnerability scans and PCI SSC Approved Scanning Vendor (ASV) external scans at least every 90 days.",
    },
    "PCI4-018": {
        "title": "Req 11.6.1 (2025-03-31) — Missing Payment Page HTTP Header & Script Change/Tamper Detection (<= 7d)",
        "severity": "CRITICAL",
        "cwe": "CWE-353",
        "remediation": "Deploy automated change- and tamper-detection evaluating payment page HTTP headers and script contents at least once every 7 days.",
    },
    "PCI4-019": {
        "title": "Req 12.3.1/12.5.2 — Missing Targeted Risk Analysis (TRA) or Annual PCI-DSS Scope Validation",
        "severity": "HIGH",
        "cwe": "CWE-1059",
        "remediation": "Maintain documented Targeted Risk Analyses (TRA) for flexible-frequency requirements and revalidate PCI-DSS scope every 12 months.",
    },
    "PCI4-020": {
        "title": "Req 3.4.1/6.5.3 — Unmasked PAN Display (> First 6 / Last 4) or Live PAN in Non-Prod Test Data",
        "severity": "HIGH",
        "cwe": "CWE-200",
        "remediation": "Mask displayed PAN to at most BIN (first 6) and last 4 digits and prohibit live production PAN inside dev/staging/test environments.",
    },
}

SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
WEAK_CRYPTO = {"NONE", "PLAINTEXT", "MD5", "SHA1", "SHA-1", "DES", "3DES", "RC4", "AES-128-ECB"}
WEAK_TLS = {"TLS1.0", "TLS1.1", "TLS_1_0", "TLS_1_1", "SSLV3", "HTTP", "TLSv1", "TLSv1.1"}
SAD_FIELDS = ("cvv", "cvc", "cav2", "cid", "track1", "track2", "magnetic_stripe", "pin_block", "pinblock")


@dataclass(frozen=True)
class Finding:
    rule_id: str
    pillar: str
    tool_id: str
    sku_id: str
    severity: str
    title: str
    message: str
    file_path: str
    line: int
    cwe: str
    remediation: str
    evidence: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _make_finding(rule_id: str, file_path: str, line: int, message: str, evidence: str = "") -> Finding:
    meta = RULE_METADATA[rule_id]
    return Finding(
        rule_id=rule_id,
        pillar=PILLAR,
        tool_id=TOOL_ID,
        sku_id=SKU_ID,
        severity=meta["severity"],
        title=meta["title"],
        message=message,
        file_path=file_path,
        line=max(1, line),
        cwe=meta["cwe"],
        remediation=meta["remediation"],
        evidence=evidence[:180],
    )


def _find_line(text: str, needle: str) -> int:
    if not needle:
        return 1
    idx = text.find(needle)
    return 1 if idx < 0 else text.count("\n", 0, idx) + 1


def _audit_pci_json(data: dict[str, Any], raw: str, file_path: str) -> list[Finding]:
    findings: list[Finding] = []

    # PCI4-001 & PCI4-002: Network segmentation, ingress, egress
    net = data.get("network", {}) if isinstance(data.get("network"), dict) else {}
    if net:
        if net.get("cdeSegmented") is False:
            findings.append(
                _make_finding("PCI4-001", file_path, _find_line(raw, "cdeSegmented"), "Cardholder Data Environment lacks dedicated network segmentation.", "cdeSegmented=false")
            )
        for rule in net.get("ingressRules", []) if isinstance(net.get("ingressRules"), list) else []:
            if isinstance(rule, dict) and str(rule.get("cidr", "")) in {"0.0.0.0/0", "::/0"} and rule.get("targetZone", "cde").lower() == "cde":
                port = rule.get("port", "any")
                if port in {22, 3389, 5432, 3306, 1433, 6379, "any", "*"} or rule.get("directToCde") is True:
                    findings.append(
                        _make_finding("PCI4-001", file_path, _find_line(raw, str(rule.get("cidr"))), f"Public ingress {rule.get('cidr')} permitted directly to CDE port {port}.", f"cidr={rule.get('cidr')},port={port}")
                    )
        for erule in net.get("egressRules", []) if isinstance(net.get("egressRules"), list) else []:
            if isinstance(erule, dict) and str(erule.get("cidr", "")) in {"0.0.0.0/0", "::/0"} and str(erule.get("action", "allow")).lower() == "allow":
                findings.append(
                    _make_finding("PCI4-002", file_path, _find_line(raw, "egressRules"), "Unrestricted outbound 0.0.0.0/0 allow-all egress configured from CDE.", "egress=0.0.0.0/0")
                )

    # PCI4-003, PCI4-004, PCI4-005, PCI4-020: Cardholder Data Storage & Crypto
    chd = data.get("cardholderData", {}) if isinstance(data.get("cardholderData"), dict) else {}
    if chd:
        stored_fields = [str(f).lower() for f in chd.get("storedFields", [])] if isinstance(chd.get("storedFields"), list) else []
        bad_sad = [f for f in stored_fields if any(tok in f for tok in SAD_FIELDS)]
        if bad_sad or chd.get("storeCvvPostAuth") is True or chd.get("storeTrackData") is True:
            findings.append(
                _make_finding("PCI4-003", file_path, _find_line(raw, "cardholderData"), f"Prohibited Sensitive Authentication Data (SAD) stored post-authorization: {', '.join(bad_sad) or 'CVV/Track'}.", ",".join(bad_sad) or "storeSad=true")
            )
        algo = str(chd.get("panEncryptionAlgorithm", "")).upper()
        if chd.get("panEncryptedAtRest") is False or (algo and algo in WEAK_CRYPTO):
            findings.append(
                _make_finding("PCI4-004", file_path, _find_line(raw, "panEncryptionAlgorithm"), f"Stored PAN unencrypted or protected with weak algorithm '{algo or 'NONE'}'.", f"algo={algo},encrypted={chd.get('panEncryptedAtRest')}")
            )
        if chd.get("panMaskingMaxVisibleDigits") is not None and int(chd["panMaskingMaxVisibleDigits"]) > 10:
            findings.append(
                _make_finding("PCI4-020", file_path, _find_line(raw, "panMaskingMaxVisibleDigits"), f"PAN display exposes {chd['panMaskingMaxVisibleDigits']} digits (exceeds Req 3.4.1 first-6/last-4 maximum).", f"visible={chd['panMaskingMaxVisibleDigits']}")
            )
        if chd.get("productionPanInNonProd") is True:
            findings.append(
                _make_finding("PCI4-020", file_path, _find_line(raw, "productionPanInNonProd"), "Live production PAN data detected in non-production test environment (violates Req 6.5.3).", "productionPanInNonProd=true")
            )

    kms = data.get("keyManagement", {}) if isinstance(data.get("keyManagement"), dict) else {}
    if kms:
        rot_days = kms.get("rotationDays")
        if kms.get("hsmBacked") is False or kms.get("splitKnowledgeDualControl") is False or (rot_days is not None and int(rot_days) > 365):
            findings.append(
                _make_finding("PCI4-005", file_path, _find_line(raw, "keyManagement"), f"Key management fails Req 3.6/3.7 (hsmBacked={kms.get('hsmBacked')}, dualControl={kms.get('splitKnowledgeDualControl')}, rotationDays={rot_days}).", f"rotationDays={rot_days}")
            )

    # PCI4-006 & PCI4-007: Transport Security & Cert Inventory
    tls = data.get("transportSecurity", {}) if isinstance(data.get("transportSecurity"), dict) else {}
    if tls:
        min_ver = str(tls.get("minTlsVersion", "")).upper().replace(" ", "")
        ciphers = [str(c).upper() for c in tls.get("ciphers", [])] if isinstance(tls.get("ciphers"), list) else []
        weak_c = [c for c in ciphers if any(w in c for w in ("RC4", "3DES", "DES", "NULL", "EXPORT", "_CBC_"))]
        if min_ver in WEAK_TLS or tls.get("allowPlaintextHttp") is True or weak_c:
            findings.append(
                _make_finding("PCI4-006", file_path, _find_line(raw, "transportSecurity"), f"Weak CHD transport encryption (minTlsVersion={min_ver}, weakCiphers={weak_c}, plaintext={tls.get('allowPlaintextHttp')}).", f"tls={min_ver}")
            )
        if tls.get("certificateInventoryMaintained") is False or tls.get("selfSignedAllowed") is True or tls.get("expiredCertCount", 0) > 0:
            findings.append(
                _make_finding("PCI4-007", file_path, _find_line(raw, "certificateInventoryMaintained"), "Missing trusted TLS certificate inventory, self-signed certs permitted, or expired certs active.", f"selfSigned={tls.get('selfSignedAllowed')}")
            )

    # PCI4-008, PCI4-009, PCI4-018: Payment Page Client-Side Scripts (Req 6.4.3), WAF (Req 6.4.2), Tamper Detection (Req 11.6.1)
    pay_page = data.get("paymentPage", {}) if isinstance(data.get("paymentPage"), dict) else {}
    if pay_page:
        csp = str(pay_page.get("contentSecurityPolicy", ""))
        scripts = pay_page.get("scripts", []) if isinstance(pay_page.get("scripts"), list) else []
        bad_scripts = [
            str(s.get("src", "inline"))
            for s in scripts
            if isinstance(s, dict) and (not s.get("authorized") or not str(s.get("integrity", "")).startswith(("sha256-", "sha384-", "sha512-")))
        ]
        if bad_scripts or not csp or "'unsafe-inline'" in csp or "'unsafe-eval'" in csp or pay_page.get("scriptInventoryMaintained") is False:
            findings.append(
                _make_finding("PCI4-008", file_path, _find_line(raw, "paymentPage"), f"Payment page violates Req 6.4.3 (unauthorized/no-SRI scripts={bad_scripts}, weak/missing CSP).", f"bad_scripts={len(bad_scripts)}")
            )
        waf = pay_page.get("waf", {}) if isinstance(pay_page.get("waf"), dict) else {}
        if waf:
            mode = str(waf.get("mode", "")).lower()
            if waf.get("enabled") is False or mode in {"detect", "monitor", "count", "log-only", ""}:
                findings.append(
                    _make_finding("PCI4-009", file_path, _find_line(raw, "waf"), f"Payment app WAF is disabled or non-blocking (mode='{mode}'); Req 6.4.2 requires active prevention.", f"waf_mode={mode}")
                )
        tamper = pay_page.get("tamperDetection", {}) if isinstance(pay_page.get("tamperDetection"), dict) else {}
        if tamper:
            freq = tamper.get("checkIntervalDays")
            if tamper.get("enabled") is False or tamper.get("monitorsHttpHeaders") is False or (freq is not None and int(freq) > 7):
                findings.append(
                    _make_finding("PCI4-018", file_path, _find_line(raw, "tamperDetection"), f"Payment page Req 11.6.1 tamper detection disabled, skips HTTP headers, or exceeds 7-day interval ({freq}d).", f"intervalDays={freq}")
                )

    # PCI4-010, PCI4-011, PCI4-012, PCI4-013: Identity, Access Control, Password, MFA, Lockout
    iam = data.get("accessControl", {}) if isinstance(data.get("accessControl"), dict) else {}
    if iam:
        rev_days = iam.get("lastAccessReviewDays")
        if iam.get("sharedAccountsPresent") is True or iam.get("leastPrivilegeEnforced") is False or (rev_days is not None and int(rev_days) > 180):
            findings.append(
                _make_finding("PCI4-010", file_path, _find_line(raw, "accessControl"), f"CDE access control fails Req 7.2.4/7.2.5 (sharedAccounts={iam.get('sharedAccountsPresent')}, reviewAge={rev_days}d).", f"reviewDays={rev_days}")
            )
        min_len = iam.get("passwordMinLength")
        if (min_len is not None and int(min_len) < 12) or iam.get("passwordRequiresAlphaNumeric") is False:
            findings.append(
                _make_finding("PCI4-011", file_path, _find_line(raw, "passwordMinLength"), f"Password policy below PCI-DSS 4.0 Req 8.3.6 mandate (minLength={min_len} < 12 or missing alpha+numeric).", f"minLength={min_len}")
            )
        if iam.get("mfaAllCdeAccess") is False or iam.get("mfaRemoteOnly") is True:
            findings.append(
                _make_finding("PCI4-012", file_path, _find_line(raw, "mfaAllCdeAccess"), "MFA is not enforced for all access into the CDE (violates PCI-DSS 4.0 Req 8.4.2).", "mfaAllCdeAccess=false")
            )
        attempts = iam.get("maxInvalidLoginAttempts")
        lock_min = iam.get("lockoutDurationMinutes")
        idle_min = iam.get("idleSessionTimeoutMinutes")
        if (
            (attempts is not None and int(attempts) > 10)
            or (lock_min is not None and int(lock_min) < 30)
            or (idle_min is not None and int(idle_min) > 15)
        ):
            findings.append(
                _make_finding("PCI4-013", file_path, _find_line(raw, "maxInvalidLoginAttempts"), f"Lockout/session controls fail Req 8.3.4/8.2.8 (attempts={attempts}, lockMin={lock_min}, idleMin={idle_min}).", f"attempts={attempts},idle={idle_min}")
            )

    # PCI4-014, PCI4-015, PCI4-016: Logging, SIEM Automation, NTP
    logging_cfg = data.get("logging", {}) if isinstance(data.get("logging"), dict) else {}
    if logging_cfg:
        ret_mo = logging_cfg.get("retentionMonths")
        online_mo = logging_cfg.get("immediatelyAvailableMonths")
        if (ret_mo is not None and int(ret_mo) < 12) or (online_mo is not None and int(online_mo) < 3) or logging_cfg.get("auditLoggingEnabled") is False:
            findings.append(
                _make_finding("PCI4-014", file_path, _find_line(raw, "logging"), f"Audit log retention fails Req 10.5.1 (retentionMonths={ret_mo} < 12 or onlineMonths={online_mo} < 3).", f"retentionMonths={ret_mo}")
            )
        if logging_cfg.get("automatedLogReviewEnabled") is False:
            findings.append(
                _make_finding("PCI4-015", file_path, _find_line(raw, "automatedLogReviewEnabled"), "Automated SIEM audit log review is disabled (violates PCI-DSS 4.0 Req 10.4.1.1).", "automatedLogReviewEnabled=false")
            )
        if logging_cfg.get("authenticatedNtpEnabled") is False:
            findings.append(
                _make_finding("PCI4-016", file_path, _find_line(raw, "authenticatedNtpEnabled"), "CDE time synchronization lacks cryptographic NTP/NTS authentication (Req 10.6.1).", "authenticatedNtpEnabled=false")
            )

    # PCI4-017 & PCI4-019: Vulnerability Scanning & Targeted Risk Analysis (TRA)
    sec_ops = data.get("securityTesting", {}) if isinstance(data.get("securityTesting"), dict) else {}
    if sec_ops:
        asv_days = sec_ops.get("daysSinceLastAsvScan")
        if sec_ops.get("authenticatedInternalScanEnabled") is False or (asv_days is not None and int(asv_days) > 90):
            findings.append(
                _make_finding("PCI4-017", file_path, _find_line(raw, "securityTesting"), f"Vulnerability scanning fails Req 11.3.1.2 (authInternal={sec_ops.get('authenticatedInternalScanEnabled')}, daysSinceASV={asv_days}).", f"asvDays={asv_days}")
            )
    gov = data.get("governance", {}) if isinstance(data.get("governance"), dict) else {}
    if gov:
        scope_days = gov.get("daysSinceScopeValidation")
        if gov.get("targetedRiskAnalysisDocumented") is False or (scope_days is not None and int(scope_days) > 365):
            findings.append(
                _make_finding("PCI4-019", file_path, _find_line(raw, "governance"), f"PCI-DSS 4.0 Req 12.3.1 TRA missing or annual scope validation overdue ({scope_days}d).", f"tra={gov.get('targetedRiskAnalysisDocumented')}")
            )

    return findings


def _audit_payment_html(content: str, file_path: str) -> list[Finding]:
    findings: list[Finding] = []
    # Check external <script src=...> tags without integrity=
    for m in re.finditer(r"<script\b([^>]*)>", content, re.IGNORECASE):
        attrs = m.group(1)
        if re.search(r'\bsrc\s*=', attrs, re.IGNORECASE) and not re.search(r'\bintegrity\s*=\s*["\']sha(256|384|512)-', attrs, re.IGNORECASE):
            line = content.count("\n", 0, m.start()) + 1
            findings.append(
                _make_finding("PCI4-008", file_path, line, "Payment page external <script> tag lacks Subresource Integrity (SRI) attribute (Req 6.4.3).", m.group(0)[:120])
            )
    if re.search(r"http://", content, re.IGNORECASE):
        line = _find_line(content, "http://")
        findings.append(
            _make_finding("PCI4-006", file_path, line, "Plaintext http:// resource or endpoint referenced on payment page (Req 4.2.1).", "http://")
        )
    return findings


def _audit_iac_text(content: str, file_path: str) -> list[Finding]:
    findings: list[Finding] = []
    lines = content.splitlines()
    for idx, raw in enumerate(lines, start=1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        if re.search(r'cidr_blocks\s*=\s*\[\s*"0\.0\.0\.0/0"\s*\]', s):
            if "egress" in content.lower() and idx > _find_line(content.lower(), "egress"):
                findings.append(_make_finding("PCI4-002", file_path, idx, "Terraform CDE security group allows 0.0.0.0/0 unrestricted egress.", s))
            else:
                findings.append(_make_finding("PCI4-001", file_path, idx, "Terraform CDE security group allows 0.0.0.0/0 public ingress.", s))
        if re.search(r"(TLSv1\.0|TLSv1\.1|ELBSecurityPolicy-2016-08|SSLv3)", s, re.IGNORECASE):
            findings.append(_make_finding("PCI4-006", file_path, idx, "Legacy TLS 1.0/1.1 security policy configured in IaC.", s))
        if re.search(r"storage_encrypted\s*=\s*false", s, re.IGNORECASE):
            findings.append(_make_finding("PCI4-004", file_path, idx, "Database/storage encryption disabled (storage_encrypted = false) in CDE.", s))
        if re.search(r"minimum_password_length\s*=\s*([0-9]|1[01])\b", s):
            findings.append(_make_finding("PCI4-011", file_path, idx, "IAM password policy length is below PCI-DSS 4.0 Req 8.3.6 12-character minimum.", s))
    return findings


def audit_file(path: Path) -> list[Finding]:
    raw = path.read_text(encoding="utf-8", errors="replace")
    fpath = str(path)
    suffix = path.suffix.lower()
    if suffix == ".json":
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            return []
        if isinstance(data, dict):
            return _audit_pci_json(data, raw, fpath)
        return []
    if suffix in {".html", ".htm"}:
        return _audit_payment_html(raw, fpath)
    if suffix in {".tf", ".hcl", ".yaml", ".yml"}:
        return _audit_iac_text(raw, fpath)
    return []


def audit_path(target: Path) -> list[Finding]:
    findings: list[Finding] = []
    if target.is_file():
        findings.extend(audit_file(target))
    elif target.is_dir():
        for p in sorted(target.rglob("*")):
            if p.is_file() and p.suffix.lower() in {".json", ".html", ".htm", ".tf", ".hcl", ".yaml", ".yml"}:
                findings.extend(audit_file(p))
    findings.sort(key=lambda f: (-SEVERITY_RANK.get(f.severity, 0), f.rule_id, f.file_path, f.line))
    return findings


def build_report(findings: list[Finding], target: str, fail_on: str) -> dict[str, Any]:
    by_sev = {sev: 0 for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}
    for f in findings:
        by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
    threshold = SEVERITY_RANK.get(fail_on, 99) if fail_on != "NONE" else 99
    passed = not any(SEVERITY_RANK.get(f.severity, 0) >= threshold for f in findings)
    core = {
        "tool": {"id": TOOL_ID, "sku": SKU_ID, "product": PRODUCT_NAME, "pillar": PILLAR, "version": VERSION},
        "target": target,
        "fail_on": fail_on,
        "gate_passed": passed,
        "summary": {"total_findings": len(findings), "by_severity": by_sev},
        "findings": [f.to_dict() for f in findings],
    }
    core["sha256"] = hashlib.sha256(json.dumps(core, sort_keys=True).encode("utf-8")).hexdigest()
    return core


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=f"{PRODUCT_NAME} ({SKU_ID} / {TOOL_ID}) — {PILLAR}")
    parser.add_argument("target", help="PCI-DSS 4.0 compliance JSON, payment HTML, Terraform .tf, YAML, or directory")
    parser.add_argument("--fail-on", default="HIGH", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"])
    parser.add_argument("--format", default="text", choices=["text", "json"])
    args = parser.parse_args(argv)

    p = Path(args.target)
    if not p.exists():
        print(f"[ERROR] Target path does not exist: {p}", file=sys.stderr)
        return 2

    findings = audit_path(p)
    report = build_report(findings, str(p), args.fail_on)
    if args.format == "json":
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        status = "PASS" if report["gate_passed"] else "FAIL"
        print(f"=== {PRODUCT_NAME} ({SKU_ID} / {TOOL_ID}) | Status: {status} | Findings: {len(findings)} ===")
        for f in findings:
            print(f"  [{f.severity:8s}] {f.rule_id} {f.file_path}:{f.line} — {f.title}")
        print(f"SHA-256: {report['sha256']}")
    return 0 if report["gate_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
