#!/usr/bin/env python3
"""Zero-Dependency Email Authentication Auditor (SPF, DKIM, DMARC, MTA-STS, TLS-RPT, BIMI).

Implements a pure Python 3.11+ standard-library offline DNS zone snapshot and
policy auditor covering RFC 7208 (SPF recursive 10-lookup & 2-void-lookup
budgets), RFC 6376 (DKIM ASN.1 DER public-key bit-width verification and
DKIM-Signature header coverage), RFC 7489 (DMARC enforcement, subdomain
policy, alignment, and aggregate reporting), RFC 8461 (MTA-STS TXT + HTTPS
policy), RFC 8460 (TLS-RPT), and BIMI hygiene across twenty-two deterministic
rules (MAIL-001 through MAIL-022).

Usage:
    PYTHONDONTWRITEBYTECODE=1 python3 -B email_auth_dns_auditor.py <zone_snapshot.json> [options]
    PYTHONDONTWRITEBYTECODE=1 python3 -B email_auth_dns_auditor.py --generate-baseline example.com

Exit codes:
    0 - Policy check passed (no findings >= --fail-on threshold and score >= --min-score)
    1 - Policy violation detected
    2 - Input parse error or I/O error
"""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass, field
from enum import Enum
import ipaddress
import json
from pathlib import Path
import re
import sys
from typing import Any

TOOL_NAME = "MailAuthGate-ZeroDep"
TOOL_VERSION = "1.0.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"

SPF_MAX_DNS_LOOKUPS = 10
SPF_MAX_VOID_LOOKUPS = 2
DNS_TXT_MAX_STRING_BYTES = 255
MTA_STS_MIN_MAX_AGE = 86_400
MTA_STS_RECOMMENDED_MAX_AGE = 604_800
REQUIRED_DKIM_SIGNED_HEADERS: tuple[str, ...] = (
    "from",
    "subject",
    "date",
    "message-id",
    "mime-version",
)


class Severity(str, Enum):
    """Normalized severity levels for email authentication findings."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
}

SEVERITY_WEIGHT: dict[Severity, int] = {
    Severity.CRITICAL: 25,
    Severity.HIGH: 15,
    Severity.MEDIUM: 8,
    Severity.LOW: 3,
}

SEVERITY_SARIF_LEVEL: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
}

SEVERITY_CVSS_HINT: dict[Severity, str] = {
    Severity.CRITICAL: "9.0",
    Severity.HIGH: "7.5",
    Severity.MEDIUM: "5.3",
    Severity.LOW: "2.5",
}


class EmailAuthParseError(Exception):
    """Raised when an email authentication JSON snapshot cannot be parsed."""


# ---------------------------------------------------------------------------
# Minimal Self-Contained ASN.1 DER Reader & Builder for DKIM Public Keys
# ---------------------------------------------------------------------------


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _der_tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(body)) + body


def _der_int(val: int) -> bytes:
    if val == 0:
        return _der_tlv(0x02, b"\x00")
    raw = val.to_bytes((val.bit_length() + 7) // 8, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return _der_tlv(0x02, raw)


def build_dkim_spki_b64(key_type: str = "rsa", rsa_bits: int = 2048) -> str:
    """Synthesize a structurally valid DKIM `p=` Base64 public key offline."""
    kt = key_type.lower()
    if kt == "rsa":
        modulus = (1 << (rsa_bits - 1)) | 0x13579BDF2468ACE1 | 1
        rsa_pub = _der_tlv(0x30, _der_int(modulus) + _der_int(65537))
        # rsaEncryption OID 1.2.840.113549.1.1.1 + NULL
        rsa_oid = b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00"
        alg = _der_tlv(0x30, rsa_oid)
        spki = _der_tlv(0x30, alg + _der_tlv(0x03, b"\x00" + rsa_pub))
        return base64.b64encode(spki).decode("ascii")
    if kt == "ed25519":
        # RFC 8463: Ed25519 DKIM p= carries the raw 32-byte public key
        return base64.b64encode(b"\x5a" * 32).decode("ascii")
    raise ValueError(f"Unsupported DKIM key type: {key_type}")


def _read_der_tlv(data: bytes, offset: int = 0) -> tuple[int, bytes, int]:
    if offset + 2 > len(data):
        raise ValueError("Truncated DER TLV")
    tag = data[offset]
    offset += 1
    first_len = data[offset]
    offset += 1
    if first_len == 0x80:
        raise ValueError("Indefinite length forbidden in DER")
    if first_len < 0x80:
        length = first_len
    else:
        num = first_len & 0x7F
        if num > 4 or offset + num > len(data):
            raise ValueError("Invalid DER length")
        length = int.from_bytes(data[offset : offset + num], "big")
        offset += num
    end = offset + length
    if end > len(data):
        raise ValueError("DER length exceeds buffer")
    return tag, data[offset:end], end


def inspect_dkim_public_key(key_type: str, p_b64: str) -> tuple[bool, int, str]:
    """Decode DKIM `p=` Base64 payload and return (valid, key_bits, detail)."""
    cleaned = re.sub(r"\s+", "", p_b64)
    if not cleaned:
        return False, 0, "empty key (revoked)"
    try:
        raw = base64.b64decode(cleaned, validate=True)
    except Exception as exc:
        return False, 0, f"invalid Base64: {exc}"

    kt = key_type.lower()
    if kt == "ed25519":
        if len(raw) == 32:
            return True, 256, "Ed25519 32-byte raw public key"
        # Also allow SPKI-wrapped Ed25519 (44 bytes)
        if len(raw) == 44 and raw[0] == 0x30:
            return True, 256, "Ed25519 SPKI public key"
        return False, len(raw) * 8, f"invalid Ed25519 key length ({len(raw)} bytes)"

    # RSA: expect SubjectPublicKeyInfo SEQUENCE { AlgorithmIdentifier, BIT STRING { RSAPublicKey } }
    # or bare RSAPublicKey SEQUENCE { modulus INTEGER, publicExponent INTEGER }
    try:
        tag, seq_val, end = _read_der_tlv(raw, 0)
        if tag != 0x30 or end != len(raw):
            return False, 0, "DKIM RSA key is not a valid DER SEQUENCE"
        t1, v1, pos = _read_der_tlv(seq_val, 0)
        if t1 == 0x02:
            # Bare RSAPublicKey
            modulus = int.from_bytes(v1, "big", signed=True)
            if modulus <= 0:
                return False, 0, "RSA modulus must be positive"
            return True, modulus.bit_length(), f"RSA-{modulus.bit_length()} (raw PKCS#1)"
        if t1 == 0x30:
            # SubjectPublicKeyInfo
            t2, v2, _ = _read_der_tlv(seq_val, pos)
            if t2 != 0x03 or not v2 or v2[0] != 0x00:
                return False, 0, "SPKI missing valid BIT STRING"
            rsa_tag, rsa_body, rsa_end = _read_der_tlv(v2[1:], 0)
            if rsa_tag != 0x30 or rsa_end != len(v2[1:]):
                return False, 0, "SPKI BIT STRING does not contain RSAPublicKey SEQUENCE"
            mt, mv, _ = _read_der_tlv(rsa_body, 0)
            if mt != 0x02:
                return False, 0, "RSAPublicKey missing modulus INTEGER"
            modulus = int.from_bytes(mv, "big", signed=True)
            if modulus <= 0:
                return False, 0, "RSA modulus must be positive"
            return True, modulus.bit_length(), f"RSA-{modulus.bit_length()} (SPKI)"
        return False, 0, f"Unexpected inner ASN.1 tag 0x{t1:02x}"
    except ValueError as exc:
        return False, 0, f"DER parse failure: {exc}"


# ---------------------------------------------------------------------------
# Rule Catalog (MAIL-001 through MAIL-022)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class MailRule:
    rule_id: str
    title: str
    severity: Severity
    category: str
    description: str
    remediation: str


MAIL_RULES: dict[str, MailRule] = {
    "MAIL-001": MailRule(
        "MAIL-001",
        "Missing SPF TXT Record",
        Severity.CRITICAL,
        "SPF",
        "Domain publishes no v=spf1 TXT record, allowing unrestricted IP-based envelope spoofing.",
        "Publish a single v=spf1 TXT record enumerating authorized senders and terminating with -all.",
    ),
    "MAIL-002": MailRule(
        "MAIL-002",
        "Duplicate SPF TXT Records (RFC 7208 PermError)",
        Severity.CRITICAL,
        "SPF",
        "Multiple v=spf1 TXT records exist on the same domain, causing mandatory SPF PermError.",
        "Merge all sender mechanisms into exactly one v=spf1 TXT record per domain.",
    ),
    "MAIL-003": MailRule(
        "MAIL-003",
        "Permissive SPF +all Mechanism",
        Severity.CRITICAL,
        "SPF",
        "SPF terminates with +all (or bare all), explicitly authorizing the entire Internet to spoof mail.",
        "Replace +all immediately with -all (hard fail).",
    ),
    "MAIL-004": MailRule(
        "MAIL-004",
        "Weak SPF ?all Neutral Qualifier or Missing Terminal Policy",
        Severity.HIGH,
        "SPF",
        "SPF uses ?all (neutral) or omits both an all mechanism and a redirect= modifier.",
        "Terminate the SPF record with -all after inventorying legitimate outbound senders.",
    ),
    "MAIL-005": MailRule(
        "MAIL-005",
        "SPF Exceeds 10-DNS-Lookup Hard Limit (RFC 7208 PermError)",
        Severity.CRITICAL,
        "SPF",
        "Recursive evaluation of include/a/mx/ptr/exists/redirect exceeds 10 DNS lookups, triggering PermError.",
        "Prune unused includes, replace redundant mx/a lookups with static ip4/ip6 CIDRs, or split sending subdomains.",
    ),
    "MAIL-006": MailRule(
        "MAIL-006",
        "SPF Void Lookups Exceed 2-Lookup Limit or Circular Include Loop",
        Severity.HIGH,
        "SPF",
        "More than 2 void/NXDOMAIN DNS lookups or a recursive include/redirect cycle was detected.",
        "Remove dead third-party includes and break circular redirect/include chains.",
    ),
    "MAIL-007": MailRule(
        "MAIL-007",
        "Deprecated SPF ptr Mechanism or Overly Broad CIDR Range",
        Severity.MEDIUM,
        "SPF",
        "RFC 7208 deprecates ptr due to reliability/load issues; broad CIDRs (/0-/7) authorize third-party hosts.",
        "Replace ptr with explicit ip4/ip6 mechanisms narrowed to dedicated sending CIDR blocks.",
    ),
    "MAIL-008": MailRule(
        "MAIL-008",
        "SPF Softfail (~all) or Unsplit TXT Chunk > 255 Bytes",
        Severity.MEDIUM,
        "SPF",
        "SPF uses ~all instead of -all or publishes an unsplit single TXT string exceeding 255 octets.",
        "Tighten ~all to -all once DMARC reports confirm zero false positives and split TXT strings at <=255 bytes.",
    ),
    "MAIL-009": MailRule(
        "MAIL-009",
        "Missing DKIM Selector Public Key Record",
        Severity.HIGH,
        "DKIM",
        "No DKIM TXT records were found under <selector>._domainkey.<domain>.",
        "Generate 2048-bit RSA or Ed25519 DKIM keys and publish <selector>._domainkey TXT records.",
    ),
    "MAIL-010": MailRule(
        "MAIL-010",
        "DKIM Public Key Critically Weak (< 1024-Bit RSA) or Malformed",
        Severity.CRITICAL,
        "DKIM",
        "DKIM RSA key is under 1024 bits (factorable) or cannot be decoded as valid ASN.1 DER.",
        "Immediately rotate the DKIM selector to a fresh 2048-bit RSA or Ed25519 key pair.",
    ),
    "MAIL-011": MailRule(
        "MAIL-011",
        "DKIM RSA Key Below 2048-Bit Modern Minimum",
        Severity.HIGH,
        "DKIM",
        "DKIM RSA key is 1024 bits, below NIST/M3AAWG 2048-bit recommendations.",
        "Rotate to a 2048-bit RSA selector (or dual-sign with Ed25519) and retire the 1024-bit selector.",
    ),
    "MAIL-012": MailRule(
        "MAIL-012",
        "DKIM Testing Mode (t=y), Revoked Empty Key, or SHA-1 Restriction",
        Severity.MEDIUM,
        "DKIM",
        "DKIM record enables testing mode t=y, publishes an empty revoked p=, or restricts h=sha1.",
        "Remove t=y in production, purge retired revoked selectors if unused, and enforce h=sha256.",
    ),
    "MAIL-013": MailRule(
        "MAIL-013",
        "Weak DKIM-Signature Algorithm or Missing Critical Signed Headers",
        Severity.HIGH,
        "DKIM",
        "Observed DKIM-Signature uses rsa-sha1 or fails to cover From, Subject, Date, Message-ID, MIME-Version.",
        "Sign outbound messages with rsa-sha256 or ed25519-sha256 covering all critical RFC 5322 headers.",
    ),
    "MAIL-014": MailRule(
        "MAIL-014",
        "Missing DMARC TXT Record",
        Severity.CRITICAL,
        "DMARC",
        "No v=DMARC1 record exists at _dmarc.<domain>, leaving Header-From spoofing unpoliced.",
        "Publish _dmarc.<domain> TXT with v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s; rua=mailto:...",
    ),
    "MAIL-015": MailRule(
        "MAIL-015",
        "Duplicate DMARC TXT Records",
        Severity.CRITICAL,
        "DMARC",
        "Multiple v=DMARC1 records exist at _dmarc.<domain>, causing receivers to discard DMARC evaluation.",
        "Keep exactly one v=DMARC1 TXT record at _dmarc.<domain>.",
    ),
    "MAIL-016": MailRule(
        "MAIL-016",
        "DMARC Policy Set to Monitoring Only (p=none)",
        Severity.HIGH,
        "DMARC",
        "DMARC p=none collects reports without blocking or quarantining spoofed email.",
        "Graduate DMARC from p=none to p=quarantine and then p=reject once legitimate senders align.",
    ),
    "MAIL-017": MailRule(
        "MAIL-017",
        "Weak DMARC Subdomain Policy (sp=none) or Partial Enforcement (pct < 100)",
        Severity.MEDIUM,
        "DMARC",
        "Subdomain policy sp=none leaves unused subdomains spoofable, or pct<100 exempts messages.",
        "Set sp=reject (or sp=quarantine) and pct=100 across production domains.",
    ),
    "MAIL-018": MailRule(
        "MAIL-018",
        "DMARC Uses Relaxed Alignment (adkim=r / aspf=r)",
        Severity.LOW,
        "DMARC",
        "Relaxed identifier alignment allows organizational subdomains to align for apex From headers.",
        "Enforce strict alignment (adkim=s; aspf=s) where organizational subdomains send independently.",
    ),
    "MAIL-019": MailRule(
        "MAIL-019",
        "DMARC Missing or Malformed Aggregate Reporting URI (rua)",
        Severity.MEDIUM,
        "DMARC",
        "Without a valid mailto: rua= URI, teams lose visibility into spoofing campaigns and alignment breaks.",
        "Add a valid aggregate reporting destination such as rua=mailto:dmarc-agg@example.com.",
    ),
    "MAIL-020": MailRule(
        "MAIL-020",
        "Missing or Non-Enforcing MTA-STS Transport Policy (RFC 8461)",
        Severity.HIGH,
        "Transport",
        "Missing _mta-sts DNS record or /.well-known/mta-sts.txt not in mode=enforce with valid MX and max_age.",
        "Publish _mta-sts TXT (v=STSv1; id=...) and serve HTTPS policy with mode: enforce and max_age >= 604800.",
    ),
    "MAIL-021": MailRule(
        "MAIL-021",
        "Missing or Malformed SMTP TLS-RPT Record (RFC 8460)",
        Severity.MEDIUM,
        "Transport",
        "No valid _smtp._tls.<domain> TXT record (v=TLSRPTv1; rua=...) is published to detect STARTTLS failures.",
        "Publish _smtp._tls.<domain> TXT: v=TLSRPTv1; rua=mailto:tlsrpt@example.com.",
    ),
    "MAIL-022": MailRule(
        "MAIL-022",
        "BIMI Record Hygiene or Missing DMARC Enforcement Prerequisite",
        Severity.LOW,
        "BIMI",
        "BIMI record uses non-HTTPS URLs, non-SVG logo, or is published without DMARC p=quarantine/reject.",
        "Serve BIMI SVG Tiny-PS logo and VMC PEM over HTTPS and enforce DMARC p=reject (pct=100).",
    ),
}


@dataclass
class MailFinding:
    rule_id: str
    title: str
    severity: Severity
    category: str
    record_name: str
    message: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.value,
            "category": self.category,
            "record_name": self.record_name,
            "message": self.message,
            "remediation": self.remediation,
        }


@dataclass
class SpfTrace:
    domain: str
    record: str | None = None
    dns_lookups: int = 0
    void_lookups: int = 0
    terminal_qualifier: str | None = None
    has_cycle: bool = False
    deprecated_ptr: bool = False
    overbroad_cidrs: list[str] = field(default_factory=list)
    exceeds_255_chunk: bool = False
    visited_domains: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "domain": self.domain,
            "record": self.record,
            "dns_lookups": self.dns_lookups,
            "void_lookups": self.void_lookups,
            "terminal_qualifier": self.terminal_qualifier,
            "has_cycle": self.has_cycle,
            "deprecated_ptr": self.deprecated_ptr,
            "overbroad_cidrs": self.overbroad_cidrs,
            "exceeds_255_chunk": self.exceeds_255_chunk,
            "visited_domains": self.visited_domains,
        }


@dataclass
class EmailAuthAuditReport:
    domain: str
    target: str
    passed: bool
    score: int
    grade: str
    fail_on: Severity
    min_score: int
    spf_trace: SpfTrace
    dkim_summary: list[dict[str, Any]]
    dmarc_tags: dict[str, str]
    mta_sts_summary: dict[str, Any]
    findings: list[MailFinding]

    def to_dict(self) -> dict[str, Any]:
        counts = {s.value: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity.value] += 1
        return {
            "tool": TOOL_NAME,
            "version": TOOL_VERSION,
            "domain": self.domain,
            "target": self.target,
            "passed": self.passed,
            "score": self.score,
            "grade": self.grade,
            "fail_on": self.fail_on.value,
            "min_score": self.min_score,
            "severity_counts": counts,
            "spf_trace": self.spf_trace.to_dict(),
            "dkim_summary": self.dkim_summary,
            "dmarc_tags": self.dmarc_tags,
            "mta_sts_summary": self.mta_sts_summary,
            "findings": [f.to_dict() for f in self.findings],
        }


def compute_score_and_grade(findings: list[MailFinding]) -> tuple[int, str]:
    deduction = sum(SEVERITY_WEIGHT[f.severity] for f in findings)
    score = max(0, 100 - deduction)
    if any(f.severity == Severity.CRITICAL for f in findings) and score > 59:
        score = 59
    if score >= 97 and not findings:
        grade = "A+"
    elif score >= 90:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 70:
        grade = "C"
    elif score >= 60:
        grade = "D"
    else:
        grade = "F"
    return score, grade


def _parse_tag_value_list(record: str) -> dict[str, str]:
    tags: dict[str, str] = {}
    for part in record.split(";"):
        item = part.strip()
        if not item or "=" not in item:
            continue
        k, v = item.split("=", 1)
        tags[k.strip().lower()] = v.strip()
    return tags


def _normalize_txt_records(raw_zone: dict[str, Any]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for k, v in raw_zone.items():
        key = k.strip().lower().rstrip(".")
        if isinstance(v, str):
            out[key] = [v]
        elif isinstance(v, list):
            out[key] = [str(item) for item in v]
    return out


class EmailAuthDnsAuditor:
    """Deterministic zero-dependency SPF, DKIM, DMARC, MTA-STS, TLS-RPT & BIMI auditor."""

    def __init__(
        self,
        *,
        fail_on: Severity = Severity.HIGH,
        min_score: int = 80,
    ) -> None:
        self.fail_on = fail_on
        self.min_score = min_score

    def _add(
        self,
        findings: list[MailFinding],
        rule_id: str,
        record_name: str,
        message: str,
    ) -> None:
        rule = MAIL_RULES[rule_id]
        findings.append(
            MailFinding(
                rule_id=rule.rule_id,
                title=rule.title,
                severity=rule.severity,
                category=rule.category,
                record_name=record_name,
                message=message,
                remediation=rule.remediation,
            )
        )

    def _evaluate_spf(
        self,
        domain: str,
        txt_zone: dict[str, list[str]],
        findings: list[MailFinding],
    ) -> SpfTrace:
        trace = SpfTrace(domain=domain)
        recs = [r for r in txt_zone.get(domain, []) if r.strip().lower().startswith("v=spf1")]
        if not recs:
            self._add(findings, "MAIL-001", domain, f"No v=spf1 TXT record found for {domain}.")
            return trace
        if len(recs) > 1:
            self._add(
                findings,
                "MAIL-002",
                domain,
                f"Found {len(recs)} v=spf1 TXT records on {domain}; RFC 7208 mandates PermError.",
            )

        primary = recs[0].strip()
        trace.record = primary
        if len(primary.encode("utf-8")) > DNS_TXT_MAX_STRING_BYTES and '"' not in primary:
            trace.exceeds_255_chunk = True

        # Recursive walk with cycle protection
        def walk(curr_domain: str, active_stack: set[str], is_root: bool) -> None:
            trace.visited_domains.append(curr_domain)
            curr_recs = [
                r for r in txt_zone.get(curr_domain, []) if r.strip().lower().startswith("v=spf1")
            ]
            if not curr_recs:
                if not is_root:
                    trace.void_lookups += 1
                return
            tokens = curr_recs[0].strip().split()[1:]  # skip v=spf1
            redirect_target: str | None = None
            saw_all = False

            for tok in tokens:
                low = tok.lower()
                if low.startswith("redirect="):
                    redirect_target = low.split("=", 1)[1].strip().rstrip(".")
                    continue
                if low.startswith("exp="):
                    continue

                qual = "+"
                mech = low
                if low[0] in "+-~?":
                    qual = low[0]
                    mech = low[1:]

                if mech == "all":
                    saw_all = True
                    if is_root:
                        trace.terminal_qualifier = qual
                elif mech.startswith("include:"):
                    trace.dns_lookups += 1
                    inc_dom = mech.split(":", 1)[1].strip().rstrip(".")
                    if inc_dom in active_stack:
                        trace.has_cycle = True
                    else:
                        walk(inc_dom, active_stack | {inc_dom}, is_root=False)
                elif mech == "a" or mech.startswith("a:") or mech.startswith("a/"):
                    trace.dns_lookups += 1
                elif mech == "mx" or mech.startswith("mx:") or mech.startswith("mx/"):
                    trace.dns_lookups += 1
                elif mech == "ptr" or mech.startswith("ptr:"):
                    trace.dns_lookups += 1
                    trace.deprecated_ptr = True
                elif mech.startswith("exists:"):
                    trace.dns_lookups += 1
                elif mech.startswith("ip4:"):
                    cidr = mech[4:]
                    try:
                        net = ipaddress.IPv4Network(cidr, strict=False)
                        if net.prefixlen < 8:
                            trace.overbroad_cidrs.append(cidr)
                    except ValueError:
                        pass
                elif mech.startswith("ip6:"):
                    cidr = mech[4:]
                    try:
                        net = ipaddress.IPv6Network(cidr, strict=False)
                        if net.prefixlen < 16:
                            trace.overbroad_cidrs.append(cidr)
                    except ValueError:
                        pass

            if redirect_target and not saw_all:
                trace.dns_lookups += 1
                if redirect_target in active_stack:
                    trace.has_cycle = True
                else:
                    walk(redirect_target, active_stack | {redirect_target}, is_root=is_root)

        walk(domain, {domain}, is_root=True)

        # Evaluate SPF findings
        if trace.terminal_qualifier == "+":
            self._add(findings, "MAIL-003", domain, "SPF terminates with +all, authorizing any IP to spoof.")
        elif trace.terminal_qualifier == "?":
            self._add(findings, "MAIL-004", domain, "SPF terminates with neutral ?all policy.")
        elif trace.terminal_qualifier is None:
            self._add(findings, "MAIL-004", domain, "SPF omits a terminal all mechanism (and no redirect all).")
        elif trace.terminal_qualifier == "~" or trace.exceeds_255_chunk:
            reasons: list[str] = []
            if trace.terminal_qualifier == "~":
                reasons.append("uses softfail ~all instead of hard fail -all")
            if trace.exceeds_255_chunk:
                reasons.append(f"raw SPF length ({len(primary)} bytes) exceeds 255-byte DNS TXT chunk limit")
            self._add(findings, "MAIL-008", domain, "SPF policy hygiene issue: " + "; ".join(reasons) + ".")

        if trace.dns_lookups > SPF_MAX_DNS_LOOKUPS:
            self._add(
                findings,
                "MAIL-005",
                domain,
                f"SPF requires {trace.dns_lookups} DNS lookups (exceeds RFC 7208 hard limit of {SPF_MAX_DNS_LOOKUPS}).",
            )
        if trace.void_lookups > SPF_MAX_VOID_LOOKUPS or trace.has_cycle:
            parts: list[str] = []
            if trace.void_lookups > SPF_MAX_VOID_LOOKUPS:
                parts.append(f"{trace.void_lookups} void lookups (max {SPF_MAX_VOID_LOOKUPS})")
            if trace.has_cycle:
                parts.append("circular include/redirect loop detected")
            self._add(findings, "MAIL-006", domain, "SPF lookup integrity error: " + ", ".join(parts) + ".")
        if trace.deprecated_ptr or trace.overbroad_cidrs:
            parts = []
            if trace.deprecated_ptr:
                parts.append("uses deprecated ptr mechanism")
            if trace.overbroad_cidrs:
                parts.append(f"overly broad IP CIDRs: {', '.join(trace.overbroad_cidrs)}")
            self._add(findings, "MAIL-007", domain, "SPF mechanism risk: " + "; ".join(parts) + ".")

        return trace

    def _evaluate_dkim(
        self,
        domain: str,
        txt_zone: dict[str, list[str]],
        dkim_signatures: list[str],
        findings: list[MailFinding],
    ) -> list[dict[str, Any]]:
        suffix = f"._domainkey.{domain}"
        dkim_keys = [k for k in sorted(txt_zone.keys()) if k.endswith(suffix)]
        summary: list[dict[str, Any]] = []

        if not dkim_keys:
            self._add(
                findings,
                "MAIL-009",
                f"*._domainkey.{domain}",
                f"No DKIM selector TXT records found under *._domainkey.{domain}.",
            )
        else:
            for rec_name in dkim_keys:
                for raw_rec in txt_zone[rec_name]:
                    tags = _parse_tag_value_list(raw_rec)
                    k_type = tags.get("k", "rsa").lower()
                    p_val = tags.get("p", "")
                    t_flags = [f.strip().lower() for f in tags.get("t", "").split(":") if f.strip()]
                    h_algs = [h.strip().lower() for h in tags.get("h", "").split(":") if h.strip()]

                    if p_val == "":
                        self._add(
                            findings,
                            "MAIL-012",
                            rec_name,
                            "DKIM selector has empty p= value (key is revoked).",
                        )
                        summary.append({"record": rec_name, "key_type": k_type, "bits": 0, "status": "revoked"})
                        continue

                    valid, bits, detail = inspect_dkim_public_key(k_type, p_val)
                    summary.append(
                        {
                            "record": rec_name,
                            "key_type": k_type,
                            "bits": bits,
                            "valid": valid,
                            "detail": detail,
                        }
                    )
                    if not valid:
                        self._add(findings, "MAIL-010", rec_name, f"Malformed DKIM public key: {detail}.")
                    elif k_type == "rsa":
                        if bits < 1024:
                            self._add(
                                findings,
                                "MAIL-010",
                                rec_name,
                                f"DKIM RSA key is {bits} bits (< 1024-bit critical threshold).",
                            )
                        elif bits < 2048:
                            self._add(
                                findings,
                                "MAIL-011",
                                rec_name,
                                f"DKIM RSA key is {bits} bits (below 2048-bit modern baseline).",
                            )

                    if "y" in t_flags:
                        self._add(
                            findings,
                            "MAIL-012",
                            rec_name,
                            "DKIM selector has testing flag t=y enabled; receivers may ignore failures.",
                        )
                    if h_algs and all(h == "sha1" for h in h_algs):
                        self._add(
                            findings,
                            "MAIL-012",
                            rec_name,
                            "DKIM selector restricts hash algorithm to weak h=sha1.",
                        )

        # Evaluate observed DKIM-Signature headers if supplied
        for idx, sig in enumerate(dkim_signatures):
            cleaned = re.sub(r"^dkim-signature\s*:\s*", "", sig.strip(), flags=re.IGNORECASE)
            tags = _parse_tag_value_list(cleaned)
            alg = tags.get("a", "").lower()
            signed_hdrs = {h.strip().lower() for h in tags.get("h", "").split(":") if h.strip()}
            issues: list[str] = []
            if alg == "rsa-sha1" or alg.endswith("-sha1"):
                issues.append(f"weak signing algorithm a={alg}")
            missing_hdrs = [h for h in REQUIRED_DKIM_SIGNED_HEADERS if h not in signed_hdrs]
            if missing_hdrs:
                issues.append(f"missing critical signed headers: {', '.join(missing_hdrs)}")
            if issues:
                self._add(
                    findings,
                    "MAIL-013",
                    f"DKIM-Signature[{idx}]",
                    "DKIM-Signature weakness: " + "; ".join(issues) + ".",
                )

        return summary

    def _evaluate_dmarc(
        self,
        domain: str,
        txt_zone: dict[str, list[str]],
        findings: list[MailFinding],
    ) -> dict[str, str]:
        dmarc_host = f"_dmarc.{domain}"
        recs = [r for r in txt_zone.get(dmarc_host, []) if r.strip().lower().startswith("v=dmarc1")]
        if not recs:
            self._add(findings, "MAIL-014", dmarc_host, f"Missing DMARC record at {dmarc_host}.")
            return {}
        if len(recs) > 1:
            self._add(
                findings,
                "MAIL-015",
                dmarc_host,
                f"Found {len(recs)} duplicate DMARC TXT records at {dmarc_host}.",
            )

        tags = _parse_tag_value_list(recs[0])
        policy = tags.get("p", "").lower()
        sub_policy = tags.get("sp", policy).lower()
        adkim = tags.get("adkim", "r").lower()
        aspf = tags.get("aspf", "r").lower()
        pct_raw = tags.get("pct", "100")
        try:
            pct = int(pct_raw)
        except ValueError:
            pct = 0

        if policy not in ("quarantine", "reject"):
            self._add(
                findings,
                "MAIL-016",
                dmarc_host,
                f"DMARC policy is p={policy or '<missing>'} (does not quarantine or reject spoofed mail).",
            )
        if sub_policy not in ("quarantine", "reject") or pct < 100:
            parts: list[str] = []
            if sub_policy not in ("quarantine", "reject"):
                parts.append(f"subdomain policy sp={sub_policy or '<missing>'}")
            if pct < 100:
                parts.append(f"partial enforcement pct={pct}%")
            self._add(findings, "MAIL-017", dmarc_host, "DMARC enforcement gap: " + ", ".join(parts) + ".")

        if adkim != "s" or aspf != "s":
            self._add(
                findings,
                "MAIL-018",
                dmarc_host,
                f"DMARC uses relaxed alignment (adkim={adkim}, aspf={aspf}); strict (s/s) is recommended.",
            )

        rua = tags.get("rua", "")
        if not rua:
            self._add(findings, "MAIL-019", dmarc_host, "DMARC omits aggregate reporting URI (rua=).")
        else:
            uris = [u.strip() for u in rua.split(",") if u.strip()]
            if not uris or any(not u.lower().startswith("mailto:") or "@" not in u for u in uris):
                self._add(
                    findings,
                    "MAIL-019",
                    dmarc_host,
                    f"DMARC rua contains malformed reporting URI(s): {rua!r}.",
                )
        return tags

    def _evaluate_mta_sts_tlsrpt_bimi(
        self,
        domain: str,
        txt_zone: dict[str, list[str]],
        mta_sts_policy_text: str | None,
        dmarc_tags: dict[str, str],
        findings: list[MailFinding],
    ) -> dict[str, Any]:
        sts_host = f"_mta-sts.{domain}"
        sts_recs = [r for r in txt_zone.get(sts_host, []) if "v=stsv1" in r.lower()]
        sts_summary: dict[str, Any] = {"dns_present": bool(sts_recs), "policy_mode": None, "max_age": None, "mx": []}

        sts_issues: list[str] = []
        if not sts_recs:
            sts_issues.append(f"missing {sts_host} TXT record")
        else:
            stags = _parse_tag_value_list(sts_recs[0])
            if not stags.get("id"):
                sts_issues.append("_mta-sts TXT missing id= tag")

        if not mta_sts_policy_text:
            sts_issues.append("missing /.well-known/mta-sts.txt HTTPS policy")
        else:
            mode = ""
            version = ""
            max_age = 0
            mx_hosts: list[str] = []
            for raw_line in mta_sts_policy_text.splitlines():
                line = raw_line.strip()
                if not line or ":" not in line:
                    continue
                k, v = line.split(":", 1)
                kl = k.strip().lower()
                vs = v.strip()
                if kl == "version":
                    version = vs
                elif kl == "mode":
                    mode = vs.lower()
                elif kl == "max_age":
                    try:
                        max_age = int(vs)
                    except ValueError:
                        max_age = -1
                elif kl == "mx":
                    mx_hosts.append(vs)
            sts_summary.update({"policy_mode": mode, "max_age": max_age, "mx": mx_hosts})
            if version != "STSv1":
                sts_issues.append(f"invalid MTA-STS policy version {version!r}")
            if mode != "enforce":
                sts_issues.append(f"MTA-STS mode is {mode or '<missing>'} (expected 'enforce')")
            if max_age < MTA_STS_MIN_MAX_AGE:
                sts_issues.append(f"MTA-STS max_age={max_age} is below 86400s minimum")
            if not mx_hosts:
                sts_issues.append("MTA-STS policy declares no mx: entries")

        if sts_issues:
            self._add(findings, "MAIL-020", sts_host, "MTA-STS hardening gap: " + "; ".join(sts_issues) + ".")

        # TLS-RPT (RFC 8460)
        tlsrpt_host = f"_smtp._tls.{domain}"
        tlsrpt_recs = [r for r in txt_zone.get(tlsrpt_host, []) if "v=tlsrptv1" in r.lower()]
        if not tlsrpt_recs:
            self._add(findings, "MAIL-021", tlsrpt_host, f"Missing SMTP TLS-RPT record at {tlsrpt_host}.")
        else:
            ttags = _parse_tag_value_list(tlsrpt_recs[0])
            trua = ttags.get("rua", "")
            uris = [u.strip() for u in trua.split(",") if u.strip()]
            if not uris or any(
                not (u.lower().startswith("mailto:") or u.lower().startswith("https://")) for u in uris
            ):
                self._add(
                    findings,
                    "MAIL-021",
                    tlsrpt_host,
                    f"TLS-RPT rua URI is missing or invalid: {trua!r}.",
                )

        # BIMI (optional; audit if present)
        bimi_host = f"default._bimi.{domain}"
        bimi_recs = [r for r in txt_zone.get(bimi_host, []) if "v=bimi1" in r.lower()]
        if bimi_recs:
            btags = _parse_tag_value_list(bimi_recs[0])
            bimi_issues: list[str] = []
            logo = btags.get("l", "")
            vmc = btags.get("a", "")
            if logo and (not logo.lower().startswith("https://") or not logo.lower().endswith(".svg")):
                bimi_issues.append(f"BIMI logo l={logo!r} must be an HTTPS .svg URL")
            if vmc and not vmc.lower().startswith("https://"):
                bimi_issues.append(f"BIMI authority a={vmc!r} must use HTTPS")
            dmarc_p = dmarc_tags.get("p", "").lower()
            if dmarc_p not in ("quarantine", "reject"):
                bimi_issues.append(f"BIMI published without DMARC enforcement (p={dmarc_p or 'missing'})")
            if bimi_issues:
                self._add(findings, "MAIL-022", bimi_host, "BIMI validation issue: " + "; ".join(bimi_issues) + ".")

        return sts_summary

    def audit_snapshot(self, snapshot: dict[str, Any], *, target: str = "<memory>") -> EmailAuthAuditReport:
        if not isinstance(snapshot, dict) or not snapshot.get("domain"):
            raise EmailAuthParseError("Snapshot JSON must be an object containing a non-empty 'domain' field")

        domain = str(snapshot["domain"]).strip().lower().rstrip(".")
        raw_txt = snapshot.get("txt_records")
        if not isinstance(raw_txt, dict):
            raise EmailAuthParseError("Snapshot JSON must contain a 'txt_records' object")

        txt_zone = _normalize_txt_records(raw_txt)
        dkim_sigs = [str(s) for s in snapshot.get("dkim_signatures", [])]
        mta_sts_policy = snapshot.get("mta_sts_policy")
        if mta_sts_policy is not None and not isinstance(mta_sts_policy, str):
            raise EmailAuthParseError("'mta_sts_policy' must be a string when provided")

        findings: list[MailFinding] = []
        spf_trace = self._evaluate_spf(domain, txt_zone, findings)
        dkim_summary = self._evaluate_dkim(domain, txt_zone, dkim_sigs, findings)
        dmarc_tags = self._evaluate_dmarc(domain, txt_zone, findings)
        sts_summary = self._evaluate_mta_sts_tlsrpt_bimi(domain, txt_zone, mta_sts_policy, dmarc_tags, findings)

        score, grade = compute_score_and_grade(findings)
        fail_rank = SEVERITY_RANK[self.fail_on]
        blocking = any(SEVERITY_RANK[f.severity] >= fail_rank for f in findings)
        passed = (not blocking) and (score >= self.min_score)

        return EmailAuthAuditReport(
            domain=domain,
            target=target,
            passed=passed,
            score=score,
            grade=grade,
            fail_on=self.fail_on,
            min_score=self.min_score,
            spf_trace=spf_trace,
            dkim_summary=dkim_summary,
            dmarc_tags=dmarc_tags,
            mta_sts_summary=sts_summary,
            findings=findings,
        )

    def audit_file(self, path: str | Path) -> EmailAuthAuditReport:
        p = Path(path)
        try:
            payload = json.loads(p.read_text(encoding="utf-8"))
        except Exception as exc:
            raise EmailAuthParseError(f"Unable to read/parse JSON snapshot {p}: {exc}") from exc
        return self.audit_snapshot(payload, target=str(p))


def generate_hardened_email_zone(domain: str = "example.com") -> dict[str, Any]:
    """Generate a Grade A+ offline email authentication DNS + MTA-STS snapshot."""
    dom = domain.strip().lower().rstrip(".")
    rsa2048_b64 = build_dkim_spki_b64("rsa", 2048)
    ed25519_b64 = build_dkim_spki_b64("ed25519")
    return {
        "domain": dom,
        "txt_records": {
            dom: [f"v=spf1 ip4:198.51.100.0/24 include:_spf.mailgw.{dom} -all"],
            f"_spf.mailgw.{dom}": ["v=spf1 ip4:203.0.113.10/32 ip6:2001:db8:mail::/48 -all"],
            f"s2026rsa._domainkey.{dom}": [f"v=DKIM1; k=rsa; h=sha256; p={rsa2048_b64}"],
            f"s2026ed._domainkey.{dom}": [f"v=DKIM1; k=ed25519; p={ed25519_b64}"],
            f"_dmarc.{dom}": [
                f"v=DMARC1; p=reject; sp=reject; pct=100; adkim=s; aspf=s; fo=1; rua=mailto:dmarc-agg@{dom}; ruf=mailto:dmarc-forensic@{dom}"
            ],
            f"_mta-sts.{dom}": ["v=STSv1; id=20261209T000000Z"],
            f"_smtp._tls.{dom}": [f"v=TLSRPTv1; rua=mailto:tlsrpt@{dom}"],
            f"default._bimi.{dom}": [
                f"v=BIMI1; l=https://assets.{dom}/brand/bimi-logo.svg; a=https://assets.{dom}/brand/vmc.pem"
            ],
        },
        "mta_sts_policy": (
            f"version: STSv1\n"
            f"mode: enforce\n"
            f"mx: mail1.{dom}\n"
            f"mx: mail2.{dom}\n"
            f"max_age: 1209600\n"
        ),
        "dkim_signatures": [
            f"DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d={dom}; s=s2026rsa; "
            f"h=from:to:subject:date:message-id:mime-version; bh=abc123==; b=def456=="
        ],
    }


# ---------------------------------------------------------------------------
# Report Formatters (JSON, Markdown, SARIF 2.1.0)
# ---------------------------------------------------------------------------


def format_json_report(report: EmailAuthAuditReport) -> str:
    return json.dumps(report.to_dict(), indent=2)


def format_markdown_report(report: EmailAuthAuditReport) -> str:
    lines: list[str] = [
        f"# {TOOL_NAME} Email Authentication Audit Report",
        "",
        f"- **Domain:** `{report.domain}`",
        f"- **Score / Grade:** `{report.score}/100` (**Grade {report.grade}**)",
        f"- **Policy Gate (`fail-on={report.fail_on.value}`, `min-score={report.min_score}`):** {'PASS' if report.passed else 'FAIL'}",
        f"- **SPF Lookup Budget:** `{report.spf_trace.dns_lookups}/{SPF_MAX_DNS_LOOKUPS}` DNS lookups, `{report.spf_trace.void_lookups}/{SPF_MAX_VOID_LOOKUPS}` void lookups, terminal `{report.spf_trace.terminal_qualifier or 'none'}all`",
        "",
        "## Security Findings",
        "",
    ]
    if not report.findings:
        lines.append("No SPF, DKIM, DMARC, MTA-STS, TLS-RPT, or BIMI violations detected.")
    else:
        lines.extend(
            [
                "| Rule | Severity | Category | Record | Finding | Remediation |",
                "| :--- | :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for f in report.findings:
            lines.append(
                f"| `{f.rule_id}` | **{f.severity.value}** | {f.category} | `{f.record_name}` | {f.message} | {f.remediation} |"
            )
    return "\n".join(lines)


def format_sarif_report(report: EmailAuthAuditReport) -> str:
    rules_meta = []
    for rid, rule in MAIL_RULES.items():
        rules_meta.append(
            {
                "id": rid,
                "name": rule.title.replace(" ", ""),
                "shortDescription": {"text": rule.title},
                "fullDescription": {"text": rule.description},
                "help": {"text": rule.remediation},
                "defaultConfiguration": {"level": SEVERITY_SARIF_LEVEL[rule.severity]},
                "properties": {
                    "tags": ["security", "email-auth", rule.category.lower()],
                    "security-severity": SEVERITY_CVSS_HINT[rule.severity],
                },
            }
        )

    results = []
    for idx, f in enumerate(report.findings):
        results.append(
            {
                "ruleId": f.rule_id,
                "level": SEVERITY_SARIF_LEVEL[f.severity],
                "message": {"text": f"[{f.record_name}] {f.message} Remediation: {f.remediation}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": report.target},
                            "region": {"startLine": idx + 1},
                        }
                    }
                ],
            }
        )

    sarif = {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "rules": rules_meta,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Zero-dependency SPF, DKIM, DMARC, MTA-STS, TLS-RPT & BIMI DNS Snapshot Auditor."
    )
    p.add_argument("target", nargs="?", help="Path to offline email DNS JSON snapshot.")
    p.add_argument(
        "--fail-on",
        choices=[s.value for s in Severity],
        default="HIGH",
        help="Minimum severity that causes exit code 1 (default: HIGH).",
    )
    p.add_argument("--min-score", type=int, default=80, help="Minimum score (0-100) to pass.")
    p.add_argument(
        "--format",
        choices=["markdown", "json", "sarif"],
        default="markdown",
        help="Output report format.",
    )
    p.add_argument("--output", help="Write report to file instead of stdout.")
    p.add_argument(
        "--generate-baseline",
        metavar="DOMAIN",
        help="Output a Grade A+ hardened JSON DNS/MTA-STS snapshot for DOMAIN and exit 0.",
    )
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)

    if args.generate_baseline:
        baseline = generate_hardened_email_zone(args.generate_baseline)
        rendered = json.dumps(baseline, indent=2)
        if args.output:
            Path(args.output).write_text(rendered + "\n", encoding="utf-8")
        else:
            print(rendered)
        return 0

    if not args.target:
        print("ERROR: Provide a DNS snapshot JSON file or --generate-baseline DOMAIN.", file=sys.stderr)
        return 2

    auditor = EmailAuthDnsAuditor(fail_on=Severity[args.fail_on], min_score=args.min_score)
    try:
        report = auditor.audit_file(args.target)
    except EmailAuthParseError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        rendered = format_json_report(report)
    elif args.format == "sarif":
        rendered = format_sarif_report(report)
    else:
        rendered = format_markdown_report(report)

    if args.output:
        try:
            Path(args.output).write_text(rendered + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"ERROR: Unable to write output file: {exc}", file=sys.stderr)
            return 2
    else:
        print(rendered)

    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
