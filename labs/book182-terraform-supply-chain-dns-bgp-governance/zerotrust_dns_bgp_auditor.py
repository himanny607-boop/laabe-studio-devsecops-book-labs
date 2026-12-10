#!/usr/bin/env python3
"""Pillar 2 Auditor: Zero-Trust DNS, Email Authentication & BGP RPKI Routing Security.

Aligned with LS-102 (ZeroTrustDNSBGPGuard Pro) and tool_206.
Zero third-party dependencies — Python 3.11+ standard library only.
Implements 20 deterministic static-analysis rules (ZDNS-001..ZDNS-020).
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import hashlib
import ipaddress
import json
import re
from typing import Any


SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}

STRONG_DNSSEC_ALGORITHMS = {13, 14, 15, 16}  # ECDSAP256SHA256, ECDSAP384SHA384, ED25519, ED448
DANGLING_TARGET_PATTERNS = (
    ".s3-website",
    ".s3.amazonaws.com",
    ".azurewebsites.net",
    ".cloudapp.net",
    ".herokudns.com",
    ".github.io",
    ".fastly.net",
    ".pantheonsite.io",
    ".cloudfront.net",
)


@dataclass(frozen=True)
class RuleSpec:
    rule_id: str
    title: str
    severity: str
    category: str
    description: str
    remediation: str
    references: tuple[str, ...] = ()


@dataclass
class AuditFinding:
    rule_id: str
    pillar: str
    title: str
    severity: str
    category: str
    resource: str
    message: str
    evidence: str
    remediation: str
    file_path: str = "network/dns_bgp_posture.json"
    line: int = 1
    references: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


ZDNS_RULES: dict[str, RuleSpec] = {
    "ZDNS-001": RuleSpec(
        rule_id="ZDNS-001",
        title="DNSSEC Not Enabled or Missing Valid Parent DS Delegation Record",
        severity="CRITICAL",
        category="DNSSEC Integrity",
        description="Authoritative production zones must sign RRsets with DNSSEC and publish a matching DS record at the parent TLD.",
        remediation="Sign the zone with ECDSA P-256 (Algorithm 13) or Ed25519 (Algorithm 15) and publish the SHA-256 DS digest at the registrar.",
        references=("LS-102", "RFC-4033", "RFC-9364"),
    ),
    "ZDNS-002": RuleSpec(
        rule_id="ZDNS-002",
        title="Weak DNSSEC Cryptographic Algorithm or Unprotected NSEC Zone Enumeration",
        severity="HIGH",
        category="DNSSEC Integrity",
        description="Zones must avoid deprecated SHA-1 algorithms (5/7) and enable NSEC3 (with opt-out disabled) or NSEC5/compact denial of existence.",
        remediation="Migrate DNSKEY signing to Algorithm 13 (ECDSAP256SHA256) or 15 (ED25519) with NSEC3 opt-out disabled.",
        references=("LS-102", "RFC-8624", "RFC-9276"),
    ),
    "ZDNS-003": RuleSpec(
        rule_id="ZDNS-003",
        title="Excessive DNSSEC RRSIG Validity Window or Missing Automated Key Rollover",
        severity="HIGH",
        category="DNSSEC Operations",
        description="RRSIG lifetimes should stay <= 30 days with automated ZSK/KSK rollover and CDS/CDNSKEY synchronization.",
        remediation="Configure RRSIG validity <= 30 days, automated ZSK rollover (<= 90d), and RFC 7344 CDS/CDNSKEY publication.",
        references=("LS-102", "RFC-6781", "RFC-7344"),
    ),
    "ZDNS-004": RuleSpec(
        rule_id="ZDNS-004",
        title="Missing or Non-Enforcing DMARC Policy (p=none / pct < 100 / Relaxed Alignment)",
        severity="CRITICAL",
        category="Email Authentication",
        description="Primary domains must enforce DMARC with p=reject, sp=reject, pct=100, strict alignment (adkim=s, aspf=s), and rua reporting.",
        remediation="Publish _dmarc.<domain> TXT \"v=DMARC1; p=reject; sp=reject; pct=100; adkim=s; aspf=s; rua=mailto:dmarc@<domain>\".",
        references=("LS-102", "RFC-7489", "BIMI-Spec"),
    ),
    "ZDNS-005": RuleSpec(
        rule_id="ZDNS-005",
        title="Missing, Permissive (+all/?all), or Lookup-Exceeded SPF Record",
        severity="HIGH",
        category="Email Authentication",
        description="SPF records must terminate with hardfail (-all), stay within the RFC 7208 10-DNS-lookup limit, and never use +all or ?all.",
        remediation="Flatten includes to <= 10 DNS lookups and enforce strict '-all' hardfail at the end of the SPF TXT record.",
        references=("LS-102", "RFC-7208"),
    ),
    "ZDNS-006": RuleSpec(
        rule_id="ZDNS-006",
        title="Weak DKIM Cryptographic Key (< 2048-Bit) or Missing Selector Rotation",
        severity="HIGH",
        category="Email Authentication",
        description="DKIM signing keys must use >= 2048-bit RSA or Ed25519 with selector rotation <= 180 days.",
        remediation="Generate 2048-bit RSA (or dual RSA-2048 + Ed25519) DKIM selectors and rotate keys every 90-180 days.",
        references=("LS-102", "RFC-6376", "RFC-8463"),
    ),
    "ZDNS-007": RuleSpec(
        rule_id="ZDNS-007",
        title="Missing Enforcing MTA-STS Policy or SMTP TLS-RPT Reporting Record",
        severity="MEDIUM",
        category="Transport Email Security",
        description="Mail-receiving domains must publish MTA-STS in enforce mode (max_age >= 604800) alongside _smtp._tls TLS-RPT reporting.",
        remediation="Deploy _mta-sts and _smtp._tls TXT records and host https://mta-sts.<domain>/.well-known/mta-sts.txt with mode: enforce.",
        references=("LS-102", "RFC-8461", "RFC-8460"),
    ),
    "ZDNS-008": RuleSpec(
        rule_id="ZDNS-008",
        title="Missing or Wildcard-Permissive CAA Certificate Issuance Records",
        severity="HIGH",
        category="PKI Issuance Control",
        description="Zones must publish CAA records restricting 'issue' and 'issuewild' exclusively to approved Certificate Authorities with an iodef contact.",
        remediation="Publish CAA 0 issue, CAA 0 issuewild (or ';' to forbid wildcards), and CAA 0 iodef \"mailto:pki-sec@<domain>\".",
        references=("LS-102", "RFC-8659", "CA/B-Forum"),
    ),
    "ZDNS-009": RuleSpec(
        rule_id="ZDNS-009",
        title="Missing DANE/TLSA Records on DNSSEC-Signed Mail or Critical TLS Endpoints",
        severity="MEDIUM",
        category="Transport Trust Anchoring",
        description="DNSSEC-signed mail exchangers and critical gateways should publish DANE TLSA records (usage 3 1 1 or 2 1 1).",
        remediation="Publish _25._tcp.<mx> TLSA 3 1 1 <sha256-spki> records synchronized with automated certificate renewals.",
        references=("LS-102", "RFC-6698", "RFC-7672"),
    ),
    "ZDNS-010": RuleSpec(
        rule_id="ZDNS-010",
        title="Dangling CNAME, Alias, or Lame NS Delegation Vulnerable to Subdomain Takeover",
        severity="CRITICAL",
        category="Subdomain Hygiene",
        description="DNS records pointing to unclaimed cloud/SaaS endpoints or unresponsive delegated nameservers enable immediate subdomain takeover.",
        remediation="Decommission DNS records prior to tearing down backing cloud resources and run continuous dangling-CNAME sweeps.",
        references=("LS-102", "OWASP-Subdomain-Takeover"),
    ),
    "ZDNS-011": RuleSpec(
        rule_id="ZDNS-011",
        title="Unrestricted DNS Zone Transfer (AXFR/IXFR) Without TSIG and Secondary IP ACL",
        severity="HIGH",
        category="Authoritative Hardening",
        description="Authoritative DNS servers must deny public AXFR/IXFR transfers and require HMAC-SHA256 TSIG keys plus strict secondary IP allowlists.",
        remediation="Restrict allow-transfer to verified secondary IP addresses authenticated with TSIG HMAC-SHA256 keys.",
        references=("LS-102", "RFC-8945"),
    ),
    "ZDNS-012": RuleSpec(
        rule_id="ZDNS-012",
        title="Single-Provider Authoritative DNS or Missing Registrar/Registry Transfer Lock",
        severity="MEDIUM",
        category="DNS Resilience",
        description="Critical enterprise domains require multi-provider anycast authoritative DNS and clientTransferProhibited/serverTransferProhibited locks.",
        remediation="Enable registrar and registry lock on flagship domains and operate secondary anycast authoritative DNS.",
        references=("LS-102", "ICANN-EPP-Lock"),
    ),
    "ZDNS-013": RuleSpec(
        rule_id="ZDNS-013",
        title="Announced BGP IPv4/IPv6 Prefix Missing RPKI Route Origin Authorization (ROA)",
        severity="CRITICAL",
        category="BGP RPKI Origin Security",
        description="Every announced public IPv4 and IPv6 prefix must be covered by a cryptographically valid RPKI ROA matching the origin ASN.",
        remediation="Publish RPKI ROAs via your RIR portal (ARIN/RIPE/APNIC/LACNIC/AFRINIC) or delegated CA for every announced prefix.",
        references=("LS-102", "RFC-6482", "MANRS"),
    ),
    "ZDNS-014": RuleSpec(
        rule_id="ZDNS-014",
        title="Overly Broad RPKI ROA maxLength Violating RFC 9319 Minimal-Length Practice",
        severity="HIGH",
        category="BGP RPKI Origin Security",
        description="Setting ROA maxLength looser than the actually announced prefix length allows forged-origin sub-prefix hijacks.",
        remediation="Set ROA maxLength equal to the exact announced prefix length per RFC 9319 (create separate ROAs for intentional more-specifics).",
        references=("LS-102", "RFC-9319"),
    ),
    "ZDNS-015": RuleSpec(
        rule_id="ZDNS-015",
        title="BGP Edge Routers Not Enforcing RPKI Route Origin Validation (ROV) Drop Policy",
        severity="CRITICAL",
        category="BGP ROV Enforcement",
        description="Border routers must validate received eBGP routes against RPKI caches and strictly DROP RPKI-Invalid announcements.",
        remediation="Configure route-maps / routing-policies on all eBGP peers to reject RPKI-Invalid prefixes immediately.",
        references=("LS-102", "RFC-6811", "RFC-8893"),
    ),
    "ZDNS-016": RuleSpec(
        rule_id="ZDNS-016",
        title="Unannounced Prefix Space Missing AS0 ROA or Missing IRR Route/AS-SET Filtering",
        severity="HIGH",
        category="BGP Hygiene & IRR",
        description="Unannounced allocated IP blocks require AS0 ROAs, and customer/peer sessions must filter prefixes using signed IRR route objects and AS-SETs.",
        remediation="Publish AS0 ROAs for unannounced space and automate prefix-list generation (bgpq4) from authenticated IRR/RPKI data.",
        references=("LS-102", "RFC-6483", "MANRS-Filtering"),
    ),
    "ZDNS-017": RuleSpec(
        rule_id="ZDNS-017",
        title="Unauthenticated eBGP Peering Sessions Missing TCP-AO or MD5 Protection",
        severity="CRITICAL",
        category="BGP Session Security",
        description="External BGP peering sessions must authenticate TCP segments via TCP-AO (RFC 5925) or legacy TCP-MD5 where TCP-AO is unsupported.",
        remediation="Enable TCP-AO keychains (or strong rotated TCP-MD5 keys for legacy peers) on every eBGP neighbor.",
        references=("LS-102", "RFC-5925", "RFC-7454"),
    ),
    "ZDNS-018": RuleSpec(
        rule_id="ZDNS-018",
        title="Missing BGP Generalized TTL Security Mechanism (GTSM / RFC 5082)",
        severity="HIGH",
        category="BGP Session Security",
        description="Direct single-hop eBGP sessions must enforce GTSM (ttl-security hops 1) so packets with TTL < 255 are discarded before the control plane.",
        remediation="Configure ttl-security hops 1 on all directly connected eBGP peer groups.",
        references=("LS-102", "RFC-5082", "RFC-7454"),
    ),
    "ZDNS-019": RuleSpec(
        rule_id="ZDNS-019",
        title="Missing BGP maximum-prefix Guardrail or Bogon/Private ASN Ingress Filtering",
        severity="HIGH",
        category="BGP Control-Plane Safety",
        description="Every eBGP neighbor must configure maximum-prefix teardown/warning limits and drop RFC 1918/bogon prefixes and private ASNs.",
        remediation="Set neighbor maximum-prefix limits with warning threshold (~80%) and apply strict bogon/martian and private-ASN ingress filters.",
        references=("LS-102", "RFC-7454", "RFC-6996"),
    ),
    "ZDNS-020": RuleSpec(
        rule_id="ZDNS-020",
        title="Non-Redundant RPKI-to-Router (RTR) Validator Cache or Missing BGP Hijack Telemetry",
        severity="HIGH",
        category="RPKI & Routing Telemetry",
        description="Border routers require >= 2 diverse RPKI-to-Router (RTR) Relying Party caches and continuous BMP/RIS/RouteViews hijack/leak alerting.",
        remediation="Deploy >= 2 independent RTR Relying Party validators (e.g., Routinator + StayRTR) over TLS/SSH and enable BMP + external BGP monitoring.",
        references=("LS-102", "RFC-8210", "RFC-7854"),
    ),
}


def _make_finding(
    rule_id: str,
    resource: str,
    message: str,
    evidence: str,
    file_path: str = "network/dns_bgp_posture.json",
    line: int = 1,
) -> AuditFinding:
    spec = ZDNS_RULES[rule_id]
    return AuditFinding(
        rule_id=spec.rule_id,
        pillar="zerotrust_dns_bgp",
        title=spec.title,
        severity=spec.severity,
        category=spec.category,
        resource=resource,
        message=message,
        evidence=evidence,
        remediation=spec.remediation,
        file_path=file_path,
        line=line,
        references=list(spec.references),
    )


def parse_dmarc_record(txt: str) -> dict[str, str]:
    """Parse a DMARC TXT record into tag/value pairs."""
    tags: dict[str, str] = {}
    for part in txt.split(";"):
        part = part.strip()
        if "=" in part:
            k, v = part.split("=", 1)
            tags[k.strip().lower()] = v.strip()
    return tags


def parse_bind_zone_records(zone_text: str) -> dict[str, list[str]]:
    """Extract TXT, CAA, CNAME, and TLSA lines from a BIND-style zone snippet."""
    parsed: dict[str, list[str]] = {"TXT": [], "CAA": [], "CNAME": [], "TLSA": []}
    for raw_line in zone_text.splitlines():
        line = raw_line.split(";", 1)[0].strip()
        if not line:
            continue
        for rtype in ("TXT", "CAA", "CNAME", "TLSA"):
            if re.search(rf"\bIN\s+{rtype}\b|\b{rtype}\b", line):
                parsed[rtype].append(line)
                break
    return parsed


def _prefix_covered_by_roa(prefix_str: str, origin_asn: int, roas: list[dict[str, Any]]) -> tuple[bool, bool, str]:
    """Return (covered, max_length_compliant, detail)."""
    try:
        ann_net = ipaddress.ip_network(prefix_str, strict=False)
    except ValueError:
        return False, False, f"invalid_prefix={prefix_str!r}"

    for roa in roas:
        try:
            roa_net = ipaddress.ip_network(str(roa.get("prefix", "")), strict=False)
            roa_asn = int(roa.get("asn", -1))
            max_len = int(roa.get("max_length", roa_net.prefixlen))
        except (ValueError, TypeError):
            continue
        if ann_net.version == roa_net.version and ann_net.subnet_of(roa_net) and roa_asn == origin_asn:
            if ann_net.prefixlen <= max_len:
                tight = max_len == ann_net.prefixlen
                return True, tight, f"roa={roa_net} maxLength={max_len} announced=/{ann_net.prefixlen}"
    return False, False, f"no_matching_roa_for={prefix_str}_AS{origin_asn}"


def audit_zerotrust_dns_bgp(config: dict[str, Any]) -> dict[str, Any]:
    """Run all 20 deterministic Zero-Trust DNS & BGP RPKI rules (ZDNS-001..ZDNS-020)."""
    findings: list[AuditFinding] = []
    dns = config.get("dns", {}) or {}
    bgp = config.get("bgp", {}) or {}
    domain = str(dns.get("domain", "example.com"))

    # ZDNS-001: DNSSEC enabled & parent DS present
    dnssec = dns.get("dnssec", {}) or {}
    if not bool(dnssec.get("enabled", False)) or not bool(dnssec.get("ds_published_at_parent", False)):
        findings.append(
            _make_finding(
                "ZDNS-001",
                f"dns.zone.{domain}",
                f"DNSSEC is disabled or parent DS delegation record is missing for '{domain}'.",
                f"enabled={dnssec.get('enabled', False)}, ds_published_at_parent={dnssec.get('ds_published_at_parent', False)}",
                "network/dns_zone.tf",
                1,
            )
        )

    # ZDNS-002: Strong DNSSEC algorithm & NSEC3 opt-out disabled
    algo = int(dnssec.get("algorithm", 0) or 0)
    nsec_mode = str(dnssec.get("denial_of_existence", "NSEC")).upper()
    nsec3_opt_out = bool(dnssec.get("nsec3_opt_out", True))
    if algo not in STRONG_DNSSEC_ALGORITHMS or nsec_mode not in ("NSEC3", "NSEC5", "COMPACT_DOE") or (nsec_mode == "NSEC3" and nsec3_opt_out):
        findings.append(
            _make_finding(
                "ZDNS-002",
                f"dns.dnssec.{domain}",
                "DNSSEC uses weak/deprecated algorithm or allows zone enumeration via NSEC/opt-out.",
                f"algorithm={algo}, denial_of_existence={nsec_mode!r}, nsec3_opt_out={nsec3_opt_out}",
                "network/dns_zone.tf",
                4,
            )
        )

    # ZDNS-003: RRSIG validity <= 30d & automated key rollover
    rrsig_days = int(dnssec.get("rrsig_validity_days", 999) or 999)
    auto_rollover = bool(dnssec.get("automated_key_rollover", False))
    if rrsig_days > 30 or not auto_rollover:
        findings.append(
            _make_finding(
                "ZDNS-003",
                f"dns.dnssec.rollover.{domain}",
                "RRSIG validity exceeds 30 days or automated ZSK/KSK rollover is disabled.",
                f"rrsig_validity_days={rrsig_days}, automated_key_rollover={auto_rollover}",
                "network/dns_zone.tf",
                7,
            )
        )

    # ZDNS-004: Strict DMARC enforcement
    dmarc_raw = str(dns.get("dmarc_record", "")).strip()
    dmarc = parse_dmarc_record(dmarc_raw)
    pct_val = int(dmarc.get("pct", "100")) if dmarc.get("pct", "100").isdigit() else 0
    if (
        dmarc.get("v", "").upper() != "DMARC1"
        or dmarc.get("p", "").lower() != "reject"
        or dmarc.get("sp", dmarc.get("p", "")).lower() != "reject"
        or pct_val != 100
        or dmarc.get("adkim", "r").lower() != "s"
        or dmarc.get("aspf", "r").lower() != "s"
        or "rua" not in dmarc
    ):
        findings.append(
            _make_finding(
                "ZDNS-004",
                f"_dmarc.{domain}",
                "DMARC record is missing or fails strict p=reject, sp=reject, pct=100, adkim=s, aspf=s, rua enforcement.",
                f"dmarc={dmarc_raw!r}",
                "network/email_dns.tf",
                1,
            )
        )

    # ZDNS-005: Hardfail SPF & <= 10 DNS lookups
    spf_raw = str(dns.get("spf_record", "")).strip()
    spf_lookups = int(dns.get("spf_dns_lookups", 0) or 0)
    if (
        not spf_raw.lower().startswith("v=spf1")
        or "+all" in spf_raw
        or "?all" in spf_raw
        or "~all" in spf_raw
        or "-all" not in spf_raw
        or spf_lookups > 10
    ):
        findings.append(
            _make_finding(
                "ZDNS-005",
                f"spf.{domain}",
                "SPF record is missing hardfail (-all), uses permissive qualifier, or exceeds 10 DNS lookups.",
                f"spf={spf_raw!r}, lookups={spf_lookups}",
                "network/email_dns.tf",
                5,
            )
        )

    # ZDNS-006: DKIM >= 2048-bit RSA or Ed25519 + rotation <= 180d
    dkim = dns.get("dkim", {}) or {}
    key_bits = int(dkim.get("key_bits", 0) or 0)
    dkim_algo = str(dkim.get("algorithm", "rsa")).lower()
    rot_days = int(dkim.get("rotation_days", 999) or 999)
    strong_dkim = (dkim_algo == "ed25519") or (key_bits >= 2048)
    if not bool(dkim.get("enabled", False)) or not strong_dkim or rot_days > 180:
        findings.append(
            _make_finding(
                "ZDNS-006",
                f"dkim.{domain}",
                "DKIM is disabled, uses keys < 2048 bits, or lacks <=180-day selector rotation.",
                f"enabled={dkim.get('enabled', False)}, algorithm={dkim_algo!r}, key_bits={key_bits}, rotation_days={rot_days}",
                "network/email_dns.tf",
                9,
            )
        )

    # ZDNS-007: MTA-STS enforce & TLS-RPT
    mta_sts = dns.get("mta_sts", {}) or {}
    tls_rpt = str(dns.get("tls_rpt_record", "")).strip()
    if (
        str(mta_sts.get("mode", "none")).lower() != "enforce"
        or int(mta_sts.get("max_age", 0) or 0) < 604800
        or not tls_rpt.startswith("v=TLSRPTv1;")
    ):
        findings.append(
            _make_finding(
                "ZDNS-007",
                f"_mta-sts.{domain}",
                "MTA-STS is not enforcing (max_age >= 604800) or _smtp._tls TLS-RPT record is missing.",
                f"mta_sts={mta_sts!r}, tls_rpt={tls_rpt!r}",
                "network/email_dns.tf",
                14,
            )
        )

    # ZDNS-008: CAA issuance restriction + issuewild + iodef
    caa_records = dns.get("caa_records", []) or []
    has_issue = any(str(r.get("tag", "")).lower() == "issue" and str(r.get("value", "")).strip() for r in caa_records)
    has_issuewild = any(str(r.get("tag", "")).lower() == "issuewild" and str(r.get("value", "")).strip() for r in caa_records)
    has_iodef = any(str(r.get("tag", "")).lower() == "iodef" and str(r.get("value", "")).strip() for r in caa_records)
    wildcard_any = any(str(r.get("value", "")).strip() == "*" for r in caa_records)
    if not (has_issue and has_issuewild and has_iodef) or wildcard_any:
        findings.append(
            _make_finding(
                "ZDNS-008",
                f"caa.{domain}",
                "CAA policy is incomplete (missing issue, issuewild, or iodef) or allows unrestricted wildcard issuance.",
                f"has_issue={has_issue}, has_issuewild={has_issuewild}, has_iodef={has_iodef}, wildcard_any={wildcard_any}",
                "network/dns_zone.tf",
                18,
            )
        )

    # ZDNS-009: DANE / TLSA records
    tlsa_records = dns.get("tlsa_records", []) or []
    valid_tlsa = any(
        int(r.get("usage", -1)) in (2, 3) and int(r.get("selector", -1)) in (0, 1) and int(r.get("matching_type", -1)) in (1, 2)
        for r in tlsa_records
    )
    if not valid_tlsa:
        findings.append(
            _make_finding(
                "ZDNS-009",
                f"_25._tcp.mail.{domain}",
                "Valid DANE/TLSA (3 1 1 or 2 1 1) records are missing for mail/critical TLS services.",
                f"tlsa_count={len(tlsa_records)}",
                "network/dns_zone.tf",
                22,
            )
        )

    # ZDNS-010: Dangling CNAME / NS subdomain takeover detection
    for rec in dns.get("records", []) or []:
        rtype = str(rec.get("type", "")).upper()
        target = str(rec.get("target", "")).lower()
        name = str(rec.get("name", domain))
        dangling_flag = bool(rec.get("dangling", False)) or bool(rec.get("nxdomain_target", False))
        lame_ns = (rtype == "NS" and bool(rec.get("lame_delegation", False)))
        suspicious_unclaimed = (
            rtype in ("CNAME", "ALIAS")
            and any(pat in target for pat in DANGLING_TARGET_PATTERNS)
            and not bool(rec.get("target_verified_active", True))
        )
        if dangling_flag or lame_ns or suspicious_unclaimed:
            findings.append(
                _make_finding(
                    "ZDNS-010",
                    f"dns.{rtype}.{name}",
                    f"Dangling {rtype} record '{name}' -> '{target}' is vulnerable to subdomain takeover.",
                    f"dangling={dangling_flag}, lame_ns={lame_ns}, target={target!r}",
                    "network/dns_records.tf",
                    int(rec.get("line", 1)),
                )
            )

    # ZDNS-011: AXFR/IXFR transfer restriction with TSIG
    zt = dns.get("zone_transfer", {}) or {}
    if bool(zt.get("public_axfr_allowed", False)) or not bool(zt.get("tsig_hmac_sha256_required", False)) or not bool(zt.get("secondary_ip_acl_enforced", False)):
        findings.append(
            _make_finding(
                "ZDNS-011",
                f"dns.axfr.{domain}",
                "DNS zone transfer (AXFR/IXFR) is publicly exposed or lacks TSIG HMAC-SHA256 + IP ACL.",
                f"zone_transfer={zt!r}",
                "network/bind_named.conf",
                1,
            )
        )

    # ZDNS-012: Multi-provider anycast DNS & registrar/registry lock
    res = dns.get("resilience", {}) or {}
    providers_cnt = int(res.get("authoritative_provider_count", 1) or 1)
    if providers_cnt < 2 or not bool(res.get("registrar_lock", False)) or not bool(res.get("registry_lock", False)):
        findings.append(
            _make_finding(
                "ZDNS-012",
                f"dns.resilience.{domain}",
                "Domain lacks multi-provider authoritative DNS redundancy or registrar/registry transfer locks.",
                f"providers={providers_cnt}, registrar_lock={res.get('registrar_lock', False)}, registry_lock={res.get('registry_lock', False)}",
                "network/dns_zone.tf",
                30,
            )
        )

    # ZDNS-013 & ZDNS-014: RPKI ROA coverage & RFC 9319 minimal maxLength
    announced = bgp.get("announced_prefixes", []) or []
    roas = bgp.get("rpki_roas", []) or []
    for item in announced:
        pfx = str(item.get("prefix", ""))
        asn = int(item.get("origin_asn", 0) or 0)
        covered, tight, detail = _prefix_covered_by_roa(pfx, asn, roas)
        if not covered:
            findings.append(
                _make_finding(
                    "ZDNS-013",
                    f"bgp.prefix.{pfx}",
                    f"Announced prefix {pfx} (AS{asn}) has no valid RPKI ROA coverage.",
                    detail,
                    "network/bgp_rpki.json",
                    1,
                )
            )
        elif not tight:
            findings.append(
                _make_finding(
                    "ZDNS-014",
                    f"bgp.roa.{pfx}",
                    f"RPKI ROA for {pfx} (AS{asn}) violates RFC 9319 with overly loose maxLength.",
                    detail,
                    "network/bgp_rpki.json",
                    4,
                )
            )

    # ZDNS-015: ROV Drop policy enforced on edge routers
    rov = bgp.get("rov_policy", {}) or {}
    if not bool(rov.get("enabled", False)) or str(rov.get("invalid_action", "accept")).lower() != "drop":
        findings.append(
            _make_finding(
                "ZDNS-015",
                "bgp.rov_policy",
                "Edge BGP routers do not enforce RPKI Route Origin Validation (ROV) DROP action on Invalid prefixes.",
                f"enabled={rov.get('enabled', False)}, invalid_action={rov.get('invalid_action', 'accept')!r}",
                "network/edge_bgp.cfg",
                1,
            )
        )

    # ZDNS-016: Unannounced blocks AS0 ROA & IRR/AS-SET filtering
    unannounced = bgp.get("unannounced_prefixes", []) or []
    missing_as0 = []
    for u_pfx in unannounced:
        covered_as0, _, _ = _prefix_covered_by_roa(str(u_pfx), 0, roas)
        if not covered_as0:
            missing_as0.append(str(u_pfx))
    irr_cfg = bgp.get("irr_filtering", {}) or {}
    if missing_as0 or not bool(irr_cfg.get("as_set_prefix_filters_enabled", False)):
        findings.append(
            _make_finding(
                "ZDNS-016",
                "bgp.as0_and_irr",
                "Unannounced allocated prefixes lack AS0 ROAs or IRR AS-SET prefix-list filtering is disabled.",
                f"missing_as0={missing_as0}, as_set_prefix_filters_enabled={irr_cfg.get('as_set_prefix_filters_enabled', False)}",
                "network/bgp_rpki.json",
                10,
            )
        )

    # ZDNS-017, ZDNS-018, ZDNS-019: eBGP peering hardening (TCP-AO/MD5, GTSM, max-prefix & bogon/private ASN)
    peers = bgp.get("ebgp_peers", []) or []
    for peer in peers:
        pname = str(peer.get("name", peer.get("neighbor_ip", "peer")))
        auth = str(peer.get("auth", "none")).lower()
        if auth not in ("tcp-ao", "md5"):
            findings.append(
                _make_finding(
                    "ZDNS-017",
                    f"bgp.peer.{pname}",
                    f"eBGP peer '{pname}' lacks TCP-AO (RFC 5925) or MD5 session authentication.",
                    f"auth={auth!r}",
                    "network/edge_bgp.cfg",
                    15,
                )
            )
        direct_hop = bool(peer.get("direct_ebgp", True))
        gtsm = bool(peer.get("gtsm_ttl_security", False))
        if direct_hop and not gtsm:
            findings.append(
                _make_finding(
                    "ZDNS-018",
                    f"bgp.peer.{pname}",
                    f"Direct eBGP peer '{pname}' lacks RFC 5082 GTSM (ttl-security hops 1).",
                    f"direct_ebgp={direct_hop}, gtsm_ttl_security={gtsm}",
                    "network/edge_bgp.cfg",
                    18,
                )
            )
        max_pfx = int(peer.get("max_prefix_limit", 0) or 0)
        bogon_filter = bool(peer.get("bogon_and_private_asn_filter", False))
        if max_pfx <= 0 or not bogon_filter:
            findings.append(
                _make_finding(
                    "ZDNS-019",
                    f"bgp.peer.{pname}",
                    f"eBGP peer '{pname}' lacks maximum-prefix guardrail or bogon/private-ASN ingress filter.",
                    f"max_prefix_limit={max_pfx}, bogon_and_private_asn_filter={bogon_filter}",
                    "network/edge_bgp.cfg",
                    21,
                )
            )

    # ZDNS-020: Redundant RTR validator caches (>= 2) + BMP/external hijack alerting
    rtr = bgp.get("rtr_validators", {}) or {}
    rtr_count = int(rtr.get("redundant_cache_count", 0) or 0)
    rtr_tls = bool(rtr.get("encrypted_transport", False))
    bmp_alert = bool(bgp.get("hijack_telemetry_enabled", False))
    if rtr_count < 2 or not rtr_tls or not bmp_alert:
        findings.append(
            _make_finding(
                "ZDNS-020",
                "bgp.rtr_and_telemetry",
                "RPKI RTR cache redundancy (<2), encrypted RTR transport, or BGP hijack/leak telemetry is missing.",
                f"redundant_cache_count={rtr_count}, encrypted_transport={rtr_tls}, hijack_telemetry_enabled={bmp_alert}",
                "network/edge_bgp.cfg",
                30,
            )
        )

    findings.sort(key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.rule_id, f.resource))
    score = _compute_pillar_score(findings)
    digest = hashlib.sha256(
        json.dumps([f.to_dict() for f in findings], sort_keys=True).encode("utf-8")
    ).hexdigest()

    return {
        "pillar": "zerotrust_dns_bgp",
        "tool_alignment": "LS-102 (ZeroTrustDNSBGPGuard Pro) / tool_206",
        "rules_evaluated": len(ZDNS_RULES),
        "finding_count": len(findings),
        "score": score,
        "evidence_digest": digest,
        "findings": [f.to_dict() for f in findings],
    }


def _compute_pillar_score(findings: list[AuditFinding]) -> int:
    penalty = 0
    seen_rules: set[str] = set()
    weights = {"CRITICAL": 12, "HIGH": 7, "MEDIUM": 4, "LOW": 2}
    for f in findings:
        if f.rule_id not in seen_rules:
            penalty += weights.get(f.severity, 3)
            seen_rules.add(f.rule_id)
    return max(0, 100 - penalty)


def build_hardened_dns_bgp_sample() -> dict[str, Any]:
    """Return a hardened DNS/Email/BGP RPKI posture passing all ZDNS-001..ZDNS-020 rules."""
    return {
        "dns": {
            "domain": "enterprise-bank.example",
            "dnssec": {
                "enabled": True,
                "ds_published_at_parent": True,
                "algorithm": 13,
                "denial_of_existence": "NSEC3",
                "nsec3_opt_out": False,
                "rrsig_validity_days": 14,
                "automated_key_rollover": True,
            },
            "dmarc_record": "v=DMARC1; p=reject; sp=reject; pct=100; adkim=s; aspf=s; rua=mailto:dmarc-rua@enterprise-bank.example",
            "spf_record": "v=spf1 ip4:198.51.100.0/24 include:_spf.mail-relay.example -all",
            "spf_dns_lookups": 4,
            "dkim": {
                "enabled": True,
                "algorithm": "rsa",
                "key_bits": 2048,
                "rotation_days": 90,
            },
            "mta_sts": {"mode": "enforce", "max_age": 1209600},
            "tls_rpt_record": "v=TLSRPTv1; rua=mailto:tls-rpt@enterprise-bank.example",
            "caa_records": [
                {"tag": "issue", "value": "digicert.com"},
                {"tag": "issuewild", "value": ";"},
                {"tag": "iodef", "value": "mailto:pki-sec@enterprise-bank.example"},
            ],
            "tlsa_records": [
                {"host": "_25._tcp.mx1.enterprise-bank.example", "usage": 3, "selector": 1, "matching_type": 1},
            ],
            "records": [
                {
                    "name": "portal.enterprise-bank.example",
                    "type": "CNAME",
                    "target": "edge.enterprise-bank.example",
                    "dangling": False,
                    "target_verified_active": True,
                    "line": 12,
                }
            ],
            "zone_transfer": {
                "public_axfr_allowed": False,
                "tsig_hmac_sha256_required": True,
                "secondary_ip_acl_enforced": True,
            },
            "resilience": {
                "authoritative_provider_count": 2,
                "registrar_lock": True,
                "registry_lock": True,
            },
        },
        "bgp": {
            "announced_prefixes": [
                {"prefix": "198.51.100.0/24", "origin_asn": 64512},
                {"prefix": "2001:db8:100::/48", "origin_asn": 64512},
            ],
            "unannounced_prefixes": ["203.0.113.0/24"],
            "rpki_roas": [
                {"prefix": "198.51.100.0/24", "asn": 64512, "max_length": 24},
                {"prefix": "2001:db8:100::/48", "asn": 64512, "max_length": 48},
                {"prefix": "203.0.113.0/24", "asn": 0, "max_length": 24},
            ],
            "rov_policy": {"enabled": True, "invalid_action": "drop"},
            "irr_filtering": {"as_set_prefix_filters_enabled": True},
            "ebgp_peers": [
                {
                    "name": "transit-tier1-east",
                    "neighbor_ip": "192.0.2.1",
                    "auth": "tcp-ao",
                    "direct_ebgp": True,
                    "gtsm_ttl_security": True,
                    "max_prefix_limit": 1100000,
                    "bogon_and_private_asn_filter": True,
                }
            ],
            "rtr_validators": {"redundant_cache_count": 2, "encrypted_transport": True},
            "hijack_telemetry_enabled": True,
        },
    }


def build_vulnerable_dns_bgp_sample() -> dict[str, Any]:
    """Return a vulnerable DNS/Email/BGP posture triggering all 20 ZDNS rules."""
    return {
        "dns": {
            "domain": "legacy-corp.example",
            "dnssec": {
                "enabled": False,
                "ds_published_at_parent": False,
                "algorithm": 5,
                "denial_of_existence": "NSEC",
                "nsec3_opt_out": True,
                "rrsig_validity_days": 90,
                "automated_key_rollover": False,
            },
            "dmarc_record": "v=DMARC1; p=none; pct=50",
            "spf_record": "v=spf1 include:a.example include:b.example ?all",
            "spf_dns_lookups": 14,
            "dkim": {"enabled": True, "algorithm": "rsa", "key_bits": 1024, "rotation_days": 400},
            "mta_sts": {"mode": "testing", "max_age": 3600},
            "tls_rpt_record": "",
            "caa_records": [],
            "tlsa_records": [],
            "records": [
                {
                    "name": "promo.legacy-corp.example",
                    "type": "CNAME",
                    "target": "old-campaign.s3-website-us-east-1.amazonaws.com",
                    "dangling": True,
                    "target_verified_active": False,
                    "line": 42,
                }
            ],
            "zone_transfer": {
                "public_axfr_allowed": True,
                "tsig_hmac_sha256_required": False,
                "secondary_ip_acl_enforced": False,
            },
            "resilience": {
                "authoritative_provider_count": 1,
                "registrar_lock": False,
                "registry_lock": False,
            },
        },
        "bgp": {
            "announced_prefixes": [
                {"prefix": "198.51.100.0/24", "origin_asn": 64520},
                {"prefix": "203.0.113.0/24", "origin_asn": 64520},
            ],
            "unannounced_prefixes": ["192.0.2.0/24"],
            "rpki_roas": [
                {"prefix": "203.0.113.0/24", "asn": 64520, "max_length": 28},
            ],
            "rov_policy": {"enabled": False, "invalid_action": "accept"},
            "irr_filtering": {"as_set_prefix_filters_enabled": False},
            "ebgp_peers": [
                {
                    "name": "peer-unhardened",
                    "neighbor_ip": "192.0.2.99",
                    "auth": "none",
                    "direct_ebgp": True,
                    "gtsm_ttl_security": False,
                    "max_prefix_limit": 0,
                    "bogon_and_private_asn_filter": False,
                }
            ],
            "rtr_validators": {"redundant_cache_count": 1, "encrypted_transport": False},
            "hijack_telemetry_enabled": False,
        },
    }
