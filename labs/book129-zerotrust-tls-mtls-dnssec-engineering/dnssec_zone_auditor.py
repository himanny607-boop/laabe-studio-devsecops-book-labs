#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Zero-Dependency DNSSEC Zone, DS/DNSKEY, NSEC3, CAA & DANE/TLSA Auditor (Book129 / LS-62 / tool_102).
Implements RFC 4034 Key Tag calculation, RFC 4034/4509/6605 DS Digest verification
(SHA-256 / SHA-384), RFC 5155/9276 NSEC3 governance, and rules DNSSEC-001 through DNSSEC-020.
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import struct
from typing import Any, Dict, List, Optional

from x509_tls_auditor import AuditFinding

# RFC 8624 DNSSEC Algorithm numbers
DEPRECATED_DNSSEC_ALGS = {1: "RSAMD5", 3: "DSA", 5: "RSASHA1", 6: "DSA-NSEC3-SHA1", 7: "RSASHA1-NSEC3-SHA1", 12: "ECC-GOST"}
RECOMMENDED_DNSSEC_ALGS = {13: "ECDSAP256SHA256", 14: "ECDSAP384SHA384", 15: "ED25519", 16: "ED448", 8: "RSASHA256", 10: "RSASHA512"}


def encode_dns_wire_name(name: str) -> bytes:
    """Encode a DNS domain name into canonical lowercase wire format (RFC 4034 Section 6.2)."""
    cleaned = name.strip().lower().rstrip(".")
    if not cleaned:
        return b"\x00"
    out = bytearray()
    for label in cleaned.split("."):
        lb = label.encode("ascii")
        if not (1 <= len(lb) <= 63):
            raise ValueError(f"Invalid DNS label length: {label!r}")
        out.append(len(lb))
        out.extend(lb)
    out.append(0)
    return bytes(out)


def build_dnskey_rdata(flags: int, protocol: int, algorithm: int, public_key_b64: str) -> bytes:
    """Construct canonical DNSKEY RDATA wire bytes (flags:u16 | protocol:u8 | alg:u8 | pubkey)."""
    pk = base64.b64decode(public_key_b64)
    return struct.pack("!HBB", flags, protocol, algorithm) + pk


def compute_dnskey_key_tag(flags: int, protocol: int, algorithm: int, public_key_b64: str) -> int:
    """Compute RFC 4034 Appendix B Key Tag for a DNSKEY record."""
    rdata = build_dnskey_rdata(flags, protocol, algorithm, public_key_b64)
    ac = 0
    for i, b in enumerate(rdata):
        ac += b if (i & 1) else (b << 8)
    ac += (ac >> 16) & 0xFFFF
    return ac & 0xFFFF


def compute_ds_digest(owner_name: str, flags: int, protocol: int, algorithm: int, public_key_b64: str, digest_type: int = 2) -> str:
    """
    Compute canonical RFC 4034/4509/6605 DS Digest hex string.
    digest_type: 1=SHA-1 (deprecated), 2=SHA-256 (mandatory), 4=SHA-384 (recommended).
    """
    wire_owner = encode_dns_wire_name(owner_name)
    rdata = build_dnskey_rdata(flags, protocol, algorithm, public_key_b64)
    payload = wire_owner + rdata
    if digest_type == 1:
        return hashlib.sha1(payload).hexdigest().upper()
    if digest_type == 2:
        return hashlib.sha256(payload).hexdigest().upper()
    if digest_type == 4:
        return hashlib.sha384(payload).hexdigest().upper()
    raise ValueError(f"Unsupported DS digest type: {digest_type}")


def _parse_iso_utc(ts: str) -> datetime.datetime:
    s = ts.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    dt = datetime.datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    return dt.astimezone(datetime.timezone.utc)


def audit_dnssec_zone(
    zone: Dict[str, Any],
    now: Optional[datetime.datetime] = None,
) -> List[AuditFinding]:
    """
    Audit a DNSSEC zone manifest against rules DNSSEC-001 through DNSSEC-020.

    Expected zone fields:
      zone_name: str
      dnssec_enabled: bool
      dnskeys: list[dict] ({flags, protocol, algorithm, public_key_b64, role, key_bits})
      ds_records: list[dict] ({key_tag, algorithm, digest_type, digest})
      rrsigs: list[dict] ({type_covered, algorithm, key_tag, inception, expiration})
      denial_of_existence: "NSEC3" | "NSEC" | "NONE"
      nsec3_params: dict ({hash_alg, flags, iterations, salt_hex})
      caa_records: list[dict] ({flags, tag, value})
      tlsa_records: list[dict] ({usage, selector, matching_type, cert_data_hex, port})
      soa: dict ({serial, refresh, retry, expire, minimum_ttl})
      edns_udp_payload_size: int
      zone_transfer_axfr_open: bool
      ksk_rollover_dual_ds: bool
      zsk_age_days: int
      ksk_age_days: int
    """
    now = now or datetime.datetime(2027, 3, 15, 0, 0, 0, tzinfo=datetime.timezone.utc)
    zname = str(zone.get("zone_name", "unknown.zone"))
    findings: List[AuditFinding] = []

    dnskeys = zone.get("dnskeys", []) or []
    ds_records = zone.get("ds_records", []) or []
    rrsigs = zone.get("rrsigs", []) or []

    # DNSSEC-001: DNSSEC disabled on authoritative zone
    if not zone.get("dnssec_enabled", False):
        findings.append(AuditFinding(
            rule_id="DNSSEC-001", severity="CRITICAL", domain="DNSSEC", target=zname,
            message="DNSSEC signing is disabled for this authoritative zone.",
            remediation="Sign the zone with ECDSAP256SHA256 (alg 13) or ED25519 (alg 15) and publish DS at parent registrar.",
            evidence={"dnssec_enabled": False},
        ))
        return findings

    # DNSSEC-002: Missing DNSKEY records
    if not dnskeys:
        findings.append(AuditFinding(
            rule_id="DNSSEC-002", severity="CRITICAL", domain="DNSSEC", target=zname,
            message="Zone claims DNSSEC enabled but publishes zero DNSKEY records.",
            remediation="Generate and publish KSK (flags 257) and ZSK (flags 256) DNSKEY RRsets.",
            evidence={"dnskey_count": 0},
        ))

    computed_keys: Dict[int, Dict[str, Any]] = {}
    has_ksk = False
    has_zsk = False

    for dk in dnskeys:
        flags = int(dk.get("flags", 256))
        proto = int(dk.get("protocol", 3))
        alg = int(dk.get("algorithm", 13))
        pub_b64 = str(dk.get("public_key_b64", ""))

        if flags == 257:
            has_ksk = True
        elif flags == 256:
            has_zsk = True

        # DNSSEC-003: Invalid DNSKEY protocol field (must be 3 per RFC 4034)
        if proto != 3:
            findings.append(AuditFinding(
                rule_id="DNSSEC-003", severity="HIGH", domain="DNSSEC", target=zname,
                message=f"Invalid DNSKEY protocol value {proto} (RFC 4034 mandates 3).",
                remediation="Set DNSKEY protocol field strictly to 3.",
                evidence={"protocol": proto},
            ))

        # DNSSEC-004: Deprecated DNSSEC cryptographic algorithm (RFC 8624)
        if alg in DEPRECATED_DNSSEC_ALGS:
            findings.append(AuditFinding(
                rule_id="DNSSEC-004", severity="CRITICAL", domain="DNSSEC", target=zname,
                message=f"Deprecated DNSSEC algorithm {alg} ({DEPRECATED_DNSSEC_ALGS[alg]}) detected.",
                remediation="Migrate to ECDSAP256SHA256 (13) or ED25519 (15) via double-signing algorithm rollover.",
                evidence={"algorithm": alg, "name": DEPRECATED_DNSSEC_ALGS[alg]},
            ))

        # DNSSEC-005: Weak RSA DNSKEY modulus (< 2048 for KSK or < 1280 for ZSK)
        kbits = int(dk.get("key_bits", 0) or 0)
        if alg in (8, 10) and kbits > 0 and ((flags == 257 and kbits < 2048) or (flags == 256 and kbits < 1280)):
            findings.append(AuditFinding(
                rule_id="DNSSEC-005", severity="HIGH", domain="DNSSEC", target=zname,
                message=f"RSA DNSKEY (flags={flags}) key size {kbits} bits is below recommended strength.",
                remediation="Use >= 2048-bit RSA KSK or migrate to ECDSA P-256 (alg 13) / Ed25519 (alg 15).",
                evidence={"flags": flags, "key_bits": kbits},
            ))

        if pub_b64:
            ktag = compute_dnskey_key_tag(flags, proto, alg, pub_b64)
            computed_keys[ktag] = dk

    # DNSSEC-006: Missing KSK/ZSK separation or missing SEP bit (257)
    if dnskeys and not has_ksk:
        findings.append(AuditFinding(
            rule_id="DNSSEC-006", severity="HIGH", domain="DNSSEC", target=zname,
            message="No Key Signing Key (KSK, flags=257) present in DNSKEY RRset.",
            remediation="Publish a dedicated SEP KSK (flags=257) or CSK with SEP bit set.",
            evidence={"has_ksk": has_ksk, "has_zsk": has_zsk},
        ))

    # DNSSEC-007: Missing parent DS delegation record (broken chain of trust)
    if not ds_records:
        findings.append(AuditFinding(
            rule_id="DNSSEC-007", severity="CRITICAL", domain="DNSSEC", target=zname,
            message="No DS record published at parent zone; DNSSEC chain of trust is broken (unsigned island).",
            remediation="Publish DS record with digest_type=2 (SHA-256) matching active KSK at parent registrar.",
            evidence={"ds_count": 0},
        ))

    # DNSSEC-008 & DNSSEC-009: DS digest type (SHA-1 deprecated) & cryptographic DS-to-DNSKEY match
    matched_ds = 0
    for ds in ds_records:
        dtype = int(ds.get("digest_type", 2))
        dtag = int(ds.get("key_tag", -1))
        ddig = str(ds.get("digest", "")).upper()
        if dtype == 1:
            findings.append(AuditFinding(
                rule_id="DNSSEC-008", severity="HIGH", domain="DNSSEC", target=zname,
                message=f"DS record for key_tag={dtag} uses deprecated SHA-1 digest (digest_type=1).",
                remediation="Publish SHA-256 (digest_type=2) or SHA-384 (digest_type=4) DS records and retire SHA-1.",
                evidence={"key_tag": dtag, "digest_type": dtype},
            ))
        if dtag in computed_keys:
            dk = computed_keys[dtag]
            expected = compute_ds_digest(
                zname,
                int(dk.get("flags", 257)),
                int(dk.get("protocol", 3)),
                int(dk.get("algorithm", 13)),
                str(dk.get("public_key_b64", "")),
                digest_type=dtype,
            )
            if expected == ddig:
                matched_ds += 1
            else:
                findings.append(AuditFinding(
                    rule_id="DNSSEC-009", severity="CRITICAL", domain="DNSSEC", target=zname,
                    message=f"DS digest mismatch for key_tag={dtag}: zone will SERVFAIL on validating resolvers.",
                    remediation="Recompute DS digest from active KSK DNSKEY and update parent delegation immediately.",
                    evidence={"key_tag": dtag, "expected_prefix": expected[:16], "actual_prefix": ddig[:16]},
                ))
        else:
            findings.append(AuditFinding(
                rule_id="DNSSEC-009", severity="CRITICAL", domain="DNSSEC", target=zname,
                message=f"Parent DS references key_tag={dtag} which does not exist in child DNSKEY RRset.",
                remediation="Ensure DS key_tag matches an active KSK in the child zone.",
                evidence={"orphan_ds_key_tag": dtag},
            ))

    # DNSSEC-010 & DNSSEC-011: RRSIG expiration / validity window & excessive validity span
    for sig in rrsigs:
        inc = _parse_iso_utc(sig["inception"])
        exp = _parse_iso_utc(sig["expiration"])
        rtype = sig.get("type_covered", "UNKNOWN")
        if now < inc or now > exp:
            findings.append(AuditFinding(
                rule_id="DNSSEC-010", severity="CRITICAL", domain="DNSSEC", target=zname,
                message=f"RRSIG for {rtype} is expired or not yet valid ({sig['inception']} to {sig['expiration']}).",
                remediation="Verify automated zone re-signing daemon and clock synchronization immediately.",
                evidence={"type_covered": rtype, "expiration": sig["expiration"]},
            ))
        elif (exp - now).days < 3:
            findings.append(AuditFinding(
                rule_id="DNSSEC-010", severity="HIGH", domain="DNSSEC", target=zname,
                message=f"RRSIG for {rtype} expires in less than 72 hours.",
                remediation="Configure automatic RRSIG refresh at 50% remaining signature lifetime.",
                evidence={"type_covered": rtype, "hours_remaining": round((exp - now).total_seconds() / 3600, 1)},
            ))
        if (exp - inc).days > 35:
            findings.append(AuditFinding(
                rule_id="DNSSEC-011", severity="MEDIUM", domain="DNSSEC", target=zname,
                message=f"RRSIG for {rtype} has excessive validity window of {(exp - inc).days} days (> 35d).",
                remediation="Keep RRSIG lifetimes between 7 and 30 days to bound replay exposure.",
                evidence={"type_covered": rtype, "window_days": (exp - inc).days},
            ))

    # DNSSEC-012, DNSSEC-013, DNSSEC-014: NSEC vs NSEC3 & RFC 9276 NSEC3 parameter hardening
    denial = str(zone.get("denial_of_existence", "NSEC3")).upper()
    if denial == "NSEC":
        findings.append(AuditFinding(
            rule_id="DNSSEC-012", severity="MEDIUM", domain="DNSSEC", target=zname,
            message="Zone uses plain NSEC records, permitting trivial offline zone walking/enumeration.",
            remediation="Adopt NSEC3 (RFC 5155/9276) with 0 iterations and empty salt, or NSEC white lies.",
            evidence={"denial_of_existence": "NSEC"},
        ))
    elif denial == "NSEC3":
        n3 = zone.get("nsec3_params", {}) or {}
        iters = int(n3.get("iterations", 0))
        salt_hex = str(n3.get("salt_hex", ""))
        n3_flags = int(n3.get("flags", 0))
        if iters > 0:
            findings.append(AuditFinding(
                rule_id="DNSSEC-013", severity="MEDIUM", domain="DNSSEC", target=zname,
                message=f"NSEC3 iterations={iters} violates RFC 9276 recommendation (iterations=0 prevents CPU exhaustion DoS).",
                remediation="Set NSEC3 iterations to 0 per RFC 9276 Section 3.1.",
                evidence={"nsec3_iterations": iters},
            ))
        if len(salt_hex) > 16:
            findings.append(AuditFinding(
                rule_id="DNSSEC-014", severity="LOW", domain="DNSSEC", target=zname,
                message=f"NSEC3 salt length ({len(salt_hex)//2} bytes) is unnecessarily long (RFC 9276 recommends empty salt).",
                remediation="Use empty NSEC3 salt ('-') per RFC 9276.",
                evidence={"salt_hex": salt_hex},
            ))
        if n3_flags & 1:
            findings.append(AuditFinding(
                rule_id="DNSSEC-015", severity="MEDIUM", domain="DNSSEC", target=zname,
                message="NSEC3 Opt-Out flag (bit 0) enabled on non-TLD zone, leaving insecure delegations unsigned.",
                remediation="Disable NSEC3 Opt-Out (flags=0) for enterprise zones.",
                evidence={"nsec3_flags": n3_flags},
            ))

    # DNSSEC-016: Missing CAA record to restrict CA issuance
    caa = zone.get("caa_records", []) or []
    if "caa_records" in zone and not caa:
        findings.append(AuditFinding(
            rule_id="DNSSEC-016", severity="MEDIUM", domain="DNSSEC", target=zname,
            message="No DNS CAA records published; any public WebPKI CA may issue certificates for this domain.",
            remediation="Publish CAA 0 issue \"letsencrypt.org\" (or authorized CA) and 0 iodef reporting URI.",
            evidence={"caa_count": 0},
        ))

    # DNSSEC-017: DANE / TLSA record hygiene (recommend 3 1 1 = DANE-EE SPKI SHA-256)
    for tlsa in zone.get("tlsa_records", []) or []:
        u, s, m = int(tlsa.get("usage", -1)), int(tlsa.get("selector", -1)), int(tlsa.get("matching_type", -1))
        if m == 0 or (u not in (2, 3)):
            findings.append(AuditFinding(
                rule_id="DNSSEC-017", severity="LOW", domain="DNSSEC", target=zname,
                message=f"TLSA record uses suboptimal parameters ({u} {s} {m}); DANE-EE SPKI SHA-256 (3 1 1) is preferred.",
                remediation="Publish TLSA 3 1 1 (DANE-EE, SPKI, SHA-256) or 2 1 1 (DANE-TA) for stable key pinning.",
                evidence={"tlsa": [u, s, m]},
            ))

    # DNSSEC-018: EDNS0 UDP buffer size fragmentation risk (> 1232 bytes, DNS Flag Day 2020)
    edns = zone.get("edns_udp_payload_size")
    if edns is not None and int(edns) > 1232:
        findings.append(AuditFinding(
            rule_id="DNSSEC-018", severity="MEDIUM", domain="DNSSEC", target=zname,
            message=f"EDNS0 UDP payload size {edns} exceeds 1232-byte IPv6-safe threshold (IP fragmentation spoof risk).",
            remediation="Clamp authoritative EDNS0 UDP payload size to 1232 bytes (DNS Flag Day 2020 standard).",
            evidence={"edns_udp_payload_size": edns},
        ))

    # DNSSEC-019: Unrestricted AXFR zone transfer
    if zone.get("zone_transfer_axfr_open") is True:
        findings.append(AuditFinding(
            rule_id="DNSSEC-019", severity="HIGH", domain="DNSSEC", target=zname,
            message="Authoritative server allows unauthenticated AXFR zone transfers.",
            remediation="Restrict AXFR/IXFR strictly to secondary nameservers authenticated with TSIG (HMAC-SHA256).",
            evidence={"zone_transfer_axfr_open": True},
        ))

    # DNSSEC-020: Overdue ZSK/KSK cryptographic key rollover
    zsk_age = int(zone.get("zsk_age_days", 0) or 0)
    ksk_age = int(zone.get("ksk_age_days", 0) or 0)
    if zsk_age > 180 or ksk_age > 730:
        findings.append(AuditFinding(
            rule_id="DNSSEC-020", severity="MEDIUM", domain="DNSSEC", target=zname,
            message=f"DNSSEC key rollover overdue (ZSK age={zsk_age}d, KSK age={ksk_age}d).",
            remediation="Automate ZSK pre-publish rollover every 90 days and KSK double-DS rollover every 365–730 days.",
            evidence={"zsk_age_days": zsk_age, "ksk_age_days": ksk_age},
        ))

    return findings
