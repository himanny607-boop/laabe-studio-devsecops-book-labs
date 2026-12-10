#!/usr/bin/env python3
"""Zero-Dependency X.509 ASN.1 DER/PEM Certificate Chain & TLS Policy Auditor.

Implements a pure Python 3.11+ standard-library ASN.1 DER parser and encoder,
X.509 v3 certificate and chain analyzer, offline synthetic DER/PEM certificate
builder for deterministic testing without OpenSSL, twenty certificate and TLS
policy security rules (CERT-001 through CERT-020), deterministic 0-100 risk
scoring (A+ through F), and JSON / Markdown / SARIF 2.1.0 reporting.

Usage:
    PYTHONDONTWRITEBYTECODE=1 python3 -B x509_tls_cert_auditor.py <cert_or_json> [options]
    PYTHONDONTWRITEBYTECODE=1 python3 -B x509_tls_cert_auditor.py --generate-sample-chain

Exit codes:
    0 - Policy check passed (no findings >= --fail-on threshold and score >= --min-score)
    1 - Policy violation detected
    2 - Input parse error, malformed ASN.1/PEM/JSON, or I/O error
"""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import sys
from typing import Any

TOOL_NAME = "CertGuard-ZeroDep"
TOOL_VERSION = "1.0.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"

CAB_FORUM_MAX_LEAF_DAYS = 398


class Severity(str, Enum):
    """Normalized severity levels for certificate and TLS policy findings."""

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
    Severity.CRITICAL: "9.1",
    Severity.HIGH: "7.5",
    Severity.MEDIUM: "5.3",
    Severity.LOW: "2.6",
}


class Asn1ParseError(Exception):
    """Raised when ASN.1 DER, PEM, or TLS snapshot input is malformed."""


# ---------------------------------------------------------------------------
# Well-Known X.509, Algorithm, Curve & Extension OIDs
# ---------------------------------------------------------------------------

ATTR_OID_NAMES: dict[str, str] = {
    "2.5.4.3": "CN",
    "2.5.4.6": "C",
    "2.5.4.7": "L",
    "2.5.4.8": "ST",
    "2.5.4.10": "O",
    "2.5.4.11": "OU",
    "2.5.4.5": "serialNumber",
    "1.2.840.113549.1.9.1": "emailAddress",
}

SIG_ALG_OIDS: dict[str, str] = {
    "1.2.840.113549.1.1.2": "md2WithRSAEncryption",
    "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.113549.1.1.10": "rsassaPss",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
}

WEAK_SIG_OIDS: set[str] = {
    "1.2.840.113549.1.1.2",
    "1.2.840.113549.1.1.4",
    "1.2.840.113549.1.1.5",
    "1.2.840.10045.4.1",
}

PUBKEY_ALG_OIDS: dict[str, str] = {
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.10045.2.1": "ECDSA",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
}

EC_CURVE_OIDS: dict[str, tuple[str, int, bool]] = {
    # oid: (curve_name, bits, is_strong)
    "1.2.840.10045.3.1.1": ("secp192r1", 192, False),
    "1.3.132.0.33": ("secp224r1", 224, False),
    "1.2.840.10045.3.1.7": ("secp256r1", 256, True),
    "1.3.132.0.34": ("secp384r1", 384, True),
    "1.3.132.0.35": ("secp521r1", 521, True),
    "1.3.132.0.10": ("secp256k1", 256, False),
}

EXT_OID_SAN = "2.5.29.17"
EXT_OID_BASIC_CONSTRAINTS = "2.5.29.19"
EXT_OID_KEY_USAGE = "2.5.29.15"
EXT_OID_EKU = "2.5.29.37"
EXT_OID_SKI = "2.5.29.14"
EXT_OID_AKI = "2.5.29.35"
EXT_OID_TLS_FEATURE = "1.3.6.1.5.5.7.1.24"
EXT_OID_CT_SCT = "1.3.6.1.4.1.11129.2.4.2"

EKU_OID_NAMES: dict[str, str] = {
    "1.3.6.1.5.5.7.3.1": "serverAuth",
    "1.3.6.1.5.5.7.3.2": "clientAuth",
    "1.3.6.1.5.5.7.3.3": "codeSigning",
    "1.3.6.1.5.5.7.3.4": "emailProtection",
    "1.3.6.1.5.5.7.3.8": "timeStamping",
    "1.3.6.1.5.5.7.3.9": "OCSPSigning",
}

KEY_USAGE_BIT_NAMES: tuple[str, ...] = (
    "digitalSignature",
    "nonRepudiation",
    "keyEncipherment",
    "dataEncipherment",
    "keyAgreement",
    "keyCertSign",
    "cRLSign",
    "encipherOnly",
    "decipherOnly",
)

DEPRECATED_TLS_PROTOCOLS: set[str] = {
    "sslv2",
    "ssl2",
    "sslv3",
    "ssl3",
    "tlsv1",
    "tlsv1.0",
    "tls1.0",
    "tls1",
    "tlsv1.1",
    "tls1.1",
}

WEAK_CIPHER_TOKENS: tuple[str, ...] = (
    "RC4",
    "3DES",
    "DES-CBC",
    "DES_CBC",
    "NULL",
    "ANULL",
    "ENULL",
    "EXPORT",
    "EXP-",
    "MD5",
    "IDEA",
    "SEED",
    "CAMELLIA128-SHA",
)


# ---------------------------------------------------------------------------
# Pure-Python ASN.1 DER Node & Parser
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Asn1Node:
    """Decoded ASN.1 DER Tag-Length-Value (TLV) tree node."""

    tag_class: int  # 0=UNIVERSAL, 1=APPLICATION, 2=CONTEXT, 3=PRIVATE
    constructed: bool
    tag_number: int
    value: bytes
    children: tuple["Asn1Node", ...] = ()
    offset: int = 0
    total_length: int = 0

    def is_universal(self, tag_num: int) -> bool:
        return self.tag_class == 0 and self.tag_number == tag_num

    def is_context(self, tag_num: int) -> bool:
        return self.tag_class == 2 and self.tag_number == tag_num


def parse_asn1_tlv(data: bytes, offset: int = 0) -> tuple[Asn1Node, int]:
    """Parse one ASN.1 DER TLV node starting at `offset` and return (node, next_offset)."""
    if offset >= len(data):
        raise Asn1ParseError(f"Unexpected end of DER input at offset {offset}")

    start = offset
    first = data[offset]
    offset += 1

    tag_class = (first >> 6) & 0x03
    constructed = bool(first & 0x20)
    tag_number = first & 0x1F

    if tag_number == 0x1F:
        tag_number = 0
        saw_octet = False
        while True:
            if offset >= len(data):
                raise Asn1ParseError(f"Truncated high-tag-number at offset {start}")
            octet = data[offset]
            offset += 1
            if not saw_octet and octet == 0x80:
                raise Asn1ParseError(f"Non-minimal DER high-tag encoding at offset {start}")
            saw_octet = True
            tag_number = (tag_number << 7) | (octet & 0x7F)
            if not (octet & 0x80):
                break
            if tag_number > 0xFFFFFFF:
                raise Asn1ParseError(f"Tag number overflow at offset {start}")

    if offset >= len(data):
        raise Asn1ParseError(f"Truncated DER length byte at offset {start}")

    length_byte = data[offset]
    offset += 1

    if length_byte == 0x80:
        raise Asn1ParseError(f"Indefinite DER length forbidden at offset {start}")
    if length_byte < 0x80:
        length = length_byte
    else:
        num_len_octets = length_byte & 0x7F
        if num_len_octets > 4 or offset + num_len_octets > len(data):
            raise Asn1ParseError(f"Invalid DER long-form length at offset {start}")
        len_bytes = data[offset : offset + num_len_octets]
        if len_bytes[0] == 0:
            raise Asn1ParseError(f"Non-canonical DER length leading zero at offset {start}")
        length = int.from_bytes(len_bytes, "big")
        if length < 128:
            raise Asn1ParseError(f"Non-canonical DER long-form length < 128 at offset {start}")
        offset += num_len_octets

    end = offset + length
    if end > len(data):
        raise Asn1ParseError(
            f"DER TLV length {length} exceeds buffer size {len(data)} at offset {start}"
        )

    value = data[offset:end]
    children: list[Asn1Node] = []
    if constructed:
        pos = 0
        while pos < len(value):
            child, pos = parse_asn1_tlv(value, pos)
            children.append(child)

    node = Asn1Node(
        tag_class=tag_class,
        constructed=constructed,
        tag_number=tag_number,
        value=value,
        children=tuple(children),
        offset=start,
        total_length=end - start,
    )
    return node, end


def parse_asn1_der(data: bytes) -> Asn1Node:
    """Parse a complete DER buffer and ensure there are no trailing garbage octets."""
    if not data:
        raise Asn1ParseError("Empty DER input")
    node, next_offset = parse_asn1_tlv(data, 0)
    if next_offset != len(data):
        raise Asn1ParseError(
            f"Trailing bytes after top-level DER object: consumed {next_offset} of {len(data)}"
        )
    return node


def decode_asn1_integer(node: Asn1Node) -> int:
    """Decode an ASN.1 INTEGER node into a Python int."""
    if not node.is_universal(2) or not node.value:
        raise Asn1ParseError("Expected non-empty ASN.1 INTEGER")
    return int.from_bytes(node.value, "big", signed=True)


def decode_asn1_boolean(node: Asn1Node) -> bool:
    """Decode an ASN.1 BOOLEAN node."""
    if not node.is_universal(1) or len(node.value) != 1:
        raise Asn1ParseError("Invalid ASN.1 BOOLEAN")
    return node.value[0] != 0x00


def decode_asn1_oid(node: Asn1Node) -> str:
    """Decode an ASN.1 OBJECT IDENTIFIER node into dotted decimal notation."""
    if not node.is_universal(6) or not node.value:
        raise Asn1ParseError("Invalid ASN.1 OBJECT IDENTIFIER")
    raw = node.value
    first = raw[0]
    if first < 40:
        arcs = [0, first]
    elif first < 80:
        arcs = [1, first - 40]
    else:
        arcs = [2, first - 80]

    val = 0
    in_arc = False
    for b in raw[1:]:
        if not in_arc and b == 0x80:
            raise Asn1ParseError("Non-canonical OID base-128 padding byte")
        in_arc = True
        val = (val << 7) | (b & 0x7F)
        if not (b & 0x80):
            arcs.append(val)
            val = 0
            in_arc = False
    if in_arc:
        raise Asn1ParseError("Truncated OID arc")
    return ".".join(str(a) for a in arcs)


def decode_asn1_bit_string(node: Asn1Node) -> tuple[int, bytes]:
    """Decode an ASN.1 BIT STRING into (unused_bits, payload_bytes)."""
    if not node.is_universal(3) or not node.value:
        raise Asn1ParseError("Invalid ASN.1 BIT STRING")
    unused = node.value[0]
    if unused > 7:
        raise Asn1ParseError(f"Invalid BIT STRING unused bits count: {unused}")
    return unused, node.value[1:]


def decode_asn1_string(node: Asn1Node) -> str:
    """Decode ASN.1 string types (UTF8String, PrintableString, IA5String, BMPString, TeletexString)."""
    if node.tag_class != 0:
        return node.value.decode("utf-8", errors="replace")
    if node.tag_number == 12:  # UTF8String
        return node.value.decode("utf-8")
    if node.tag_number in (19, 22, 20, 26):  # Printable, IA5, T61/Teletex, Visible
        return node.value.decode("latin-1")
    if node.tag_number == 30:  # BMPString (UTF-16BE)
        return node.value.decode("utf-16-be")
    return node.value.decode("utf-8", errors="replace")


def decode_asn1_time(node: Asn1Node) -> datetime:
    """Decode ASN.1 UTCTime (tag 23) or GeneralizedTime (tag 24) to UTC datetime."""
    text = node.value.decode("ascii")
    if node.is_universal(23):
        m = re.fullmatch(r"(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z", text)
        if not m:
            raise Asn1ParseError(f"Invalid UTCTime value: {text!r}")
        yy, mo, dd, hh, mi, ss = (int(g) for g in m.groups())
        year = 1900 + yy if yy >= 50 else 2000 + yy
        return datetime(year, mo, dd, hh, mi, ss, tzinfo=timezone.utc)
    if node.is_universal(24):
        m = re.fullmatch(r"(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.\d+)?Z", text)
        if not m:
            raise Asn1ParseError(f"Invalid GeneralizedTime value: {text!r}")
        yyyy, mo, dd, hh, mi, ss = (int(g) for g in m.groups())
        return datetime(yyyy, mo, dd, hh, mi, ss, tzinfo=timezone.utc)
    raise Asn1ParseError(f"Expected UTCTime or GeneralizedTime, got tag {node.tag_number}")


# ---------------------------------------------------------------------------
# Pure-Python ASN.1 DER Encoder & Offline Synthetic X.509 Certificate Builder
# ---------------------------------------------------------------------------


def der_length(length: int) -> bytes:
    """Encode an ASN.1 DER length field."""
    if length < 0x80:
        return bytes([length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def der_tlv(tag: int, content: bytes) -> bytes:
    """Encode a single-octet-tag ASN.1 DER TLV."""
    return bytes([tag]) + der_length(len(content)) + content


def der_int(value: int) -> bytes:
    """Encode a Python int as ASN.1 DER INTEGER."""
    if value == 0:
        return der_tlv(0x02, b"\x00")
    if value > 0:
        raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
        if raw[0] & 0x80:
            raw = b"\x00" + raw
        return der_tlv(0x02, raw)
    # Negative two's complement
    byte_len = ((value + 1).bit_length() + 8) // 8
    raw = value.to_bytes(byte_len, "big", signed=True)
    return der_tlv(0x02, raw)


def der_bool(value: bool) -> bytes:
    return der_tlv(0x01, b"\xff" if value else b"\x00")


def der_null() -> bytes:
    return b"\x05\x00"


def der_octet_string(data: bytes) -> bytes:
    return der_tlv(0x04, data)


def der_bit_string(data: bytes, unused_bits: int = 0) -> bytes:
    return der_tlv(0x03, bytes([unused_bits]) + data)


def der_utf8_string(text: str) -> bytes:
    return der_tlv(0x0C, text.encode("utf-8"))


def der_printable_string(text: str) -> bytes:
    return der_tlv(0x13, text.encode("ascii"))


def der_ia5_string(text: str) -> bytes:
    return der_tlv(0x16, text.encode("ascii"))


def der_oid(dotted: str) -> bytes:
    """Encode dotted OID string into ASN.1 DER OBJECT IDENTIFIER."""
    parts = [int(p) for p in dotted.split(".")]
    if len(parts) < 2:
        raise ValueError(f"OID requires at least 2 arcs: {dotted}")
    out = bytearray([parts[0] * 40 + parts[1]])
    for arc in parts[2:]:
        if arc == 0:
            out.append(0)
            continue
        chunks: list[int] = []
        n = arc
        while n > 0:
            chunks.append(n & 0x7F)
            n >>= 7
        for i in range(len(chunks) - 1, -1, -1):
            b = chunks[i]
            if i > 0:
                b |= 0x80
            out.append(b)
    return der_tlv(0x06, bytes(out))


def der_sequence(*items: bytes) -> bytes:
    return der_tlv(0x30, b"".join(items))


def der_set(*items: bytes) -> bytes:
    return der_tlv(0x31, b"".join(items))


def der_context(tag_num: int, content: bytes, constructed: bool = True) -> bytes:
    tag = (0xA0 if constructed else 0x80) | (tag_num & 0x1F)
    return der_tlv(tag, content)


def der_time(dt: datetime) -> bytes:
    """Encode a UTC datetime as UTCTime (1950-2049) or GeneralizedTime (>=2050)."""
    utc = dt.astimezone(timezone.utc)
    if 1950 <= utc.year <= 2049:
        return der_tlv(0x17, utc.strftime("%y%m%d%H%M%SZ").encode("ascii"))
    return der_tlv(0x18, utc.strftime("%Y%m%d%H%M%SZ").encode("ascii"))


def der_to_pem(der_bytes: bytes, label: str = "CERTIFICATE") -> str:
    """Wrap raw DER bytes in standard 64-column PEM armor."""
    b64 = base64.b64encode(der_bytes).decode("ascii")
    lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
    return f"-----BEGIN {label}-----\n" + "\n".join(lines) + f"\n-----END {label}-----\n"


def _encode_name(rdns: dict[str, str]) -> bytes:
    name_to_oid = {v: k for k, v in ATTR_OID_NAMES.items()}
    sets: list[bytes] = []
    for k, v in rdns.items():
        oid = name_to_oid.get(k, "2.5.4.3")
        val_der = der_printable_string(v) if k == "C" else der_utf8_string(v)
        sets.append(der_set(der_sequence(der_oid(oid), val_der)))
    return der_sequence(*sets)


def _encode_spki(
    key_type: str = "RSA",
    rsa_bits: int = 2048,
    ec_curve_oid: str = "1.2.840.10045.3.1.7",
) -> bytes:
    """Encode a structurally valid SubjectPublicKeyInfo for offline testing."""
    kt = key_type.upper()
    if kt == "RSA":
        # Deterministic modulus of exact bit length `rsa_bits` (MSB=1, LSB=1)
        modulus = (1 << (rsa_bits - 1)) | 0x2468ACE13579BDF1 | 1
        rsa_pub = der_sequence(der_int(modulus), der_int(65537))
        alg = der_sequence(der_oid("1.2.840.113549.1.1.1"), der_null())
        return der_sequence(alg, der_bit_string(rsa_pub))
    if kt == "ECDSA":
        alg = der_sequence(der_oid("1.2.840.10045.2.1"), der_oid(ec_curve_oid))
        point = b"\x04" + b"\x11" * 32 + b"\x22" * 32
        return der_sequence(alg, der_bit_string(point))
    if kt == "ED25519":
        alg = der_sequence(der_oid("1.3.101.112"))
        return der_sequence(alg, der_bit_string(b"\x33" * 32))
    raise ValueError(f"Unsupported key_type: {key_type}")


def build_der_certificate(
    *,
    subject: dict[str, str],
    issuer: dict[str, str],
    not_before: datetime,
    not_after: datetime,
    serial_number: int = 1001,
    version: int = 3,
    sig_alg_oid: str = "1.2.840.113549.1.1.11",
    key_type: str = "RSA",
    rsa_bits: int = 2048,
    ec_curve_oid: str = "1.2.840.10045.3.1.7",
    san_dns: list[str] | None = None,
    san_ips: list[str] | None = None,
    is_ca: bool | None = False,
    path_len: int | None = None,
    key_usages: list[str] | None = None,
    ekus: list[str] | None = None,
    ski: bytes | None = None,
    aki: bytes | None = None,
    ocsp_must_staple: bool = False,
    include_sct: bool = False,
) -> bytes:
    """Construct a deterministic RFC 5280 ASN.1 DER X.509 certificate offline."""
    alg_id = (
        der_sequence(der_oid(sig_alg_oid))
        if sig_alg_oid in ("1.3.101.112", "1.3.101.113")
        else der_sequence(der_oid(sig_alg_oid), der_null())
    )

    tbs_parts: list[bytes] = []
    if version > 1:
        tbs_parts.append(der_context(0, der_int(version - 1), constructed=True))
    tbs_parts.append(der_int(serial_number))
    tbs_parts.append(alg_id)
    tbs_parts.append(_encode_name(issuer))
    tbs_parts.append(der_sequence(der_time(not_before), der_time(not_after)))
    tbs_parts.append(_encode_name(subject))
    tbs_parts.append(_encode_spki(key_type=key_type, rsa_bits=rsa_bits, ec_curve_oid=ec_curve_oid))

    if version == 3:
        exts: list[bytes] = []

        if is_ca is not None:
            bc_items: list[bytes] = []
            if is_ca:
                bc_items.append(der_bool(True))
                if path_len is not None:
                    bc_items.append(der_int(path_len))
            exts.append(
                der_sequence(
                    der_oid(EXT_OID_BASIC_CONSTRAINTS),
                    der_bool(True),
                    der_octet_string(der_sequence(*bc_items)),
                )
            )

        if key_usages:
            bit_mask = 0
            max_bit = 0
            for name in key_usages:
                if name in KEY_USAGE_BIT_NAMES:
                    idx = KEY_USAGE_BIT_NAMES.index(name)
                    bit_mask |= 1 << idx
                    max_bit = max(max_bit, idx)
            num_bytes = 2 if max_bit >= 8 else 1
            raw_bytes = bytearray(num_bytes)
            for idx in range(num_bytes * 8):
                if bit_mask & (1 << idx):
                    raw_bytes[idx // 8] |= 0x80 >> (idx % 8)
            unused = (num_bytes * 8) - (max_bit + 1)
            exts.append(
                der_sequence(
                    der_oid(EXT_OID_KEY_USAGE),
                    der_bool(True),
                    der_octet_string(der_bit_string(bytes(raw_bytes), unused_bits=unused)),
                )
            )

        if ekus:
            eku_map = {v: k for k, v in EKU_OID_NAMES.items()}
            eku_oids = [der_oid(eku_map.get(e, e)) for e in ekus]
            exts.append(
                der_sequence(
                    der_oid(EXT_OID_EKU),
                    der_octet_string(der_sequence(*eku_oids)),
                )
            )

        if san_dns or san_ips:
            gn_items: list[bytes] = []
            for d in san_dns or []:
                gn_items.append(der_context(2, d.encode("ascii"), constructed=False))
            for ip_s in san_ips or []:
                ip_packed = ipaddress.ip_address(ip_s).packed
                gn_items.append(der_context(7, ip_packed, constructed=False))
            exts.append(
                der_sequence(
                    der_oid(EXT_OID_SAN),
                    der_octet_string(der_sequence(*gn_items)),
                )
            )

        if ski is not None:
            exts.append(
                der_sequence(
                    der_oid(EXT_OID_SKI),
                    der_octet_string(der_octet_string(ski)),
                )
            )

        if aki is not None:
            aki_seq = der_sequence(der_context(0, aki, constructed=False))
            exts.append(
                der_sequence(
                    der_oid(EXT_OID_AKI),
                    der_octet_string(aki_seq),
                )
            )

        if ocsp_must_staple:
            exts.append(
                der_sequence(
                    der_oid(EXT_OID_TLS_FEATURE),
                    der_octet_string(der_sequence(der_int(5))),
                )
            )

        if include_sct:
            # Synthesized SCT list OCTET STRING payload
            sct_blob = b"\x00\x08" + b"\x00\x06" + b"\x00\xaa\xbb\xcc\xdd\xee"
            exts.append(
                der_sequence(
                    der_oid(EXT_OID_CT_SCT),
                    der_octet_string(der_octet_string(sct_blob)),
                )
            )

        if exts:
            tbs_parts.append(der_context(3, der_sequence(*exts), constructed=True))

    tbs = der_sequence(*tbs_parts)
    # Deterministic synthetic signature digest for structural integrity
    sig_bytes = hashlib.sha256(tbs).digest() * 2
    return der_sequence(tbs, alg_id, der_bit_string(sig_bytes))


def build_hardened_sample_chain(
    hostname: str = "api.example.com",
    now: datetime | None = None,
) -> str:
    """Generate a Grade A+ PEM bundle (leaf + intermediate CA) for testing and reference."""
    ref = now or datetime.now(timezone.utc)
    root_ski = hashlib.sha256(b"laabe-root-ca-v1").digest()[:20]
    inter_ski = hashlib.sha256(b"laabe-inter-ca-v1").digest()[:20]
    leaf_ski = hashlib.sha256(f"leaf:{hostname}".encode("utf-8")).digest()[:20]

    leaf_der = build_der_certificate(
        subject={"CN": hostname, "O": "Example Security Corp", "C": "US"},
        issuer={"CN": "Example Intermediate CA G2", "O": "Example PKI Trust", "C": "US"},
        not_before=ref - timedelta(days=10),
        not_after=ref + timedelta(days=80),
        serial_number=0x1A2B3C4D5E6F,
        sig_alg_oid="1.2.840.10045.4.3.2",
        key_type="ECDSA",
        ec_curve_oid="1.2.840.10045.3.1.7",
        san_dns=[hostname, f"edge.{hostname}"],
        is_ca=False,
        key_usages=["digitalSignature"],
        ekus=["serverAuth"],
        ski=leaf_ski,
        aki=inter_ski,
        ocsp_must_staple=True,
        include_sct=True,
    )
    inter_der = build_der_certificate(
        subject={"CN": "Example Intermediate CA G2", "O": "Example PKI Trust", "C": "US"},
        issuer={"CN": "Example Root CA G1", "O": "Example PKI Trust", "C": "US"},
        not_before=ref - timedelta(days=365),
        not_after=ref + timedelta(days=1460),
        serial_number=0x778899AABB,
        sig_alg_oid="1.2.840.10045.4.3.3",
        key_type="ECDSA",
        ec_curve_oid="1.3.132.0.34",
        is_ca=True,
        path_len=0,
        key_usages=["keyCertSign", "cRLSign"],
        ski=inter_ski,
        aki=root_ski,
    )
    return der_to_pem(leaf_der) + der_to_pem(inter_der)


# ---------------------------------------------------------------------------
# X.509 v3 Certificate Structured Model & Parser
# ---------------------------------------------------------------------------


@dataclass
class X509Certificate:
    """Parsed X.509 certificate metadata extracted strictly from ASN.1 DER."""

    index: int
    version: int
    serial_number: int
    signature_algorithm_oid: str
    signature_algorithm: str
    issuer: dict[str, str]
    issuer_dn: str
    subject: dict[str, str]
    subject_dn: str
    not_before: datetime
    not_after: datetime
    public_key_algorithm: str
    public_key_bits: int
    ec_curve: str | None
    ec_curve_strong: bool | None
    san_dns: list[str]
    san_ips: list[str]
    is_ca: bool
    path_len: int | None
    key_usages: list[str]
    ekus: list[str]
    ski_hex: str | None
    aki_hex: str | None
    ocsp_must_staple: bool
    has_ct_sct: bool
    sha256_fingerprint: str

    @property
    def lifetime_days(self) -> float:
        return (self.not_after - self.not_before).total_seconds() / 86400.0

    @property
    def is_self_signed(self) -> bool:
        return bool(self.subject_dn) and self.subject_dn == self.issuer_dn

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "version": self.version,
            "serial_number_hex": format(self.serial_number, "x"),
            "signature_algorithm": self.signature_algorithm,
            "signature_algorithm_oid": self.signature_algorithm_oid,
            "subject_dn": self.subject_dn,
            "issuer_dn": self.issuer_dn,
            "not_before": self.not_before.isoformat(),
            "not_after": self.not_after.isoformat(),
            "lifetime_days": round(self.lifetime_days, 2),
            "public_key_algorithm": self.public_key_algorithm,
            "public_key_bits": self.public_key_bits,
            "ec_curve": self.ec_curve,
            "san_dns": self.san_dns,
            "san_ips": self.san_ips,
            "is_ca": self.is_ca,
            "path_len": self.path_len,
            "key_usages": self.key_usages,
            "ekus": self.ekus,
            "ski": self.ski_hex,
            "aki": self.aki_hex,
            "ocsp_must_staple": self.ocsp_must_staple,
            "has_ct_sct": self.has_ct_sct,
            "sha256_fingerprint": self.sha256_fingerprint,
        }


def _parse_name(node: Asn1Node) -> tuple[dict[str, str], str]:
    if not node.is_universal(16):
        raise Asn1ParseError("Expected SEQUENCE for X.509 Name")
    attrs: dict[str, str] = {}
    parts: list[str] = []
    for rdn_set in node.children:
        if not rdn_set.is_universal(17):
            continue
        for atv in rdn_set.children:
            if not atv.is_universal(16) or len(atv.children) < 2:
                continue
            oid = decode_asn1_oid(atv.children[0])
            name = ATTR_OID_NAMES.get(oid, oid)
            val = decode_asn1_string(atv.children[1])
            attrs[name] = val
            parts.append(f"{name}={val}")
    return attrs, ", ".join(parts)


def _parse_spki(node: Asn1Node) -> tuple[str, int, str | None, bool | None]:
    if not node.is_universal(16) or len(node.children) < 2:
        raise Asn1ParseError("Invalid SubjectPublicKeyInfo SEQUENCE")
    alg_seq = node.children[0]
    if not alg_seq.is_universal(16) or not alg_seq.children:
        raise Asn1ParseError("Invalid SPKI AlgorithmIdentifier")
    alg_oid = decode_asn1_oid(alg_seq.children[0])
    alg_name = PUBKEY_ALG_OIDS.get(alg_oid, f"UNKNOWN({alg_oid})")
    _, pub_bits_bytes = decode_asn1_bit_string(node.children[1])

    if alg_name == "RSA":
        rsa_seq = parse_asn1_der(pub_bits_bytes)
        if not rsa_seq.is_universal(16) or len(rsa_seq.children) < 2:
            raise Asn1ParseError("Invalid RSAPublicKey SEQUENCE")
        modulus = decode_asn1_integer(rsa_seq.children[0])
        return "RSA", modulus.bit_length(), None, None

    if alg_name == "ECDSA":
        curve_oid = ""
        if len(alg_seq.children) >= 2 and alg_seq.children[1].is_universal(6):
            curve_oid = decode_asn1_oid(alg_seq.children[1])
        if curve_oid in EC_CURVE_OIDS:
            cname, cbits, strong = EC_CURVE_OIDS[curve_oid]
            return "ECDSA", cbits, cname, strong
        return "ECDSA", max(0, (len(pub_bits_bytes) - 1) * 4), curve_oid or "unknown", False

    if alg_name == "Ed25519":
        return "Ed25519", len(pub_bits_bytes) * 8, "Ed25519", len(pub_bits_bytes) == 32
    if alg_name == "Ed448":
        return "Ed448", len(pub_bits_bytes) * 8, "Ed448", len(pub_bits_bytes) == 57

    return alg_name, len(pub_bits_bytes) * 8, None, None


def _parse_extensions(
    ext_wrapper: Asn1Node,
) -> tuple[list[str], list[str], bool, int | None, list[str], list[str], str | None, str | None, bool, bool]:
    san_dns: list[str] = []
    san_ips: list[str] = []
    is_ca = False
    path_len: int | None = None
    key_usages: list[str] = []
    ekus: list[str] = []
    ski_hex: str | None = None
    aki_hex: str | None = None
    ocsp_must_staple = False
    has_ct_sct = False

    if not ext_wrapper.children or not ext_wrapper.children[0].is_universal(16):
        raise Asn1ParseError("Malformed X.509 v3 Extensions wrapper")

    for ext_seq in ext_wrapper.children[0].children:
        if not ext_seq.is_universal(16) or len(ext_seq.children) < 2:
            continue
        oid = decode_asn1_oid(ext_seq.children[0])
        # Extension ::= SEQUENCE { extnID OID, critical BOOLEAN OPTIONAL, extnValue OCTET STRING }
        val_node = ext_seq.children[-1]
        if not val_node.is_universal(4):
            continue
        ext_bytes = val_node.value

        if oid == EXT_OID_SAN:
            gn_seq = parse_asn1_der(ext_bytes)
            for gn in gn_seq.children:
                if gn.is_context(2):
                    san_dns.append(gn.value.decode("ascii", errors="replace"))
                elif gn.is_context(7) and len(gn.value) in (4, 16):
                    san_ips.append(str(ipaddress.ip_address(gn.value)))

        elif oid == EXT_OID_BASIC_CONSTRAINTS:
            bc_seq = parse_asn1_der(ext_bytes)
            for child in bc_seq.children:
                if child.is_universal(1):
                    is_ca = decode_asn1_boolean(child)
                elif child.is_universal(2):
                    path_len = decode_asn1_integer(child)

        elif oid == EXT_OID_KEY_USAGE:
            ku_bits = parse_asn1_der(ext_bytes)
            unused, raw = decode_asn1_bit_string(ku_bits)
            total_bits = max(0, len(raw) * 8 - unused)
            for bit_idx in range(min(total_bits, len(KEY_USAGE_BIT_NAMES))):
                byte_val = raw[bit_idx // 8]
                if byte_val & (0x80 >> (bit_idx % 8)):
                    key_usages.append(KEY_USAGE_BIT_NAMES[bit_idx])

        elif oid == EXT_OID_EKU:
            eku_seq = parse_asn1_der(ext_bytes)
            for child in eku_seq.children:
                if child.is_universal(6):
                    eoid = decode_asn1_oid(child)
                    ekus.append(EKU_OID_NAMES.get(eoid, eoid))

        elif oid == EXT_OID_SKI:
            ski_node = parse_asn1_der(ext_bytes)
            if ski_node.is_universal(4):
                ski_hex = ski_node.value.hex()

        elif oid == EXT_OID_AKI:
            aki_seq = parse_asn1_der(ext_bytes)
            for child in aki_seq.children:
                if child.is_context(0):
                    aki_hex = child.value.hex()

        elif oid == EXT_OID_TLS_FEATURE:
            feat_seq = parse_asn1_der(ext_bytes)
            for child in feat_seq.children:
                if child.is_universal(2) and decode_asn1_integer(child) == 5:
                    ocsp_must_staple = True

        elif oid == EXT_OID_CT_SCT:
            if len(ext_bytes) > 0:
                has_ct_sct = True

    return (
        san_dns,
        san_ips,
        is_ca,
        path_len,
        key_usages,
        ekus,
        ski_hex,
        aki_hex,
        ocsp_must_staple,
        has_ct_sct,
    )


def parse_x509_der(der_bytes: bytes, index: int = 0) -> X509Certificate:
    """Parse raw DER bytes into an X509Certificate dataclass."""
    root = parse_asn1_der(der_bytes)
    if not root.is_universal(16) or len(root.children) < 3:
        raise Asn1ParseError("X.509 Certificate must be a 3-element SEQUENCE")

    tbs = root.children[0]
    sig_alg_seq = root.children[1]
    if not tbs.is_universal(16) or len(tbs.children) < 6:
        raise Asn1ParseError("Invalid TBSCertificate SEQUENCE")
    if not sig_alg_seq.is_universal(16) or not sig_alg_seq.children:
        raise Asn1ParseError("Invalid outer signatureAlgorithm SEQUENCE")

    sig_alg_oid = decode_asn1_oid(sig_alg_seq.children[0])
    sig_alg_name = SIG_ALG_OIDS.get(sig_alg_oid, f"UNKNOWN({sig_alg_oid})")

    cursor = 0
    if tbs.children[0].is_context(0) and tbs.children[0].children:
        version = decode_asn1_integer(tbs.children[0].children[0]) + 1
        cursor = 1
    else:
        version = 1

    if len(tbs.children) < cursor + 6:
        raise Asn1ParseError("TBSCertificate missing mandatory fields")

    serial_number = decode_asn1_integer(tbs.children[cursor])
    # cursor + 1 is inner signature algorithm
    issuer, issuer_dn = _parse_name(tbs.children[cursor + 2])
    validity_node = tbs.children[cursor + 3]
    if not validity_node.is_universal(16) or len(validity_node.children) < 2:
        raise Asn1ParseError("Invalid Validity SEQUENCE")
    not_before = decode_asn1_time(validity_node.children[0])
    not_after = decode_asn1_time(validity_node.children[1])
    subject, subject_dn = _parse_name(tbs.children[cursor + 4])
    pk_alg, pk_bits, ec_curve, ec_strong = _parse_spki(tbs.children[cursor + 5])

    san_dns: list[str] = []
    san_ips: list[str] = []
    is_ca = False
    path_len: int | None = None
    key_usages: list[str] = []
    ekus: list[str] = []
    ski_hex: str | None = None
    aki_hex: str | None = None
    ocsp_must_staple = False
    has_ct_sct = False

    for extra in tbs.children[cursor + 6 :]:
        if extra.is_context(3):
            (
                san_dns,
                san_ips,
                is_ca,
                path_len,
                key_usages,
                ekus,
                ski_hex,
                aki_hex,
                ocsp_must_staple,
                has_ct_sct,
            ) = _parse_extensions(extra)

    return X509Certificate(
        index=index,
        version=version,
        serial_number=serial_number,
        signature_algorithm_oid=sig_alg_oid,
        signature_algorithm=sig_alg_name,
        issuer=issuer,
        issuer_dn=issuer_dn,
        subject=subject,
        subject_dn=subject_dn,
        not_before=not_before,
        not_after=not_after,
        public_key_algorithm=pk_alg,
        public_key_bits=pk_bits,
        ec_curve=ec_curve,
        ec_curve_strong=ec_strong,
        san_dns=san_dns,
        san_ips=san_ips,
        is_ca=is_ca,
        path_len=path_len,
        key_usages=key_usages,
        ekus=ekus,
        ski_hex=ski_hex,
        aki_hex=aki_hex,
        ocsp_must_staple=ocsp_must_staple,
        has_ct_sct=has_ct_sct,
        sha256_fingerprint=hashlib.sha256(der_bytes).hexdigest(),
    )


def parse_pem_bundle(pem_text: str) -> list[X509Certificate]:
    """Extract and parse all PEM-encoded X.509 certificates from a text bundle."""
    pattern = re.compile(
        r"-----BEGIN CERTIFICATE-----\s*([A-Za-z0-9+/=\s]+?)\s*-----END CERTIFICATE-----",
        re.MULTILINE,
    )
    matches = pattern.findall(pem_text)
    if not matches:
        raise Asn1ParseError("No valid PEM CERTIFICATE blocks found")
    certs: list[X509Certificate] = []
    for idx, b64_block in enumerate(matches):
        cleaned = re.sub(r"\s+", "", b64_block)
        try:
            der = base64.b64decode(cleaned, validate=True)
        except Exception as exc:
            raise Asn1ParseError(f"Invalid Base64 in PEM certificate #{idx}: {exc}") from exc
        certs.append(parse_x509_der(der, index=idx))
    return certs


# ---------------------------------------------------------------------------
# Rule Catalog (CERT-001 through CERT-020)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CertRule:
    rule_id: str
    title: str
    severity: Severity
    category: str
    description: str
    remediation: str


CERT_RULES: dict[str, CertRule] = {
    "CERT-001": CertRule(
        "CERT-001",
        "Certificate Has Expired",
        Severity.CRITICAL,
        "Validity",
        "The certificate notAfter timestamp is in the past, causing immediate TLS client failures.",
        "Renew and deploy a valid certificate immediately via automated ACME or enterprise PKI.",
    ),
    "CERT-002": CertRule(
        "CERT-002",
        "Certificate Expiring Within 7 Days",
        Severity.HIGH,
        "Validity",
        "The certificate expires within 7 days, creating imminent outage risk.",
        "Trigger emergency certificate rotation and verify automated renewal cron/ACME health.",
    ),
    "CERT-003": CertRule(
        "CERT-003",
        "Certificate Expiring Within 30 Days",
        Severity.MEDIUM,
        "Validity",
        "The certificate expires within the 14-day or 30-day renewal window.",
        "Schedule certificate renewal at 30 days prior to expiry (or 1/3 lifetime for 90-day certs).",
    ),
    "CERT-004": CertRule(
        "CERT-004",
        "Certificate Not Yet Valid (Future notBefore)",
        Severity.HIGH,
        "Validity",
        "The certificate notBefore timestamp is in the future relative to reference clock.",
        "Verify system NTP synchronization and re-issue certificate with backdated notBefore skew.",
    ),
    "CERT-005": CertRule(
        "CERT-005",
        "Weak Signature Hash Algorithm (MD2/MD5/SHA-1)",
        Severity.CRITICAL,
        "Cryptography",
        "Certificate uses a broken signature algorithm susceptible to collision attacks.",
        "Re-issue certificate signed with SHA-256, SHA-384, SHA-512, or Ed25519.",
    ),
    "CERT-006": CertRule(
        "CERT-006",
        "Weak RSA Key Length (< 2048 Bits)",
        Severity.CRITICAL,
        "Cryptography",
        "RSA modulus is shorter than 2048 bits and fails modern NIST/CA-B Forum baselines.",
        "Generate a new RSA >= 2048-bit (or 3072-bit) or ECDSA P-256/P-384 private key and re-issue.",
    ),
    "CERT-007": CertRule(
        "CERT-007",
        "Weak or Non-Standard Elliptic Curve",
        Severity.HIGH,
        "Cryptography",
        "ECDSA certificate uses a weak or non-WebPKI curve (e.g., secp192r1, secp224r1, secp256k1).",
        "Re-issue using NIST P-256 (secp256r1), P-384 (secp384r1), or Ed25519.",
    ),
    "CERT-008": CertRule(
        "CERT-008",
        "Leaf Certificate Missing Subject Alternative Name (SAN)",
        Severity.HIGH,
        "Identity",
        "Modern browsers and TLS 1.3 clients ignore CN and require SAN dNSName/iPAddress entries.",
        "Re-issue leaf certificate with explicit SAN extension listing all served DNS names/IPs.",
    ),
    "CERT-009": CertRule(
        "CERT-009",
        "Wildcard SAN Abuse or Hostname Mismatch",
        Severity.MEDIUM,
        "Identity",
        "Leaf SAN contains an overly broad wildcard or fails to match the requested target hostname.",
        "Use narrow leaf hostnames or valid single-label subdomain wildcards matching target FQDNs.",
    ),
    "CERT-010": CertRule(
        "CERT-010",
        "Leaf Certificate Sets BasicConstraints CA:TRUE",
        Severity.CRITICAL,
        "PKI-Constraints",
        "An end-entity leaf certificate is marked as a Certificate Authority (CA:TRUE).",
        "Re-issue the leaf certificate with BasicConstraints critical CA:FALSE.",
    ),
    "CERT-011": CertRule(
        "CERT-011",
        "Leaf Certificate Lifetime Exceeds CA/B Forum 398-Day Limit",
        Severity.HIGH,
        "Validity",
        "Public TLS leaf certificates exceeding 398 days are rejected by major browsers.",
        "Enforce <= 90-day automated lifetimes (never exceeding 398 days) for TLS server certificates.",
    ),
    "CERT-012": CertRule(
        "CERT-012",
        "Self-Signed Leaf Certificate",
        Severity.CRITICAL,
        "Chain-Integrity",
        "Leaf certificate Subject DN equals Issuer DN, providing no trusted CA validation path.",
        "Replace self-signed certificate with a certificate issued by a trusted public or internal CA.",
    ),
    "CERT-013": CertRule(
        "CERT-013",
        "Broken Certificate Chain Ordering or Issuer Linkage",
        Severity.HIGH,
        "Chain-Integrity",
        "Adjacent certificates in the chain do not satisfy child.issuer == parent.subject.",
        "Order the PEM bundle strictly from leaf -> intermediate CA(s) and remove unrelated certs.",
    ),
    "CERT-014": CertRule(
        "CERT-014",
        "Incomplete Certificate Chain (Missing Intermediate CA)",
        Severity.HIGH,
        "Chain-Integrity",
        "Only a non-self-signed leaf certificate was served without its issuing intermediate CA.",
        "Concatenate the full intermediate chain (fullchain.pem) in the TLS server configuration.",
    ),
    "CERT-015": CertRule(
        "CERT-015",
        "AuthorityKeyIdentifier / SubjectKeyIdentifier Mismatch",
        Severity.HIGH,
        "Chain-Integrity",
        "Child certificate AKI does not match the parent certificate SKI, breaking path building.",
        "Bundle the exact intermediate CA certificate whose SKI matches the leaf AKI.",
    ),
    "CERT-016": CertRule(
        "CERT-016",
        "Leaf Missing serverAuth EKU or digitalSignature KeyUsage",
        Severity.MEDIUM,
        "PKI-Constraints",
        "TLS server leaf certificates should declare serverAuth EKU and digitalSignature KeyUsage.",
        "Issue TLS server certificates with KeyUsage digitalSignature and EKU id-kp-serverAuth.",
    ),
    "CERT-017": CertRule(
        "CERT-017",
        "Missing OCSP Must-Staple or Certificate Transparency SCT",
        Severity.LOW,
        "Revocation-CT",
        "Leaf lacks OCSP Must-Staple (TLS Feature 5) or embedded CT SCT proof.",
        "Enable OCSP stapling on the edge proxy and prefer CAs embedding CT SCT extensions.",
    ),
    "CERT-018": CertRule(
        "CERT-018",
        "Legacy X.509 Version (< v3) or Non-Positive Serial Number",
        Severity.MEDIUM,
        "Standards",
        "RFC 5280 requires X.509 v3 for extensions and strictly positive serial numbers.",
        "Re-issue as an RFC 5280 compliant X.509 v3 certificate with >= 64-bit positive random serial.",
    ),
    "CERT-019": CertRule(
        "CERT-019",
        "Deprecated TLS Protocol Enabled (SSLv2/SSLv3/TLS 1.0/TLS 1.1)",
        Severity.CRITICAL,
        "TLS-Policy",
        "TLS policy allows deprecated protocols vulnerable to POODLE, BEAST, and downgrade attacks.",
        "Restrict TLS protocols strictly to TLSv1.2 and TLSv1.3 (preferring TLSv1.3).",
    ),
    "CERT-020": CertRule(
        "CERT-020",
        "Weak or Non-PFS TLS Cipher Suite Enabled",
        Severity.HIGH,
        "TLS-Policy",
        "TLS cipher policy permits RC4, 3DES, NULL, EXPORT, non-PFS RSA key exchange, or weak CBC.",
        "Allow only ECDHE/TLS 1.3 AEAD suites (AES-GCM and CHACHA20-POLY1305).",
    ),
}


@dataclass
class CertFinding:
    rule_id: str
    title: str
    severity: Severity
    category: str
    subject: str
    message: str
    remediation: str
    cert_index: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.value,
            "category": self.category,
            "subject": self.subject,
            "message": self.message,
            "remediation": self.remediation,
            "cert_index": self.cert_index,
        }


@dataclass
class CertAuditReport:
    target: str
    evaluated_at: str
    certificates: list[X509Certificate]
    findings: list[CertFinding]
    score: int
    grade: str
    passed: bool
    fail_on: Severity
    min_score: int
    tls_protocols: list[str] = field(default_factory=list)
    tls_ciphers: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        counts = {s.value: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity.value] += 1
        return {
            "tool": TOOL_NAME,
            "version": TOOL_VERSION,
            "target": self.target,
            "evaluated_at": self.evaluated_at,
            "passed": self.passed,
            "score": self.score,
            "grade": self.grade,
            "fail_on": self.fail_on.value,
            "min_score": self.min_score,
            "severity_counts": counts,
            "certificate_count": len(self.certificates),
            "certificates": [c.to_dict() for c in self.certificates],
            "tls_protocols": self.tls_protocols,
            "tls_ciphers": self.tls_ciphers,
            "findings": [f.to_dict() for f in self.findings],
        }


def compute_score_and_grade(findings: list[CertFinding]) -> tuple[int, str]:
    deduction = sum(SEVERITY_WEIGHT[f.severity] for f in findings)
    score = max(0, 100 - deduction)
    has_critical = any(f.severity == Severity.CRITICAL for f in findings)
    if has_critical and score > 59:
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


def _hostname_matches_san(hostname: str, san_dns: list[str], san_ips: list[str]) -> bool:
    host = hostname.strip().lower().rstrip(".")
    if host in [ip.lower() for ip in san_ips]:
        return True
    for pattern in san_dns:
        pat = pattern.strip().lower().rstrip(".")
        if pat == host:
            return True
        if pat.startswith("*.") and pat.count("*") == 1:
            suffix = pat[2:]
            if host.endswith("." + suffix):
                left = host[: -(len(suffix) + 1)]
                if left and "." not in left:
                    return True
    return False


def _is_overbroad_wildcard(dns_name: str) -> bool:
    pat = dns_name.strip().lower().rstrip(".")
    if "*" not in pat:
        return False
    if pat.count("*") > 1 or not pat.startswith("*."):
        return True
    labels = pat.split(".")
    # e.g. "*.com" has only 2 labels
    return len(labels) < 3


class X509TlsCertAuditor:
    """Deterministic zero-dependency X.509 certificate chain and TLS policy auditor."""

    def __init__(
        self,
        *,
        fail_on: Severity = Severity.HIGH,
        min_score: int = 80,
        hostname: str | None = None,
        now: datetime | None = None,
        require_ct_or_staple: bool = True,
    ) -> None:
        self.fail_on = fail_on
        self.min_score = min_score
        self.hostname = hostname
        self.now = now or datetime.now(timezone.utc)
        self.require_ct_or_staple = require_ct_or_staple

    def _add(
        self,
        findings: list[CertFinding],
        rule_id: str,
        subject: str,
        message: str,
        cert_index: int = 0,
    ) -> None:
        rule = CERT_RULES[rule_id]
        findings.append(
            CertFinding(
                rule_id=rule.rule_id,
                title=rule.title,
                severity=rule.severity,
                category=rule.category,
                subject=subject,
                message=message,
                remediation=rule.remediation,
                cert_index=cert_index,
            )
        )

    def audit_chain(
        self,
        certs: list[X509Certificate],
        *,
        target: str = "<memory>",
        tls_protocols: list[str] | None = None,
        tls_ciphers: list[str] | None = None,
    ) -> CertAuditReport:
        if not certs:
            raise Asn1ParseError("Certificate chain cannot be empty")

        findings: list[CertFinding] = []
        protocols = list(tls_protocols or [])
        ciphers = list(tls_ciphers or [])

        for idx, cert in enumerate(certs):
            is_leaf = idx == 0
            subj = cert.subject_dn or f"cert[{idx}]"

            # CERT-001 / CERT-002 / CERT-003: Expiry tiered alerts
            remaining_days = (cert.not_after - self.now).total_seconds() / 86400.0
            if remaining_days <= 0:
                self._add(
                    findings,
                    "CERT-001",
                    subj,
                    f"Certificate expired {abs(remaining_days):.1f} days ago ({cert.not_after.isoformat()}).",
                    idx,
                )
            elif remaining_days <= 7:
                self._add(
                    findings,
                    "CERT-002",
                    subj,
                    f"Certificate expires in {remaining_days:.1f} days (<= 7-day critical window).",
                    idx,
                )
            elif remaining_days <= 14:
                self._add(
                    findings,
                    "CERT-003",
                    subj,
                    f"Certificate expires in {remaining_days:.1f} days (<= 14-day urgent warning window).",
                    idx,
                )
            elif remaining_days <= 30:
                self._add(
                    findings,
                    "CERT-003",
                    subj,
                    f"Certificate expires in {remaining_days:.1f} days (<= 30-day renewal window).",
                    idx,
                )

            # CERT-004: Future notBefore
            if cert.not_before > self.now:
                skew = (cert.not_before - self.now).total_seconds() / 3600.0
                self._add(
                    findings,
                    "CERT-004",
                    subj,
                    f"Certificate notBefore ({cert.not_before.isoformat()}) is {skew:.1f} hours in the future.",
                    idx,
                )

            # CERT-005: Weak signature algorithm
            if cert.signature_algorithm_oid in WEAK_SIG_OIDS:
                self._add(
                    findings,
                    "CERT-005",
                    subj,
                    f"Weak signature algorithm detected: {cert.signature_algorithm} ({cert.signature_algorithm_oid}).",
                    idx,
                )

            # CERT-006: RSA < 2048
            if cert.public_key_algorithm == "RSA" and cert.public_key_bits < 2048:
                self._add(
                    findings,
                    "CERT-006",
                    subj,
                    f"RSA public key is {cert.public_key_bits} bits (minimum required: 2048 bits).",
                    idx,
                )

            # CERT-007: ECDSA weak curve
            if cert.public_key_algorithm == "ECDSA" and cert.ec_curve_strong is False:
                self._add(
                    findings,
                    "CERT-007",
                    subj,
                    f"ECDSA uses weak or non-standard curve {cert.ec_curve} ({cert.public_key_bits} bits).",
                    idx,
                )

            # CERT-018: X.509 version or serial number
            if cert.version < 3 or cert.serial_number <= 0:
                self._add(
                    findings,
                    "CERT-018",
                    subj,
                    f"Non-compliant X.509 metadata: version=v{cert.version}, serial={cert.serial_number}.",
                    idx,
                )

            if is_leaf:
                # CERT-008: Missing SAN
                if not cert.san_dns and not cert.san_ips:
                    self._add(
                        findings,
                        "CERT-008",
                        subj,
                        "Leaf certificate contains no Subject Alternative Name (SAN) dNSName or iPAddress entries.",
                        idx,
                    )
                else:
                    # CERT-009: Overbroad wildcard or hostname mismatch
                    bad_wildcards = [d for d in cert.san_dns if _is_overbroad_wildcard(d)]
                    if bad_wildcards:
                        self._add(
                            findings,
                            "CERT-009",
                            subj,
                            f"Overly broad or malformed wildcard SAN detected: {', '.join(bad_wildcards)}.",
                            idx,
                        )
                    elif self.hostname and not _hostname_matches_san(
                        self.hostname, cert.san_dns, cert.san_ips
                    ):
                        self._add(
                            findings,
                            "CERT-009",
                            subj,
                            f"Target hostname {self.hostname!r} does not match SAN entries {cert.san_dns + cert.san_ips}.",
                            idx,
                        )

                # CERT-010: Leaf CA:TRUE
                if cert.is_ca:
                    self._add(
                        findings,
                        "CERT-010",
                        subj,
                        "Leaf certificate has BasicConstraints CA:TRUE set.",
                        idx,
                    )

                # CERT-011: CA/B Forum > 398 days
                if cert.lifetime_days > CAB_FORUM_MAX_LEAF_DAYS:
                    self._add(
                        findings,
                        "CERT-011",
                        subj,
                        f"Leaf validity lifetime is {cert.lifetime_days:.1f} days (exceeds 398-day CA/B Forum maximum).",
                        idx,
                    )

                # CERT-012: Self-signed leaf
                if cert.is_self_signed:
                    self._add(
                        findings,
                        "CERT-012",
                        subj,
                        f"Leaf certificate is self-signed (Subject == Issuer: {cert.subject_dn}).",
                        idx,
                    )

                # CERT-016: EKU serverAuth & KeyUsage digitalSignature
                missing_parts: list[str] = []
                if "serverAuth" not in cert.ekus:
                    missing_parts.append("EKU serverAuth")
                if "digitalSignature" not in cert.key_usages:
                    missing_parts.append("KeyUsage digitalSignature")
                if missing_parts:
                    self._add(
                        findings,
                        "CERT-016",
                        subj,
                        f"Leaf certificate missing recommended TLS server constraints: {', '.join(missing_parts)}.",
                        idx,
                    )

                # CERT-017: OCSP Must-Staple or CT SCT
                if self.require_ct_or_staple and not (cert.ocsp_must_staple or cert.has_ct_sct):
                    self._add(
                        findings,
                        "CERT-017",
                        subj,
                        "Leaf certificate lacks both OCSP Must-Staple (TLS Feature 5) and embedded CT SCT extension.",
                        idx,
                    )

        # Chain integrity checks
        if len(certs) == 1 and not certs[0].is_self_signed:
            self._add(
                findings,
                "CERT-014",
                certs[0].subject_dn,
                "Chain contains only a single CA-signed leaf certificate without its issuing intermediate CA.",
                0,
            )

        for idx in range(len(certs) - 1):
            child = certs[idx]
            parent = certs[idx + 1]
            if child.issuer_dn != parent.subject_dn:
                self._add(
                    findings,
                    "CERT-013",
                    child.subject_dn,
                    f"Chain linkage broken between cert[{idx}] (issuer={child.issuer_dn!r}) and cert[{idx + 1}] (subject={parent.subject_dn!r}).",
                    idx,
                )
            if not parent.is_ca:
                self._add(
                    findings,
                    "CERT-013",
                    parent.subject_dn,
                    f"Issuer certificate cert[{idx + 1}] in chain does not have BasicConstraints CA:TRUE.",
                    idx + 1,
                )
            if child.aki_hex and parent.ski_hex and child.aki_hex != parent.ski_hex:
                self._add(
                    findings,
                    "CERT-015",
                    child.subject_dn,
                    f"cert[{idx}] AKI ({child.aki_hex[:16]}...) does not match cert[{idx + 1}] SKI ({parent.ski_hex[:16]}...).",
                    idx,
                )

        # CERT-019: TLS protocol policy check
        bad_protos = [p for p in protocols if p.strip().lower() in DEPRECATED_TLS_PROTOCOLS]
        if bad_protos:
            self._add(
                findings,
                "CERT-019",
                target,
                f"Deprecated TLS protocol(s) permitted by server policy: {', '.join(bad_protos)}.",
                0,
            )

        # CERT-020: Weak cipher suite check
        weak_ciphers: list[str] = []
        for cipher in ciphers:
            cu = cipher.strip().upper()
            is_weak_tok = any(tok in cu for tok in WEAK_CIPHER_TOKENS)
            is_static_rsa_kex = cu.startswith("TLS_RSA_WITH_") or cu.startswith("AES128-SHA") or cu.startswith("AES256-SHA")
            is_cbc_sha1 = "CBC" in cu and (cu.endswith("SHA") or cu.endswith("SHA1"))
            if is_weak_tok or is_static_rsa_kex or is_cbc_sha1:
                weak_ciphers.append(cipher)
        if weak_ciphers:
            self._add(
                findings,
                "CERT-020",
                target,
                f"Weak or non-PFS TLS cipher suite(s) enabled: {', '.join(weak_ciphers)}.",
                0,
            )

        score, grade = compute_score_and_grade(findings)
        fail_rank = SEVERITY_RANK[self.fail_on]
        blocking = any(SEVERITY_RANK[f.severity] >= fail_rank for f in findings)
        passed = (not blocking) and (score >= self.min_score)

        return CertAuditReport(
            target=target,
            evaluated_at=self.now.isoformat(),
            certificates=certs,
            findings=findings,
            score=score,
            grade=grade,
            passed=passed,
            fail_on=self.fail_on,
            min_score=self.min_score,
            tls_protocols=protocols,
            tls_ciphers=ciphers,
        )

    def audit_file(self, path: str | Path) -> CertAuditReport:
        p = Path(path)
        try:
            raw = p.read_bytes()
        except OSError as exc:
            raise Asn1ParseError(f"Unable to read {p}: {exc}") from exc

        # Detect JSON TLS snapshot vs PEM vs raw DER
        stripped = raw.lstrip()
        if stripped.startswith(b"{"):
            try:
                payload = json.loads(raw.decode("utf-8"))
            except Exception as exc:
                raise Asn1ParseError(f"Invalid JSON TLS snapshot: {exc}") from exc
            pem_chain = payload.get("pem_chain") or payload.get("certificate_pem")
            if not isinstance(pem_chain, str):
                raise Asn1ParseError("JSON snapshot must contain a string 'pem_chain' field")
            certs = parse_pem_bundle(pem_chain)
            if payload.get("hostname") and not self.hostname:
                self.hostname = str(payload["hostname"])
            return self.audit_chain(
                certs,
                target=str(p),
                tls_protocols=payload.get("tls_protocols", []),
                tls_ciphers=payload.get("tls_ciphers", []),
            )

        if b"-----BEGIN CERTIFICATE-----" in raw:
            certs = parse_pem_bundle(raw.decode("utf-8", errors="strict"))
            return self.audit_chain(certs, target=str(p))

        # Raw DER binary single certificate
        cert = parse_x509_der(raw, index=0)
        return self.audit_chain([cert], target=str(p))


# ---------------------------------------------------------------------------
# Report Formatters (JSON, Markdown, SARIF 2.1.0)
# ---------------------------------------------------------------------------


def format_json_report(report: CertAuditReport) -> str:
    return json.dumps(report.to_dict(), indent=2)


def format_markdown_report(report: CertAuditReport) -> str:
    lines: list[str] = [
        f"# {TOOL_NAME} X.509 & TLS Audit Report",
        "",
        f"- **Target:** `{report.target}`",
        f"- **Score / Grade:** `{report.score}/100` (**Grade {report.grade}**)",
        f"- **Policy Gate (`fail-on={report.fail_on.value}`, `min-score={report.min_score}`):** {'PASS' if report.passed else 'FAIL'}",
        f"- **Certificates Inspected:** `{len(report.certificates)}`",
        "",
        "## Certificate Chain Summary",
        "",
        "| Index | Subject | Issuer | Key | Signature | Not After (UTC) | CA |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for c in report.certificates:
        key_desc = f"{c.public_key_algorithm}-{c.public_key_bits}" + (f" ({c.ec_curve})" if c.ec_curve else "")
        lines.append(
            f"| `{c.index}` | `{c.subject_dn}` | `{c.issuer_dn}` | `{key_desc}` | `{c.signature_algorithm}` | `{c.not_after.strftime('%Y-%m-%d')}` | `{c.is_ca}` |"
        )
    lines.extend(["", "## Security Findings", ""])
    if not report.findings:
        lines.append("No X.509 or TLS policy violations detected.")
    else:
        lines.extend(
            [
                "| Rule | Severity | Cert | Category | Finding | Remediation |",
                "| :--- | :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for f in report.findings:
            lines.append(
                f"| `{f.rule_id}` | **{f.severity.value}** | `#{f.cert_index}` | {f.category} | {f.message} | {f.remediation} |"
            )
    return "\n".join(lines)


def format_sarif_report(report: CertAuditReport) -> str:
    rules_meta = []
    for rid, rule in CERT_RULES.items():
        rules_meta.append(
            {
                "id": rid,
                "name": rule.title.replace(" ", ""),
                "shortDescription": {"text": rule.title},
                "fullDescription": {"text": rule.description},
                "help": {"text": rule.remediation},
                "defaultConfiguration": {"level": SEVERITY_SARIF_LEVEL[rule.severity]},
                "properties": {
                    "tags": ["security", "tls", "x509", rule.category.lower()],
                    "security-severity": SEVERITY_CVSS_HINT[rule.severity],
                },
            }
        )

    results = []
    for f in report.findings:
        results.append(
            {
                "ruleId": f.rule_id,
                "level": SEVERITY_SARIF_LEVEL[f.severity],
                "message": {"text": f"[{f.subject}] {f.message} Remediation: {f.remediation}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": report.target},
                            "region": {"startLine": f.cert_index + 1},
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
        description="Zero-dependency ASN.1 DER/PEM X.509 Certificate Chain & TLS Policy Auditor."
    )
    p.add_argument("target", nargs="?", help="Path to PEM chain, DER cert, or JSON TLS snapshot.")
    p.add_argument("--hostname", default="", help="Expected leaf hostname for SAN verification.")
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
        "--generate-sample-chain",
        action="store_true",
        help="Print a hardened Grade A+ synthetic PEM certificate chain and exit 0.",
    )
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)

    if args.generate_sample_chain:
        pem = build_hardened_sample_chain(hostname=args.hostname or "api.example.com")
        if args.output:
            Path(args.output).write_text(pem, encoding="utf-8")
        else:
            print(pem, end="")
        return 0

    if not args.target:
        print("ERROR: Provide a PEM/DER/JSON file path or --generate-sample-chain.", file=sys.stderr)
        return 2

    auditor = X509TlsCertAuditor(
        fail_on=Severity[args.fail_on],
        min_score=args.min_score,
        hostname=args.hostname or None,
    )
    try:
        report = auditor.audit_file(args.target)
    except Asn1ParseError as exc:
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
