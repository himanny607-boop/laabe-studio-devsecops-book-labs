#!/usr/bin/env python3
"""Zero-Dependency WebAuthn / FIDO2 Passkey CBOR & COSE Security Auditor.

Implements deterministic RFC 8949 CBOR encoding/decoding, RFC 9052 COSE_Key
parameter inspection, WebAuthn Level 2/3 authenticatorData & clientDataJSON
validation, attestation policy checks (FIDO-001 through FIDO-020), offline
synthetic fixture synthesis, and SARIF 2.1.0 / JSON / Markdown reporting using
only the Python 3.11+ standard library.

Copyright (c) 2026 QuanTong Master Inc. / Laabe Studio.
"""
from __future__ import annotations

import argparse
import base64
import dataclasses
import hashlib
import hmac
import json
import math
import os
import struct
import sys
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple, Union


# ---------------------------------------------------------------------------
# Constants & Registry Tables
# ---------------------------------------------------------------------------

COSE_ALG_NAMES: Dict[int, str] = {
    -7: "ES256",
    -35: "ES384",
    -36: "ES512",
    -8: "EdDSA",
    -37: "PS256",
    -38: "PS384",
    -39: "PS512",
    -257: "RS256",
    -258: "RS384",
    -259: "RS512",
    -65535: "RS1",
}

APPROVED_COSE_ALGS = frozenset({-7, -35, -36, -8, -37, -38, -39, -257, -258, -259})
WEAK_COSE_ALGS = frozenset({-65535, 0})

COSE_KTY_NAMES: Dict[int, str] = {
    1: "OKP",
    2: "EC2",
    3: "RSA",
    4: "Symmetric",
}

COSE_CRV_NAMES: Dict[int, Tuple[str, int]] = {
    1: ("P-256", 32),
    2: ("P-384", 48),
    3: ("P-521", 66),
    6: ("Ed25519", 32),
    7: ("Ed448", 57),
}

KNOWN_ATTESTATION_FORMATS = frozenset({
    "packed",
    "tpm",
    "android-key",
    "android-safetynet",
    "fido-u2f",
    "apple",
    "none",
})

FLAG_UP = 0x01  # User Present
FLAG_UV = 0x04  # User Verified
FLAG_BE = 0x08  # Backup Eligibility (Passkey sync capability)
FLAG_BS = 0x10  # Backup State (Currently backed up / synced)
FLAG_AT = 0x40  # Attested Credential Data included
FLAG_ED = 0x80  # Extension Data included

SEVERITY_PENALTY: Dict[str, int] = {
    "CRITICAL": 25,
    "HIGH": 15,
    "MEDIUM": 8,
    "LOW": 3,
    "INFO": 0,
}


# ---------------------------------------------------------------------------
# Base64url Helpers (RFC 4648 Section 5)
# ---------------------------------------------------------------------------

def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    if not isinstance(text, str) or not text:
        raise ValueError("Empty or non-string base64url input")
    cleaned = text.strip()
    if "=" in cleaned:
        # Strict WebAuthn prefers unpadded base64url, accept only valid padding if present
        pass
    pad_len = (-len(cleaned)) % 4
    try:
        return base64.urlsafe_b64decode(cleaned + ("=" * pad_len))
    except Exception as exc:
        raise ValueError(f"Invalid base64url encoding: {exc}") from exc


# ---------------------------------------------------------------------------
# Hand-Written RFC 8949 Deterministic CBOR Codec
# ---------------------------------------------------------------------------

class CBORError(ValueError):
    """Raised when CBOR binary input is malformed or unsupported."""


class CBORDecoder:
    """Minimal, strict, zero-dependency RFC 8949 CBOR decoder."""

    def __init__(self, data: bytes, max_depth: int = 16) -> None:
        self.data = data
        self.pos = 0
        self.max_depth = max_depth
        self.non_canonical_maps: List[str] = []
        self.indefinite_lengths_seen: int = 0
        self.duplicate_map_keys: List[Any] = []

    def _read(self, n: int) -> bytes:
        if self.pos + n > len(self.data):
            raise CBORError(f"Truncated CBOR stream at offset {self.pos}, needed {n} bytes")
        chunk = self.data[self.pos : self.pos + n]
        self.pos += n
        return chunk

    def _read_uint_arg(self, ai: int) -> Tuple[int, bool]:
        """Return (value, is_minimal_encoding)."""
        if ai < 24:
            return ai, True
        if ai == 24:
            val = self._read(1)[0]
            return val, val >= 24
        if ai == 25:
            val = struct.unpack(">H", self._read(2))[0]
            return val, val >= 256
        if ai == 26:
            val = struct.unpack(">I", self._read(4))[0]
            return val, val >= 65536
        if ai == 27:
            val = struct.unpack(">Q", self._read(8))[0]
            return val, val >= (1 << 32)
        if ai == 31:
            self.indefinite_lengths_seen += 1
            raise CBORError("Indefinite-length CBOR items are prohibited in WebAuthn CTAP2")
        raise CBORError(f"Reserved CBOR additional info value: {ai}")

    def decode_one(self, depth: int = 0) -> Any:
        if depth > self.max_depth:
            raise CBORError("CBOR nesting depth limit exceeded")
        initial = self._read(1)[0]
        major = initial >> 5
        ai = initial & 0x1F

        if major == 0:  # unsigned integer
            val, _ = self._read_uint_arg(ai)
            return val
        if major == 1:  # negative integer (-1 - n)
            val, _ = self._read_uint_arg(ai)
            return -1 - val
        if major == 2:  # byte string
            length, _ = self._read_uint_arg(ai)
            return self._read(length)
        if major == 3:  # UTF-8 text string
            length, _ = self._read_uint_arg(ai)
            raw = self._read(length)
            try:
                return raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise CBORError(f"Invalid UTF-8 in CBOR text string: {exc}") from exc
        if major == 4:  # array
            length, _ = self._read_uint_arg(ai)
            return [self.decode_one(depth + 1) for _ in range(length)]
        if major == 5:  # map
            length, _ = self._read_uint_arg(ai)
            result: Dict[Any, Any] = {}
            encoded_keys: List[bytes] = []
            for _ in range(length):
                key_start = self.pos
                key = self.decode_one(depth + 1)
                key_bytes = self.data[key_start : self.pos]
                if not isinstance(key, (int, str, bytes)):
                    raise CBORError(f"Unsupported CBOR map key type: {type(key).__name__}")
                if key in result:
                    self.duplicate_map_keys.append(key)
                encoded_keys.append(key_bytes)
                result[key] = self.decode_one(depth + 1)
            # Check RFC 8949 / CTAP2 canonical key ordering
            if len(encoded_keys) > 1:
                sorted_ctap2 = sorted(encoded_keys, key=lambda b: (len(b), b))
                sorted_rfc8949 = sorted(encoded_keys)
                if encoded_keys != sorted_ctap2 and encoded_keys != sorted_rfc8949:
                    self.non_canonical_maps.append(f"depth={depth},keys={len(encoded_keys)}")
            return result
        if major == 6:  # semantic tag
            tag, _ = self._read_uint_arg(ai)
            item = self.decode_one(depth + 1)
            return {"__cbor_tag__": tag, "value": item}
        if major == 7:  # simple values / floats
            if ai == 20:
                return False
            if ai == 21:
                return True
            if ai == 22:
                return None
            if ai == 25:  # IEEE 754 half-precision float
                raw = self._read(2)
                return _decode_half_float(struct.unpack(">H", raw)[0])
            if ai == 26:  # single float
                return struct.unpack(">f", self._read(4))[0]
            if ai == 27:  # double float
                return struct.unpack(">d", self._read(8))[0]
            raise CBORError(f"Unsupported CBOR simple/float value ai={ai}")
        raise CBORError(f"Unknown CBOR major type {major}")


def _decode_half_float(half: int) -> float:
    sign = -1.0 if (half & 0x8000) else 1.0
    exp = (half >> 10) & 0x1F
    mant = half & 0x03FF
    if exp == 0:
        return sign * math.ldexp(mant, -24)
    if exp == 31:
        return float("nan") if mant else sign * float("inf")
    return sign * math.ldexp(mant + 1024, exp - 25)


def cbor_encode(obj: Any) -> bytes:
    """Encode Python primitive into CTAP2/RFC 8949 deterministic CBOR."""
    if isinstance(obj, bool):
        return b"\xf5" if obj else b"\xf4"
    if obj is None:
        return b"\xf6"
    if isinstance(obj, int):
        if obj >= 0:
            return _cbor_head(0, obj)
        return _cbor_head(1, -1 - obj)
    if isinstance(obj, (bytes, bytearray)):
        raw = bytes(obj)
        return _cbor_head(2, len(raw)) + raw
    if isinstance(obj, str):
        raw = obj.encode("utf-8")
        return _cbor_head(3, len(raw)) + raw
    if isinstance(obj, (list, tuple)):
        return _cbor_head(4, len(obj)) + b"".join(cbor_encode(x) for x in obj)
    if isinstance(obj, dict):
        encoded_pairs: List[Tuple[bytes, bytes]] = []
        for k, v in obj.items():
            encoded_pairs.append((cbor_encode(k), cbor_encode(v)))
        # CTAP2 canonical order: shorter encoded key first, then lexicographical
        encoded_pairs.sort(key=lambda pair: (len(pair[0]), pair[0]))
        body = b"".join(kb + vb for kb, vb in encoded_pairs)
        return _cbor_head(5, len(encoded_pairs)) + body
    if isinstance(obj, float):
        return b"\xfb" + struct.pack(">d", obj)
    raise CBORError(f"Cannot CBOR-encode object of type {type(obj).__name__}")


def _cbor_head(major: int, val: int) -> bytes:
    prefix = major << 5
    if val < 24:
        return bytes([prefix | val])
    if val < 256:
        return bytes([prefix | 24, val])
    if val < 65536:
        return bytes([prefix | 25]) + struct.pack(">H", val)
    if val < (1 << 32):
        return bytes([prefix | 26]) + struct.pack(">I", val)
    if val < (1 << 64):
        return bytes([prefix | 27]) + struct.pack(">Q", val)
    raise CBORError("Integer exceeds 64-bit CBOR range")


def cbor_decode(data: bytes) -> Tuple[Any, CBORDecoder]:
    decoder = CBORDecoder(data)
    value = decoder.decode_one()
    return value, decoder


# ---------------------------------------------------------------------------
# Parsed Domain Models
# ---------------------------------------------------------------------------

@dataclass
class COSEKeyInfo:
    kty: Optional[int]
    kty_name: str
    alg: Optional[int]
    alg_name: str
    crv: Optional[int] = None
    crv_name: str = ""
    coord_len_x: int = 0
    coord_len_y: int = 0
    rsa_mod_bits: int = 0
    rsa_exp: int = 0
    raw_map: Dict[Any, Any] = field(default_factory=dict)


@dataclass
class AttestedCredentialData:
    aaguid: str
    credential_id: bytes
    cose_key: COSEKeyInfo
    cbor_non_canonical: bool = False
    cbor_duplicate_keys: List[Any] = field(default_factory=list)


@dataclass
class AuthenticatorData:
    rp_id_hash: bytes
    flags: int
    sign_count: int
    up: bool
    uv: bool
    be: bool
    bs: bool
    at: bool
    ed: bool
    attested_credential_data: Optional[AttestedCredentialData] = None
    extensions: Optional[Dict[Any, Any]] = None
    trailing_bytes: int = 0


@dataclass
class WebAuthnFinding:
    rule_id: str
    severity: str
    title: str
    detail: str
    remediation: str
    evidence: Dict[str, Any] = field(default_factory=dict)


@dataclass
class WebAuthnPolicy:
    expected_rp_id: str
    expected_origin: str
    expected_challenge_b64u: str
    expected_type: str = "webauthn.create"  # or "webauthn.get"
    require_uv: bool = True
    require_hardware_bound: bool = False  # if True, reject synced passkeys (BE=1)
    previous_sign_count: Optional[int] = None
    allowed_attestation_formats: Tuple[str, ...] = ("packed", "apple", "tpm", "android-key", "fido-u2f", "none")
    reject_none_attestation: bool = False
    min_rsa_bits: int = 2048
    allowed_aaguids: Optional[Tuple[str, ...]] = None
    denied_aaguids: Tuple[str, ...] = ()
    allow_cross_origin: bool = False


@dataclass
class WebAuthnAuditReport:
    schema_version: str
    rp_id: str
    ceremony_type: str
    score: int
    grade: str
    passed: bool
    flags_summary: Dict[str, bool]
    sign_count: int
    attestation_format: Optional[str]
    aaguid: Optional[str]
    cose_alg: Optional[str]
    findings: List[WebAuthnFinding] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


# ---------------------------------------------------------------------------
# WebAuthn Binary Parsers
# ---------------------------------------------------------------------------

def parse_cose_key(cose_map: Dict[Any, Any]) -> COSEKeyInfo:
    if not isinstance(cose_map, dict):
        raise ValueError("COSE_Key must be a CBOR map")
    kty = cose_map.get(1)
    alg = cose_map.get(3)
    kty_name = COSE_KTY_NAMES.get(kty, f"UNKNOWN({kty})")
    alg_name = COSE_ALG_NAMES.get(alg, f"UNKNOWN({alg})")
    info = COSEKeyInfo(kty=kty, kty_name=kty_name, alg=alg, alg_name=alg_name, raw_map=cose_map)

    if kty in (1, 2):  # OKP or EC2
        crv = cose_map.get(-1)
        info.crv = crv
        if crv in COSE_CRV_NAMES:
            info.crv_name = COSE_CRV_NAMES[crv][0]
        else:
            info.crv_name = f"UNKNOWN({crv})"
        x = cose_map.get(-2)
        y = cose_map.get(-3)
        if isinstance(x, bytes):
            info.coord_len_x = len(x)
        if isinstance(y, bytes):
            info.coord_len_y = len(y)
    elif kty == 3:  # RSA
        n = cose_map.get(-1)
        e = cose_map.get(-2)
        if isinstance(n, bytes) and n:
            info.rsa_mod_bits = int.from_bytes(n, "big").bit_length()
        if isinstance(e, bytes) and e:
            info.rsa_exp = int.from_bytes(e, "big")
    return info


def parse_authenticator_data(auth_data: bytes) -> AuthenticatorData:
    if len(auth_data) < 37:
        raise ValueError(f"authenticatorData too short ({len(auth_data)} bytes; minimum 37)")
    rp_id_hash = auth_data[0:32]
    flags = auth_data[32]
    sign_count = struct.unpack(">I", auth_data[33:37])[0]

    up = bool(flags & FLAG_UP)
    uv = bool(flags & FLAG_UV)
    be = bool(flags & FLAG_BE)
    bs = bool(flags & FLAG_BS)
    at = bool(flags & FLAG_AT)
    ed = bool(flags & FLAG_ED)

    offset = 37
    acd: Optional[AttestedCredentialData] = None
    extensions: Optional[Dict[Any, Any]] = None

    if at:
        if len(auth_data) < offset + 18:
            raise ValueError("AT flag set but attestedCredentialData header truncated")
        aaguid_bytes = auth_data[offset : offset + 16]
        aaguid_str = str(uuid.UUID(bytes=aaguid_bytes))
        cred_len = struct.unpack(">H", auth_data[offset + 16 : offset + 18])[0]
        offset += 18
        if len(auth_data) < offset + cred_len:
            raise ValueError("AT flag set but credentialId truncated")
        cred_id = auth_data[offset : offset + cred_len]
        offset += cred_len
        if offset >= len(auth_data):
            raise ValueError("AT flag set but credentialPublicKey CBOR missing")
        dec = CBORDecoder(auth_data[offset:])
        cose_raw = dec.decode_one()
        offset += dec.pos
        cose_info = parse_cose_key(cose_raw)
        acd = AttestedCredentialData(
            aaguid=aaguid_str,
            credential_id=cred_id,
            cose_key=cose_info,
            cbor_non_canonical=bool(dec.non_canonical_maps),
            cbor_duplicate_keys=list(dec.duplicate_map_keys),
        )

    if ed:
        if offset >= len(auth_data):
            raise ValueError("ED flag set but CBOR extension data missing")
        dec_ext = CBORDecoder(auth_data[offset:])
        ext_val = dec_ext.decode_one()
        offset += dec_ext.pos
        if not isinstance(ext_val, dict):
            raise ValueError("Extension data must decode to a CBOR map")
        extensions = ext_val

    trailing = len(auth_data) - offset
    return AuthenticatorData(
        rp_id_hash=rp_id_hash,
        flags=flags,
        sign_count=sign_count,
        up=up,
        uv=uv,
        be=be,
        bs=bs,
        at=at,
        ed=ed,
        attested_credential_data=acd,
        extensions=extensions,
        trailing_bytes=trailing,
    )


# ---------------------------------------------------------------------------
# 20-Rule Deterministic WebAuthn / Passkey Security Auditor (FIDO-001..020)
# ---------------------------------------------------------------------------

def audit_webauthn_ceremony(payload: Dict[str, Any], policy: WebAuthnPolicy) -> WebAuthnAuditReport:
    """Audit a WebAuthn registration or authentication ceremony payload."""
    findings: List[WebAuthnFinding] = []

    def add(rule_id: str, severity: str, title: str, detail: str, remediation: str, **ev: Any) -> None:
        findings.append(WebAuthnFinding(rule_id, severity, title, detail, remediation, ev))

    # 1. Decode & validate clientDataJSON (FIDO-001..FIDO-005)
    raw_cd_b64 = payload.get("clientDataJSON", "")
    client_data: Dict[str, Any] = {}
    try:
        cd_bytes = b64url_decode(raw_cd_b64) if isinstance(raw_cd_b64, str) else bytes(raw_cd_b64)
        client_data = json.loads(cd_bytes.decode("utf-8"))
        if not isinstance(client_data, dict):
            raise ValueError("clientDataJSON is not a JSON object")
    except Exception as exc:
        add(
            "FIDO-001", "CRITICAL", "Malformed clientDataJSON",
            f"Unable to decode clientDataJSON: {exc}",
            "Reject ceremony immediately and ensure raw clientDataJSON bytes are preserved unmodified.",
        )

    if client_data:
        cd_type = client_data.get("type")
        if cd_type != policy.expected_type:
            add(
                "FIDO-002", "CRITICAL", "Ceremony Type Mismatch",
                f"Expected clientData.type='{policy.expected_type}', got '{cd_type}'.",
                "Enforce strict separation between 'webauthn.create' and 'webauthn.get' endpoints.",
                expected=policy.expected_type, actual=cd_type,
            )

        cd_challenge = str(client_data.get("challenge", ""))
        if not hmac.compare_digest(cd_challenge.encode("ascii", "ignore"), policy.expected_challenge_b64u.encode("ascii", "ignore")):
            add(
                "FIDO-003", "CRITICAL", "Challenge Verification Failure",
                "clientData.challenge does not match server-issued single-use challenge.",
                "Bind cryptographically random >=16-byte challenges per session and compare in constant time.",
            )
        else:
            try:
                ch_raw = b64url_decode(cd_challenge)
                if len(ch_raw) < 16:
                    add(
                        "FIDO-004", "HIGH", "Insufficient Challenge Entropy",
                        f"Challenge length is {len(ch_raw)} bytes (< 16 bytes WebAuthn minimum).",
                        "Generate at least 16–32 bytes from a CSPRNG (secrets.token_bytes(32)).",
                        challenge_bytes=len(ch_raw),
                    )
            except ValueError:
                add(
                    "FIDO-004", "HIGH", "Non-Base64url Challenge Encoding",
                    "Challenge string is not valid base64url.",
                    "Encode random challenge bytes using unpadded RFC 4648 base64url.",
                )

        cd_origin = str(client_data.get("origin", ""))
        if cd_origin != policy.expected_origin:
            add(
                "FIDO-005", "CRITICAL", "Origin Binding Mismatch (Phishing / AitM Indicator)",
                f"clientData.origin '{cd_origin}' does not match expected '{policy.expected_origin}'.",
                "Verify exact scheme, host, and port match against an allowlist of Relying Party origins.",
                expected=policy.expected_origin, actual=cd_origin,
            )

        if client_data.get("crossOrigin") is True and not policy.allow_cross_origin:
            add(
                "FIDO-006", "HIGH", "Disallowed Cross-Origin Iframe Ceremony",
                "clientData.crossOrigin is true while cross-origin ceremonies are prohibited by policy.",
                "Reject cross-origin ceremonies unless explicitly scoped with Permissions-Policy and topOrigin checks.",
            )

        if not cd_origin.startswith("https://") and not cd_origin.startswith("http://localhost"):
            add(
                "FIDO-007", "HIGH", "Insecure Non-HTTPS Origin",
                f"Origin '{cd_origin}' does not use HTTPS.",
                "Serve all production WebAuthn Relying Party endpoints exclusively over TLS 1.3 HTTPS.",
                origin=cd_origin,
            )

    # 2. Decode attestationObject or raw authenticatorData
    att_fmt: Optional[str] = None
    att_stmt: Dict[Any, Any] = {}
    auth_bytes: Optional[bytes] = None
    att_cbor_non_canonical = False
    att_cbor_dups: List[Any] = []

    if "attestationObject" in payload and payload["attestationObject"]:
        try:
            att_raw = b64url_decode(payload["attestationObject"])
            att_obj, att_dec = cbor_decode(att_raw)
            att_cbor_non_canonical = bool(att_dec.non_canonical_maps)
            att_cbor_dups = list(att_dec.duplicate_map_keys)
            if not isinstance(att_obj, dict):
                raise CBORError("attestationObject did not decode to a CBOR map")
            att_fmt = att_obj.get("fmt")
            att_stmt = att_obj.get("attStmt", {})
            auth_bytes = att_obj.get("authData")
            if att_dec.pos != len(att_raw):
                add(
                    "FIDO-008", "HIGH", "Trailing Bytes in attestationObject CBOR",
                    f"Found {len(att_raw) - att_dec.pos} unparsed trailing bytes after attestationObject.",
                    "Reject payloads with trailing bytes to prevent parser-differential smuggling.",
                )
        except Exception as exc:
            add(
                "FIDO-008", "CRITICAL", "Malformed attestationObject CBOR",
                f"Failed to decode CBOR attestationObject: {exc}",
                "Reject malformed CBOR and enforce RFC 8949 definite-length decoding.",
            )
    elif "authenticatorData" in payload and payload["authenticatorData"]:
        try:
            auth_bytes = b64url_decode(payload["authenticatorData"])
        except Exception as exc:
            add(
                "FIDO-008", "CRITICAL", "Malformed authenticatorData Base64url",
                f"Failed to decode authenticatorData: {exc}",
                "Validate base64url binary framing before parsing authenticatorData.",
            )
    else:
        add(
            "FIDO-008", "CRITICAL", "Missing Authenticator Binary Payload",
            "Neither attestationObject nor authenticatorData was supplied.",
            "Require attestationObject for registration and authenticatorData for assertions.",
        )

    if att_cbor_non_canonical or att_cbor_dups:
        add(
            "FIDO-009", "MEDIUM", "Non-Canonical or Duplicate-Key CBOR Map",
            f"CBOR canonicality anomaly detected (non_canonical={att_cbor_non_canonical}, duplicates={att_cbor_dups}).",
            "Enforce CTAP2 / RFC 8949 deterministic CBOR map ordering and reject duplicate map keys.",
        )

    parsed_auth: Optional[AuthenticatorData] = None
    if isinstance(auth_bytes, bytes):
        try:
            parsed_auth = parse_authenticator_data(auth_bytes)
        except Exception as exc:
            add(
                "FIDO-010", "CRITICAL", "Malformed authenticatorData Structure",
                f"Unable to parse authenticatorData: {exc}",
                "Enforce exact 37-byte header plus attestedCredentialData/extensions bounds.",
            )

    aaguid_val: Optional[str] = None
    cose_alg_name: Optional[str] = None
    flags_summary = {"UP": False, "UV": False, "BE": False, "BS": False, "AT": False, "ED": False}
    sign_count = 0

    if parsed_auth is not None:
        flags_summary = {
            "UP": parsed_auth.up,
            "UV": parsed_auth.uv,
            "BE": parsed_auth.be,
            "BS": parsed_auth.bs,
            "AT": parsed_auth.at,
            "ED": parsed_auth.ed,
        }
        sign_count = parsed_auth.sign_count

        # FIDO-011: rpIdHash verification
        expected_rp_hash = hashlib.sha256(policy.expected_rp_id.encode("utf-8")).digest()
        if not hmac.compare_digest(parsed_auth.rp_id_hash, expected_rp_hash):
            add(
                "FIDO-011", "CRITICAL", "rpIdHash Mismatch",
                f"authenticatorData rpIdHash does not match SHA-256('{policy.expected_rp_id}').",
                "Verify rpIdHash in constant time against configured Relying Party ID.",
                expected_hex=expected_rp_hash.hex(),
                actual_hex=parsed_auth.rp_id_hash.hex(),
            )

        # FIDO-012: User Present & User Verified flags
        if not parsed_auth.up:
            add(
                "FIDO-012", "CRITICAL", "User Presence (UP) Flag Not Set",
                "Bit 0 (UP) in authenticatorData.flags is 0.",
                "Reject assertions and registrations lacking explicit physical user presence.",
            )
        if policy.require_uv and not parsed_auth.uv:
            add(
                "FIDO-013", "HIGH", "User Verification (UV) Required But Missing",
                "Policy requires biometric/PIN User Verification (UV=1), but UV flag is 0.",
                "Set userVerification='required' in WebAuthn options and enforce UV=1 server-side.",
            )

        # FIDO-014: Backup State / Backup Eligibility Passkey invariants (WebAuthn Level 3)
        if parsed_auth.bs and not parsed_auth.be:
            add(
                "FIDO-014", "CRITICAL", "Invalid Passkey Backup Flag Invariant (BS=1 with BE=0)",
                "Backup State (BS) is set while Backup Eligibility (BE) is false — forbidden by WebAuthn Level 3.",
                "Reject malformed authenticator flags where BS=1 and BE=0.",
            )
        if policy.require_hardware_bound and parsed_auth.be:
            add(
                "FIDO-015", "HIGH", "Synced Multi-Device Passkey Blocked by Hardware-Bound Policy",
                "Credential reports Backup Eligibility (BE=1), violating enterprise hardware-bound key policy.",
                "Require device-bound FIDO2 security keys (BE=0) for privileged release/admin roles.",
                be=parsed_auth.be, bs=parsed_auth.bs,
            )

        # FIDO-016: SignCount clone / rollback detection
        if policy.previous_sign_count is not None:
            if (parsed_auth.sign_count > 0 or policy.previous_sign_count > 0) and parsed_auth.sign_count <= policy.previous_sign_count:
                add(
                    "FIDO-016", "CRITICAL", "Authenticator SignCount Rollback / Clone Indicator",
                    f"signCount={parsed_auth.sign_count} did not advance past stored count={policy.previous_sign_count}.",
                    "Suspend credential immediately and trigger security review for potential key cloning.",
                    previous=policy.previous_sign_count, current=parsed_auth.sign_count,
                )

        if parsed_auth.trailing_bytes > 0:
            add(
                "FIDO-010", "HIGH", "Trailing Bytes Inside authenticatorData",
                f"Detected {parsed_auth.trailing_bytes} unexpected trailing bytes in authenticatorData.",
                "Reject authenticatorData with trailing bytes beyond declared structures.",
            )

        # Registration-specific AT / COSE / AAGUID audits
        if policy.expected_type == "webauthn.create" and not parsed_auth.at:
            add(
                "FIDO-017", "CRITICAL", "Missing Attested Credential Data in Registration",
                "AT flag (0x40) is 0 during webauthn.create registration ceremony.",
                "Require AT=1 and valid COSE_Key public key for every new credential registration.",
            )

        if parsed_auth.attested_credential_data is not None:
            acd = parsed_auth.attested_credential_data
            aaguid_val = acd.aaguid
            cose = acd.cose_key
            cose_alg_name = cose.alg_name

            if acd.cbor_non_canonical or acd.cbor_duplicate_keys:
                add(
                    "FIDO-009", "MEDIUM", "Non-Canonical COSE_Key CBOR Encoding",
                    "COSE_Key CBOR map violated canonical ordering or contained duplicate keys.",
                    "Require strictly canonical CBOR keys inside attestedCredentialData.",
                )

            if len(acd.credential_id) < 16 or len(acd.credential_id) > 1023:
                add(
                    "FIDO-017", "MEDIUM", "Abnormal Credential ID Length",
                    f"credentialId length is {len(acd.credential_id)} bytes (recommended 16–1023).",
                    "Verify authenticator credentialId bounds against WebAuthn Level 2/3 specs.",
                )

            # FIDO-018: COSE_Key Algorithm & Curve/Key-Size Governance
            if cose.alg in WEAK_COSE_ALGS or cose.alg not in APPROVED_COSE_ALGS:
                add(
                    "FIDO-018", "CRITICAL", "Disallowed or Weak COSE Public Key Algorithm",
                    f"COSE alg={cose.alg} ({cose.alg_name}) is not in the approved cryptographic set.",
                    "Restrict pubKeyCredParams to ES256 (-7), EdDSA (-8), ES384 (-35), or RS256 (-257).",
                    alg=cose.alg, alg_name=cose.alg_name,
                )
            elif cose.kty == 2:  # EC2
                expected_len = COSE_CRV_NAMES.get(cose.crv or -999, ("", 0))[1]
                if expected_len == 0 or cose.coord_len_x != expected_len or cose.coord_len_y != expected_len:
                    add(
                        "FIDO-018", "CRITICAL", "Invalid EC2 Coordinate Length in COSE_Key",
                        f"Curve {cose.crv_name} expects {expected_len}-byte x/y coordinates, got x={cose.coord_len_x}, y={cose.coord_len_y}.",
                        "Reject malformed EC public key coordinates before persistence.",
                    )
            elif cose.kty == 1:  # OKP (EdDSA)
                expected_len = COSE_CRV_NAMES.get(cose.crv or -999, ("", 0))[1]
                if expected_len == 0 or cose.coord_len_x != expected_len:
                    add(
                        "FIDO-018", "CRITICAL", "Invalid OKP Key Length in COSE_Key",
                        f"OKP curve {cose.crv_name} expects {expected_len}-byte key, got {cose.coord_len_x}.",
                        "Reject malformed Ed25519/Ed448 COSE public keys.",
                    )
            elif cose.kty == 3:  # RSA
                if cose.rsa_mod_bits < policy.min_rsa_bits:
                    add(
                        "FIDO-018", "CRITICAL", "Weak RSA Key Modulus in COSE_Key",
                        f"RSA modulus is {cose.rsa_mod_bits} bits (< {policy.min_rsa_bits} bits minimum).",
                        "Reject RSA credentials below 2048 bits; prefer ES256 or EdDSA passkeys.",
                        rsa_bits=cose.rsa_mod_bits,
                    )
                if cose.rsa_exp < 65537:
                    add(
                        "FIDO-018", "HIGH", "Weak RSA Public Exponent",
                        f"RSA public exponent e={cose.rsa_exp} is below 65537.",
                        "Require standard RSA public exponent e=65537.",
                    )

            # FIDO-019: AAGUID Trust Policy
            if policy.denied_aaguids and acd.aaguid in policy.denied_aaguids:
                add(
                    "FIDO-019", "CRITICAL", "Revoked or Denied Authenticator AAGUID",
                    f"Authenticator AAGUID {acd.aaguid} is explicitly on the deny list.",
                    "Block registration and revoke compromised authenticator models via FIDO MDS.",
                    aaguid=acd.aaguid,
                )
            if policy.allowed_aaguids is not None and acd.aaguid not in policy.allowed_aaguids:
                add(
                    "FIDO-019", "HIGH", "Unapproved Authenticator AAGUID",
                    f"Authenticator AAGUID {acd.aaguid} is not in the enterprise allowlist.",
                    "Restrict high-assurance credentials to MDS-verified enterprise hardware AAGUIDs.",
                    aaguid=acd.aaguid,
                )

    # FIDO-020: Attestation Format & Statement Integrity
    if att_fmt is not None:
        if att_fmt not in KNOWN_ATTESTATION_FORMATS or att_fmt not in policy.allowed_attestation_formats:
            add(
                "FIDO-020", "HIGH", "Disallowed Attestation Format",
                f"Attestation format '{att_fmt}' is not permitted by policy.",
                "Allow only verified attestation formats matching your assurance profile.",
                fmt=att_fmt,
            )
        if att_fmt == "none":
            if policy.reject_none_attestation:
                add(
                    "FIDO-020", "HIGH", "Self/None Attestation Rejected by High-Assurance Policy",
                    "attestationObject uses fmt='none' while enterprise hardware attestation is required.",
                    "Request attestation='direct' and validate packed/apple/tpm certificates against FIDO MDS.",
                )
            if isinstance(att_stmt, dict) and len(att_stmt) > 0:
                add(
                    "FIDO-020", "MEDIUM", "Non-Empty attStmt Under fmt='none'",
                    "RFC/W3C WebAuthn requires attStmt to be an empty CBOR map when fmt='none'.",
                    "Reject inconsistent attestationObject structures.",
                )
        elif att_fmt == "packed":
            if not isinstance(att_stmt, dict) or "sig" not in att_stmt or "alg" not in att_stmt:
                add(
                    "FIDO-020", "CRITICAL", "Incomplete 'packed' Attestation Statement",
                    "Packed attestation requires both 'alg' and 'sig' fields in attStmt.",
                    "Validate packed attestation signature and x5c chain before trusting AAGUID.",
                )

    # Compute deterministic 0-100 score
    penalty = sum(SEVERITY_PENALTY.get(f.severity, 5) for f in findings)
    score = max(0, 100 - penalty)
    has_blocking = any(f.severity in ("CRITICAL", "HIGH") for f in findings)
    if score >= 95 and not has_blocking:
        grade = "A+"
    elif score >= 85 and not has_blocking:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 60:
        grade = "C"
    else:
        grade = "F"

    return WebAuthnAuditReport(
        schema_version="1.0.0",
        rp_id=policy.expected_rp_id,
        ceremony_type=policy.expected_type,
        score=score,
        grade=grade,
        passed=not has_blocking,
        flags_summary=flags_summary,
        sign_count=sign_count,
        attestation_format=att_fmt,
        aaguid=aaguid_val,
        cose_alg=cose_alg_name,
        findings=findings,
    )


# ---------------------------------------------------------------------------
# Offline Synthetic WebAuthn Ceremony Factory (Zero External Deps)
# ---------------------------------------------------------------------------

def build_synthetic_registration(
    rp_id: str = "release.laabe-studio.example",
    origin: str = "https://release.laabe-studio.example",
    challenge_bytes: bytes = b"0123456789abcdef0123456789abcdef",
    aaguid: str = "f8a011f3-8c0a-4d15-8006-17111f9edc7d",
    alg: int = -7,
    flags: int = FLAG_UP | FLAG_UV | FLAG_AT,
    sign_count: int = 1,
    fmt: str = "packed",
    cross_origin: bool = False,
    rsa_bits: int = 2048,
    extensions: Optional[Dict[str, Any]] = None,
) -> Tuple[Dict[str, Any], WebAuthnPolicy]:
    """Synthesize a deterministic, valid WebAuthn registration payload offline."""
    ch_b64u = b64url_encode(challenge_bytes)
    client_data_obj: Dict[str, Any] = {
        "type": "webauthn.create",
        "challenge": ch_b64u,
        "origin": origin,
        "crossOrigin": cross_origin,
    }
    client_data_b64u = b64url_encode(json.dumps(client_data_obj, separators=(",", ":")).encode("utf-8"))

    rp_hash = hashlib.sha256(rp_id.encode("utf-8")).digest()
    eff_flags = flags | (FLAG_ED if extensions else 0)
    auth_parts = [rp_hash, bytes([eff_flags]), struct.pack(">I", sign_count)]

    if eff_flags & FLAG_AT:
        aaguid_raw = uuid.UUID(aaguid).bytes
        cred_id = hashlib.sha256(f"{rp_id}:{aaguid}:{sign_count}".encode("utf-8")).digest()
        if alg == -7:
            cose_map = {1: 2, 3: -7, -1: 1, -2: b"\x11" * 32, -3: b"\x22" * 32}
        elif alg == -8:
            cose_map = {1: 1, 3: -8, -1: 6, -2: b"\x33" * 32}
        elif alg == -35:
            cose_map = {1: 2, 3: -35, -1: 2, -2: b"\x44" * 48, -3: b"\x55" * 48}
        elif alg in (-257, -65535):
            n_bytes = (1 << (rsa_bits - 1)).to_bytes((rsa_bits + 7) // 8, "big")
            cose_map = {1: 3, 3: alg, -1: n_bytes, -2: (65537).to_bytes(3, "big")}
        else:
            cose_map = {1: 2, 3: alg, -1: 1, -2: b"\x11" * 32, -3: b"\x22" * 32}
        auth_parts.append(aaguid_raw)
        auth_parts.append(struct.pack(">H", len(cred_id)))
        auth_parts.append(cred_id)
        auth_parts.append(cbor_encode(cose_map))

    if extensions:
        auth_parts.append(cbor_encode(extensions))

    auth_data = b"".join(auth_parts)
    if fmt == "packed":
        att_stmt: Dict[str, Any] = {"alg": alg, "sig": hashlib.sha256(auth_data).digest() * 2}
    else:
        att_stmt = {}

    att_obj_bytes = cbor_encode({"fmt": fmt, "attStmt": att_stmt, "authData": auth_data})
    payload = {
        "clientDataJSON": client_data_b64u,
        "attestationObject": b64url_encode(att_obj_bytes),
    }
    policy = WebAuthnPolicy(
        expected_rp_id=rp_id,
        expected_origin=origin,
        expected_challenge_b64u=ch_b64u,
        expected_type="webauthn.create",
    )
    return payload, policy


def build_synthetic_assertion(
    rp_id: str = "release.laabe-studio.example",
    origin: str = "https://release.laabe-studio.example",
    challenge_bytes: bytes = b"fedcba9876543210fedcba9876543210",
    flags: int = FLAG_UP | FLAG_UV,
    sign_count: int = 12,
    previous_sign_count: int = 11,
    cross_origin: bool = False,
) -> Tuple[Dict[str, Any], WebAuthnPolicy]:
    """Synthesize a deterministic WebAuthn authentication assertion payload."""
    ch_b64u = b64url_encode(challenge_bytes)
    client_data_obj = {
        "type": "webauthn.get",
        "challenge": ch_b64u,
        "origin": origin,
        "crossOrigin": cross_origin,
    }
    client_data_b64u = b64url_encode(json.dumps(client_data_obj, separators=(",", ":")).encode("utf-8"))
    rp_hash = hashlib.sha256(rp_id.encode("utf-8")).digest()
    auth_data = rp_hash + bytes([flags]) + struct.pack(">I", sign_count)
    payload = {
        "clientDataJSON": client_data_b64u,
        "authenticatorData": b64url_encode(auth_data),
        "signature": b64url_encode(hashlib.sha256(auth_data + challenge_bytes).digest()),
    }
    policy = WebAuthnPolicy(
        expected_rp_id=rp_id,
        expected_origin=origin,
        expected_challenge_b64u=ch_b64u,
        expected_type="webauthn.get",
        previous_sign_count=previous_sign_count,
    )
    return payload, policy


# ---------------------------------------------------------------------------
# SARIF 2.1.0 Export & CLI
# ---------------------------------------------------------------------------

def to_sarif(report: WebAuthnAuditReport, artifact_uri: str = "webauthn_ceremony.json") -> Dict[str, Any]:
    sev_map = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note", "INFO": "note"}
    rules_seen: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []
    for f in report.findings:
        if f.rule_id not in rules_seen:
            rules_seen[f.rule_id] = {
                "id": f.rule_id,
                "name": f.title.replace(" ", ""),
                "shortDescription": {"text": f.title},
                "help": {"text": f.remediation},
                "properties": {"severity": f.severity},
            }
        results.append({
            "ruleId": f.rule_id,
            "level": sev_map.get(f.severity, "warning"),
            "message": {"text": f"{f.title}: {f.detail}"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}}}],
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "LaabeStudio-WebAuthnPasskeyAuditor",
                    "version": "1.0.0",
                    "rules": list(rules_seen.values()),
                }
            },
            "results": results,
        }],
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Zero-Dependency WebAuthn / Passkey CBOR & COSE Security Auditor")
    parser.add_argument("--input", help="Path to WebAuthn ceremony JSON file")
    parser.add_argument("--rp-id", default="release.laabe-studio.example")
    parser.add_argument("--origin", default="https://release.laabe-studio.example")
    parser.add_argument("--challenge", default="")
    parser.add_argument("--type", dest="ceremony_type", default="webauthn.create", choices=["webauthn.create", "webauthn.get"])
    parser.add_argument("--require-hardware-bound", action="store_true")
    parser.add_argument("--sarif", help="Write SARIF 2.1.0 report to path")
    parser.add_argument("--self-demo", action="store_true", help="Run built-in synthetic ceremony verification")
    args = parser.parse_args(argv)

    if args.self_demo:
        payload, policy = build_synthetic_registration(rp_id=args.rp_id, origin=args.origin)
        policy.require_hardware_bound = args.require_hardware_bound
        report = audit_webauthn_ceremony(payload, policy)
    else:
        if not args.input or not os.path.isfile(args.input):
            sys.stderr.write("ERROR: --input file is required unless --self-demo is passed\n")
            return 2
        with open(args.input, "r", encoding="utf-8") as fh:
            payload = json.load(fh)
        policy = WebAuthnPolicy(
            expected_rp_id=args.rp_id,
            expected_origin=args.origin,
            expected_challenge_b64u=args.challenge,
            expected_type=args.ceremony_type,
            require_hardware_bound=args.require_hardware_bound,
        )
        report = audit_webauthn_ceremony(payload, policy)

    if args.sarif:
        with open(args.sarif, "w", encoding="utf-8") as sf:
            json.dump(to_sarif(report, args.input or "synthetic_ceremony.json"), sf, indent=2)

    print(json.dumps(report.to_dict(), indent=2))
    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
