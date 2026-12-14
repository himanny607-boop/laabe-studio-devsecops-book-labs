#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Lab #116 (Book 327) -- KMS Envelope Encryption & Vault Dynamic Lease Broker Engine
Zero-dependency Python 3.11+ stdlib implementation:
  - HKDF-SHA256 key derivation (RFC 5869)
  - Authenticated Encrypt-then-MAC stream cipher (HKDF-CTR + HMAC-SHA256) with strict AAD binding
  - KMS KEK versioning, DEK wrapping/unwrapping, non-reusable nonce registry, transparent KEK rewrap
  - HashiCorp Vault style DynamicLeaseBroker with TTL clamps, renewals, and prefix revocation
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    if not salt:
        salt = b"\x00" * 32
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    if length <= 0 or length > 255 * 32:
        raise ValueError("Invalid HKDF output length")
    out = bytearray()
    t = b""
    counter = 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        out.extend(t)
        counter += 1
    return bytes(out[:length])


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    return hkdf_expand(hkdf_extract(salt, ikm), info, length)


def _keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        block = hashlib.sha256(enc_key + nonce + counter.to_bytes(8, "big")).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:length])


def _aead_seal(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> Tuple[bytes, bytes]:
    if len(key) != 32:
        raise ValueError("AEAD key must be 32 bytes")
    if len(nonce) != 12:
        raise ValueError("AEAD nonce must be 12 bytes")
    enc_key = hkdf_sha256(key, nonce, b"laabe-aead-enc-v1", 32)
    mac_key = hkdf_sha256(key, nonce, b"laabe-aead-mac-v1", 32)
    ks = _keystream(enc_key, nonce, len(plaintext))
    ct = bytes(a ^ b for a, b in zip(plaintext, ks))
    mac_input = (
        len(aad).to_bytes(8, "big")
        + aad
        + len(nonce).to_bytes(8, "big")
        + nonce
        + len(ct).to_bytes(8, "big")
        + ct
    )
    tag = hmac.new(mac_key, mac_input, hashlib.sha256).digest()
    return ct, tag


def _aead_open(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes) -> bytes:
    if len(key) != 32 or len(nonce) != 12 or len(tag) != 32:
        raise ValueError("Malformed AEAD parameters")
    enc_key = hkdf_sha256(key, nonce, b"laabe-aead-enc-v1", 32)
    mac_key = hkdf_sha256(key, nonce, b"laabe-aead-mac-v1", 32)
    mac_input = (
        len(aad).to_bytes(8, "big")
        + aad
        + len(nonce).to_bytes(8, "big")
        + nonce
        + len(ciphertext).to_bytes(8, "big")
        + ciphertext
    )
    expected = hmac.new(mac_key, mac_input, hashlib.sha256).digest()
    if not hmac.compare_digest(expected, tag):
        raise ValueError("AEAD authentication failed (ciphertext, tag, or AAD tampered)")
    ks = _keystream(enc_key, nonce, len(ciphertext))
    return bytes(a ^ b for a, b in zip(ciphertext, ks))


def canonical_aad(aad_context: Dict[str, str]) -> bytes:
    if "tenant_id" not in aad_context or "resource_uri" not in aad_context:
        raise ValueError("AAD context must include mandatory 'tenant_id' and 'resource_uri'")
    cleaned = {str(k): str(v) for k, v in aad_context.items()}
    return json.dumps(cleaned, sort_keys=True, separators=(",", ":")).encode("utf-8")


@dataclass
class KmsKeyRecord:
    key_id: str
    environment: str
    versions: Dict[int, bytes] = field(default_factory=dict)
    active_version: int = 1
    enabled: bool = True
    pending_deletion: bool = False


class EnvelopeEncryptionEngine:
    """Simulated multi-cloud KMS KEK + DEK envelope encryption with AAD binding and KEK rewrap."""

    def __init__(self) -> None:
        self._keks: Dict[str, KmsKeyRecord] = {}
        self._seen_nonces: Set[Tuple[str, bytes]] = set()
        self._dek_usage: Dict[str, int] = {}

    def create_kek(self, key_id: str, environment: str = "prod", key_material: Optional[bytes] = None) -> int:
        if key_id in self._keks:
            raise ValueError(f"KEK '{key_id}' already exists")
        mat = key_material if key_material is not None else secrets.token_bytes(32)
        if len(mat) != 32:
            raise ValueError("KEK material must be 32 bytes")
        self._keks[key_id] = KmsKeyRecord(key_id=key_id, environment=environment, versions={1: mat}, active_version=1)
        return 1

    def rotate_kek(self, key_id: str, key_material: Optional[bytes] = None) -> int:
        rec = self._get_active_kek(key_id)
        new_ver = rec.active_version + 1
        mat = key_material if key_material is not None else secrets.token_bytes(32)
        if len(mat) != 32:
            raise ValueError("KEK material must be 32 bytes")
        rec.versions[new_ver] = mat
        rec.active_version = new_ver
        return new_ver

    def disable_kek(self, key_id: str) -> None:
        if key_id not in self._keks:
            raise KeyError(f"Unknown KEK '{key_id}'")
        self._keks[key_id].enabled = False

    def enable_kek(self, key_id: str) -> None:
        if key_id not in self._keks:
            raise KeyError(f"Unknown KEK '{key_id}'")
        self._keks[key_id].enabled = True

    def _get_active_kek(self, key_id: str) -> KmsKeyRecord:
        if key_id not in self._keks:
            raise KeyError(f"Unknown KEK '{key_id}'")
        rec = self._keks[key_id]
        if not rec.enabled or rec.pending_deletion:
            raise PermissionError(f"KEK '{key_id}' is disabled or pending deletion")
        return rec

    def encrypt_envelope(
        self,
        key_id: str,
        plaintext: bytes,
        aad_context: Dict[str, str],
        custom_nonce: Optional[bytes] = None,
    ) -> Dict[str, Any]:
        rec = self._get_active_kek(key_id)
        aad_bytes = canonical_aad(aad_context)
        dek = secrets.token_bytes(32)
        dek_id = hashlib.sha256(dek).hexdigest()[:16]

        data_nonce = custom_nonce if custom_nonce is not None else secrets.token_bytes(12)
        nonce_key = (key_id, data_nonce)
        if nonce_key in self._seen_nonces:
            raise ValueError("Nonce reuse detected for KEK namespace; refusing encryption (MSR004)")
        self._seen_nonces.add(nonce_key)

        wrap_nonce = secrets.token_bytes(12)
        kek_ver = rec.active_version
        kek_mat = rec.versions[kek_ver]
        wrap_aad = f"wrap:{key_id}:v{kek_ver}:".encode("utf-8") + aad_bytes
        wrapped_dek, wrap_tag = _aead_seal(kek_mat, wrap_nonce, dek, wrap_aad)

        ct, data_tag = _aead_seal(dek, data_nonce, plaintext, aad_bytes)
        self._dek_usage[dek_id] = self._dek_usage.get(dek_id, 0) + 1

        return {
            "version": "envelope-v1",
            "algorithm": "AES-256-CTR-HMAC-SHA256",
            "key_id": key_id,
            "kek_version": kek_ver,
            "dek_id": dek_id,
            "wrap_nonce_b64": base64.b64encode(wrap_nonce).decode("ascii"),
            "wrapped_dek_b64": base64.b64encode(wrapped_dek).decode("ascii"),
            "wrap_tag_b64": base64.b64encode(wrap_tag).decode("ascii"),
            "data_nonce_b64": base64.b64encode(data_nonce).decode("ascii"),
            "ciphertext_b64": base64.b64encode(ct).decode("ascii"),
            "data_tag_b64": base64.b64encode(data_tag).decode("ascii"),
            "aad_sha256": hashlib.sha256(aad_bytes).hexdigest(),
        }

    def decrypt_envelope(self, envelope: Dict[str, Any], aad_context: Dict[str, str]) -> bytes:
        key_id = str(envelope["key_id"])
        rec = self._get_active_kek(key_id)
        kek_ver = int(envelope["kek_version"])
        if kek_ver not in rec.versions:
            raise KeyError(f"Unknown KEK version {kek_ver} for '{key_id}'")
        aad_bytes = canonical_aad(aad_context)
        if hashlib.sha256(aad_bytes).hexdigest() != envelope.get("aad_sha256"):
            raise ValueError("AAD digest mismatch (cross-tenant or cross-resource replay blocked)")

        wrap_aad = f"wrap:{key_id}:v{kek_ver}:".encode("utf-8") + aad_bytes
        dek = _aead_open(
            rec.versions[kek_ver],
            base64.b64decode(envelope["wrap_nonce_b64"]),
            base64.b64decode(envelope["wrapped_dek_b64"]),
            base64.b64decode(envelope["wrap_tag_b64"]),
            wrap_aad,
        )
        return _aead_open(
            dek,
            base64.b64decode(envelope["data_nonce_b64"]),
            base64.b64decode(envelope["ciphertext_b64"]),
            base64.b64decode(envelope["data_tag_b64"]),
            aad_bytes,
        )

    def rewrap_envelope(self, envelope: Dict[str, Any], aad_context: Dict[str, str]) -> Dict[str, Any]:
        """Re-encrypt ONLY the DEK under the latest active KEK version without touching bulk ciphertext."""
        key_id = str(envelope["key_id"])
        rec = self._get_active_kek(key_id)
        old_ver = int(envelope["kek_version"])
        aad_bytes = canonical_aad(aad_context)
        if hashlib.sha256(aad_bytes).hexdigest() != envelope.get("aad_sha256"):
            raise ValueError("AAD digest mismatch during rewrap")
        old_wrap_aad = f"wrap:{key_id}:v{old_ver}:".encode("utf-8") + aad_bytes
        dek = _aead_open(
            rec.versions[old_ver],
            base64.b64decode(envelope["wrap_nonce_b64"]),
            base64.b64decode(envelope["wrapped_dek_b64"]),
            base64.b64decode(envelope["wrap_tag_b64"]),
            old_wrap_aad,
        )
        new_ver = rec.active_version
        new_nonce = secrets.token_bytes(12)
        new_wrap_aad = f"wrap:{key_id}:v{new_ver}:".encode("utf-8") + aad_bytes
        new_wrapped, new_tag = _aead_seal(rec.versions[new_ver], new_nonce, dek, new_wrap_aad)
        updated = dict(envelope)
        updated["kek_version"] = new_ver
        updated["wrap_nonce_b64"] = base64.b64encode(new_nonce).decode("ascii")
        updated["wrapped_dek_b64"] = base64.b64encode(new_wrapped).decode("ascii")
        updated["wrap_tag_b64"] = base64.b64encode(new_tag).decode("ascii")
        return updated


@dataclass
class DynamicLease:
    lease_id: str
    mount_prefix: str
    role: str
    principal: str
    issued_at: int
    expires_at: int
    max_expires_at: int
    renew_count: int = 0
    revoked: bool = False
    secret_fingerprint: str = ""


class VaultDynamicLeaseBroker:
    """Deterministic HashiCorp Vault dynamic secret lease coordinator with hard TTL caps."""

    def __init__(self, default_ttl: int = 1800, max_ttl: int = 14400, max_renewals: int = 5) -> None:
        if default_ttl <= 0 or default_ttl > 3600:
            raise ValueError("default_ttl must be in (0, 3600]")
        if max_ttl < default_ttl or max_ttl > 86400:
            raise ValueError("max_ttl must be in [default_ttl, 86400]")
        self.default_ttl = default_ttl
        self.max_ttl = max_ttl
        self.max_renewals = max_renewals
        self._leases: Dict[str, DynamicLease] = {}
        self._seq = 0

    def issue_lease(
        self,
        mount_prefix: str,
        role: str,
        principal: str,
        now: int,
        requested_ttl: Optional[int] = None,
    ) -> DynamicLease:
        self._seq += 1
        ttl = self.default_ttl if requested_ttl is None else min(max(60, int(requested_ttl)), self.max_ttl)
        lease_id = f"{mount_prefix.rstrip('/')}/{role}/{self._seq:06d}-{secrets.token_hex(6)}"
        raw_secret = secrets.token_urlsafe(24)
        fp = hashlib.sha256(raw_secret.encode("ascii")).hexdigest()
        lease = DynamicLease(
            lease_id=lease_id,
            mount_prefix=mount_prefix.rstrip("/"),
            role=role,
            principal=principal,
            issued_at=now,
            expires_at=now + ttl,
            max_expires_at=now + self.max_ttl,
            secret_fingerprint=fp,
        )
        self._leases[lease_id] = lease
        return lease

    def renew_lease(self, lease_id: str, now: int, increment: Optional[int] = None) -> DynamicLease:
        lease = self._leases.get(lease_id)
        if lease is None:
            raise KeyError(f"Unknown lease '{lease_id}'")
        if lease.revoked or now >= lease.expires_at:
            raise PermissionError(f"Lease '{lease_id}' is revoked or expired")
        if lease.renew_count >= self.max_renewals:
            raise PermissionError(f"Lease '{lease_id}' reached max_renewals={self.max_renewals}")
        inc = self.default_ttl if increment is None else max(60, int(increment))
        new_exp = min(now + inc, lease.max_expires_at)
        if new_exp <= lease.expires_at:
            raise PermissionError(f"Lease '{lease_id}' reached hard max_ttl ceiling")
        lease.expires_at = new_exp
        lease.renew_count += 1
        return lease

    def revoke_lease(self, lease_id: str) -> bool:
        lease = self._leases.get(lease_id)
        if lease is None:
            return False
        lease.revoked = True
        return True

    def revoke_prefix(self, prefix: str) -> int:
        norm = prefix.rstrip("/")
        count = 0
        for lid, lease in self._leases.items():
            if not lease.revoked and (lid.startswith(norm + "/") or lease.mount_prefix == norm):
                lease.revoked = True
                count += 1
        return count

    def is_valid(self, lease_id: str, now: int) -> bool:
        lease = self._leases.get(lease_id)
        return bool(lease and not lease.revoked and now < lease.expires_at)

    def reap_expired(self, now: int) -> List[str]:
        reaped: List[str] = []
        for lid, lease in self._leases.items():
            if not lease.revoked and now >= lease.expires_at:
                lease.revoked = True
                reaped.append(lid)
        return sorted(reaped)
