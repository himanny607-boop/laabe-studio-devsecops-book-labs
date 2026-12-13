#!/usr/bin/env python3
"""
Book248 Production Lab Module 3: Encrypted Backup Integrity & Incident Response Engine.
Zero external dependencies (Python 3.11+ stdlib only).
Provides:
  - Deterministic authenticated backup envelopes (PBKDF2-HMAC-SHA256 + SHA-256 stream XOR + HMAC-SHA256 MAC)
  - 3-2-1-1-0 backup compliance policy evaluator (RPO, immutable copy, restore drill freshness)
  - Tamper-evident HMAC-chained incident forensics timeline & automated containment plan builder
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
from dataclasses import asdict, dataclass
from typing import Any


def _keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        blk = hashlib.sha256(enc_key + nonce + counter.to_bytes(4, "big")).digest()
        out.extend(blk)
        counter += 1
    return bytes(out[:length])


def derive_subkeys(passphrase: str, salt: bytes, iterations: int = 120_000) -> tuple[bytes, bytes]:
    master = hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, iterations, dklen=64)
    return master[:32], master[32:]


def seal_backup_envelope(
    payload: bytes,
    passphrase: str,
    *,
    salt: bytes,
    nonce: bytes,
    metadata: dict[str, Any] | None = None,
    iterations: int = 120_000,
) -> dict[str, Any]:
    """Encrypt-then-MAC backup envelope with authenticated metadata (stdlib-only reference)."""
    enc_key, mac_key = derive_subkeys(passphrase, salt, iterations=iterations)
    ks = _keystream(enc_key, nonce, len(payload))
    ciphertext = bytes(a ^ b for a, b in zip(payload, ks))
    meta = dict(metadata or {})
    meta["plaintext_sha256"] = hashlib.sha256(payload).hexdigest()
    meta["plaintext_bytes"] = len(payload)
    meta_bytes = json.dumps(meta, sort_keys=True, separators=(",", ":")).encode("utf-8")
    mac_input = salt + nonce + meta_bytes + ciphertext
    tag = hmac.new(mac_key, mac_input, hashlib.sha256).hexdigest()
    return {
        "schema": "laabe.backup.envelope.v1",
        "kdf": "PBKDF2-HMAC-SHA256",
        "iterations": iterations,
        "salt_b64": base64.b64encode(salt).decode("ascii"),
        "nonce_b64": base64.b64encode(nonce).decode("ascii"),
        "metadata": meta,
        "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii"),
        "mac_hex": tag,
    }


def open_backup_envelope(envelope: dict[str, Any], passphrase: str) -> bytes:
    """Verify MAC before decryption (Encrypt-then-MAC) and verify plaintext SHA-256."""
    salt = base64.b64decode(envelope["salt_b64"])
    nonce = base64.b64decode(envelope["nonce_b64"])
    ciphertext = base64.b64decode(envelope["ciphertext_b64"])
    iterations = int(envelope["iterations"])
    meta_bytes = json.dumps(envelope["metadata"], sort_keys=True, separators=(",", ":")).encode("utf-8")
    enc_key, mac_key = derive_subkeys(passphrase, salt, iterations=iterations)
    expected_tag = hmac.new(mac_key, salt + nonce + meta_bytes + ciphertext, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected_tag, str(envelope["mac_hex"])):
        raise ValueError("Backup envelope MAC verification failed (tampered or wrong passphrase).")
    ks = _keystream(enc_key, nonce, len(ciphertext))
    plaintext = bytes(a ^ b for a, b in zip(ciphertext, ks))
    if hashlib.sha256(plaintext).hexdigest() != envelope["metadata"]["plaintext_sha256"]:
        raise ValueError("Decrypted payload SHA-256 mismatch.")
    return plaintext


@dataclass
class BackupPolicyStatus:
    compliant: bool
    score: int
    violations: list[str]


def evaluate_32110_policy(
    *,
    total_copies: int,
    media_types: int,
    offsite_copies: int,
    immutable_or_airgapped_copies: int,
    last_restore_drill_errors: int,
    hours_since_last_backup: float,
    days_since_last_drill: float,
    max_rpo_hours: float = 24.0,
    max_drill_age_days: float = 30.0,
) -> BackupPolicyStatus:
    violations: list[str] = []
    if total_copies < 3:
        violations.append(f"Rule 3 failed: only {total_copies} total copies (need >=3).")
    if media_types < 2:
        violations.append(f"Rule 2 failed: only {media_types} storage media types (need >=2).")
    if offsite_copies < 1:
        violations.append("Rule 1 (offsite) failed: need >=1 offsite copy.")
    if immutable_or_airgapped_copies < 1:
        violations.append("Rule 1 (immutable) failed: need >=1 immutable/Object-Lock copy.")
    if last_restore_drill_errors > 0:
        violations.append(f"Rule 0 failed: restore drill recorded {last_restore_drill_errors} errors.")
    if hours_since_last_backup > max_rpo_hours:
        violations.append(f"RPO breached: {hours_since_last_backup:.1f}h > {max_rpo_hours:.1f}h.")
    if days_since_last_drill > max_drill_age_days:
        violations.append(f"Restore drill stale: {days_since_last_drill:.1f}d > {max_drill_age_days:.1f}d.")
    score = max(0, 100 - len(violations) * 16)
    return BackupPolicyStatus(compliant=len(violations) == 0, score=score, violations=violations)


class ForensicAuditChain:
    """Append-only HMAC-SHA256 chained incident timeline."""

    def __init__(self, hmac_key: str) -> None:
        self._key = hmac_key.encode("utf-8")
        self.entries: list[dict[str, Any]] = []

    def append(self, *, timestamp_utc: str, actor: str, action: str, severity: str, detail: dict[str, Any]) -> dict[str, Any]:
        prev_hash = self.entries[-1]["chain_hash"] if self.entries else "0" * 64
        record = {
            "seq": len(self.entries) + 1,
            "timestamp_utc": timestamp_utc,
            "actor": actor,
            "action": action,
            "severity": severity,
            "detail": detail,
            "prev_hash": prev_hash,
        }
        canonical = json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")
        record["chain_hash"] = hmac.new(self._key, canonical, hashlib.sha256).hexdigest()
        self.entries.append(record)
        return record

    def verify(self) -> tuple[bool, str]:
        prev = "0" * 64
        for idx, rec in enumerate(self.entries, 1):
            if rec.get("seq") != idx:
                return False, f"Sequence break at entry {idx}."
            if rec.get("prev_hash") != prev:
                return False, f"Previous hash mismatch at seq {idx}."
            stored = rec.get("chain_hash", "")
            check_obj = {k: v for k, v in rec.items() if k != "chain_hash"}
            canonical = json.dumps(check_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
            expected = hmac.new(self._key, canonical, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expected, str(stored)):
                return False, f"HMAC signature invalid at seq {idx}."
            prev = stored
        return True, f"VERIFIED ({len(self.entries)} entries)"


def build_containment_plan(alerts: list[dict[str, Any]]) -> dict[str, Any]:
    """Generate deterministic VPS/Docker incident containment actions from structured alerts."""
    blocked_ips: set[str] = set()
    pause_containers: set[str] = set()
    rotate_secrets: set[str] = set()
    ufw_commands: list[str] = []
    docker_commands: list[str] = []

    for al in alerts:
        kind = str(al.get("type", "")).lower()
        ip = str(al.get("source_ip", "")).strip()
        container = str(al.get("container", "")).strip()
        if kind in {"ssh_bruteforce", "webhook_flood", "ssrf_probe"} and ip:
            if ip not in blocked_ips:
                blocked_ips.add(ip)
                ufw_commands.append(f"ufw insert 1 deny from {ip} to any")
        if kind in {"container_escape", "crypto_miner", "unexpected_shell"} and container:
            if container not in pause_containers:
                pause_containers.add(container)
                docker_commands.append(f"docker network disconnect bridge {container}")
                docker_commands.append(f"docker pause {container}")
            rotate_secrets.update({"N8N_ENCRYPTION_KEY", "POSTGRES_PASSWORD", "SSH_HOST_KEYS"})
        if kind == "secret_leak":
            rotate_secrets.add(str(al.get("secret_name", "ALL_API_KEYS")))

    return {
        "alerts_processed": len(alerts),
        "blocked_ips": sorted(blocked_ips),
        "paused_containers": sorted(pause_containers),
        "secrets_to_rotate": sorted(rotate_secrets),
        "ufw_commands": ufw_commands,
        "docker_commands": docker_commands,
        "escalation_required": bool(pause_containers or rotate_secrets),
    }
