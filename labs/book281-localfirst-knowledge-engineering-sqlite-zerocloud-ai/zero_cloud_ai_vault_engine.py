#!/usr/bin/env python3
"""
Book281 Companion Lab -- Module 3: Zero-Cloud Local AI RAM/KV Budgeter, Clipper Quarantine, Backup & TCO Engine.
Zero third-party dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

import hashlib
import hmac
import re
from dataclasses import dataclass
from typing import Any

_INVIS_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
_CLIPPER_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("ignore_instructions", re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions", re.I)),
    ("hidden_system_tag", re.compile(r"<\s*(system|important|assistant|prompt)\b", re.I)),
    ("exfil_command", re.compile(r"(send|post|upload|exfiltrate)\s+.*(vault|notes|ssh|key|password)", re.I)),
    ("inline_script", re.compile(r"<\s*script\b|javascript:", re.I)),
)
_VAULT_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("api_key", re.compile(r"\b(?:sk-(?:proj-|ant-)?[A-Za-z0-9_\-]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b")),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
)


@dataclass(frozen=True)
class LocalModelProfile:
    name: str
    params_b: float
    quant_bits: float
    kv_mb_per_1k_ctx: float


QUANT_BPP = {"Q4_K_M": 4.8, "Q5_K_M": 5.7, "Q6_K": 6.6, "Q8_0": 8.5, "FP16": 16.0}


def plan_local_llm_memory_budget(
    *,
    machine_ram_gb: float,
    params_b: float,
    quant: str = "Q4_K_M",
    context_tokens: int = 8192,
    os_reserve_gb: float = 4.5,
) -> dict[str, Any]:
    """Compute exact weights + KV-cache + runtime overhead RAM footprint to prevent laptop swap thrashing."""
    if machine_ram_gb <= 0 or params_b <= 0 or context_tokens <= 0:
        raise ValueError("RAM, params_b, and context_tokens must be positive")
    if quant not in QUANT_BPP:
        raise ValueError(f"Unsupported quantization: {quant}")
    bits = QUANT_BPP[quant]
    weights_gb = (params_b * 1e9 * (bits / 8.0)) / (1024 ** 3)
    # Approximate KV cache (FP16 GQA scaled with model size): ~0.08 GB per 1K ctx for 7-8B, scaled linearly
    kv_gb = (context_tokens / 1024.0) * (0.011 * params_b)
    runtime_overhead_gb = 0.65
    total_model_gb = weights_gb + kv_gb + runtime_overhead_gb
    available_gb = max(0.0, machine_ram_gb - os_reserve_gb)
    headroom_gb = available_gb - total_model_gb
    safe = headroom_gb >= 1.0
    return {
        "quant": quant,
        "weights_gb": round(weights_gb, 3),
        "kv_cache_gb": round(kv_gb, 3),
        "total_model_gb": round(total_model_gb, 3),
        "available_gb": round(available_gb, 3),
        "headroom_gb": round(headroom_gb, 3),
        "oom_safe": safe,
    }


def quarantine_web_clip(raw_clip: str, source_url: str) -> dict[str, Any]:
    """Sanitize untrusted web-clipped articles and wrap them in a non-executable XML data envelope."""
    invis_removed = len(_INVIS_RE.findall(raw_clip))
    clean = _INVIS_RE.sub("", raw_clip)
    flags: list[str] = []
    if invis_removed > 0:
        flags.append("invisible_unicode")
    for label, pat in _CLIPPER_INJECTION_PATTERNS:
        if pat.search(clean):
            flags.append(label)
            clean = pat.sub("[QUARANTINED_DIRECTIVE]", clean)
    nonce = hashlib.sha256(f"{source_url}:{len(raw_clip)}".encode("utf-8")).hexdigest()[:12]
    envelope = (
        f'<untrusted_web_clip nonce="{nonce}" source="{source_url}" trust="low">\n'
        f"{clean}\n"
        f"</untrusted_web_clip>"
    )
    return {
        "quarantined": bool(flags),
        "flags": flags,
        "invisible_removed": invis_removed,
        "envelope": envelope,
        "nonce": nonce,
    }


def scan_note_for_secrets(markdown_text: str) -> dict[str, Any]:
    """Detect accidental plaintext credentials or SSNs in local Markdown notes before indexing or sharing."""
    hits: dict[str, int] = {}
    for label, pat in _VAULT_SECRET_PATTERNS:
        found = pat.findall(markdown_text)
        if found:
            hits[label] = len(found)
    return {"clean": not hits, "secret_counts": hits}


def create_backup_snapshot_mac(payload_bytes: bytes, master_key: str) -> dict[str, str]:
    """Create SHA-256 content hash and HMAC-SHA256 authentication tag for offline 3-2-1 backup verification."""
    sha = hashlib.sha256(payload_bytes).hexdigest()
    tag = hmac.new(master_key.encode("utf-8"), payload_bytes, hashlib.sha256).hexdigest()
    return {"sha256": sha, "hmac_sha256": tag}


def verify_backup_snapshot_mac(payload_bytes: bytes, expected_tag: str, master_key: str) -> bool:
    """Constant-time verification of offline encrypted vault snapshot integrity."""
    actual = hmac.new(master_key.encode("utf-8"), payload_bytes, hashlib.sha256).hexdigest()
    return hmac.compare_digest(actual, expected_tag)


def evaluate_321_backup_readiness(
    *,
    total_copies: int,
    distinct_media_types: int,
    offline_encrypted_copies: int,
    days_since_restore_drill: int,
) -> dict[str, Any]:
    """Verify strict 3-2-1 backup resilience and <= 90-day restore drill freshness."""
    checks = {
        "three_copies": total_copies >= 3,
        "two_media_types": distinct_media_types >= 2,
        "one_offline_encrypted": offline_encrypted_copies >= 1,
        "fresh_restore_drill": 0 <= days_since_restore_drill <= 90,
    }
    return {"compliant": all(checks.values()), "checks": checks}


def compare_zero_cloud_tco(
    *,
    cloud_note_saas_monthly_usd: float,
    cloud_ai_sub_monthly_usd: float,
    years: int = 3,
    one_time_ssd_backup_usd: float = 120.0,
) -> dict[str, Any]:
    """Calculate multi-year dollar savings of a sovereign local-first Markdown + SQLite + Local AI stack."""
    if years <= 0:
        raise ValueError("years must be positive")
    cloud_total = (cloud_note_saas_monthly_usd + cloud_ai_sub_monthly_usd) * 12 * years
    local_total = one_time_ssd_backup_usd
    savings = max(0.0, cloud_total - local_total)
    return {
        "years": years,
        "cloud_total_usd": round(cloud_total, 2),
        "local_total_usd": round(local_total, 2),
        "net_savings_usd": round(savings, 2),
        "savings_pct": round((savings / cloud_total * 100.0) if cloud_total > 0 else 0.0, 2),
    }
