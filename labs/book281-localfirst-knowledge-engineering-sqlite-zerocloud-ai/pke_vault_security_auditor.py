#!/usr/bin/env python3
"""
Book281 Companion Lab -- Module 1: Local-First Personal Knowledge Vault & Zero-Cloud AI Static Auditor.
18 deterministic audit rules (PKE001-PKE018), JSON readiness scorecards, and OASIS SARIF 2.1.0 export.
Zero third-party dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass
from typing import Any

TOOL_NAME = "laabe-pke-localfirst-vault-auditor"
TOOL_VERSION = "2.15.0"

RULE_CATALOG: dict[str, dict[str, str]] = {
    "PKE001": {
        "title": "SQLite Knowledge Store Missing WAL Journal Mode or Safe Synchronous Setting",
        "severity": "HIGH",
        "cwe": "CWE-662",
        "remediation": "Configure PRAGMA journal_mode=WAL and PRAGMA synchronous=NORMAL (or FULL) to prevent reader blocking and partial-write corruption.",
    },
    "PKE002": {
        "title": "SQLite Missing foreign_keys=ON or busy_timeout Guard",
        "severity": "MEDIUM",
        "cwe": "CWE-703",
        "remediation": "Enable PRAGMA foreign_keys=ON and PRAGMA busy_timeout>=3000 on every connection to preserve backlink graph integrity.",
    },
    "PKE003": {
        "title": "Unencrypted Private Note Vault (Missing At-Rest Encryption Policy)",
        "severity": "CRITICAL",
        "cwe": "CWE-311",
        "remediation": "Enable vault_at_rest_encryption: true (age/SQLCipher/FileVault/LUKS) for private journals, health, and financial notes.",
    },
    "PKE004": {
        "title": "Cloud Telemetry or External AI API Egress Enabled in Zero-Cloud Profile",
        "severity": "CRITICAL",
        "cwe": "CWE-359",
        "remediation": "Set zero_cloud_egress_block: true and telemetry_enabled: false; prohibit external cloud LLM endpoints in local-first mode.",
    },
    "PKE005": {
        "title": "Local LLM Inference Server Bound to 0.0.0.0 Instead of 127.0.0.1",
        "severity": "CRITICAL",
        "cwe": "CWE-668",
        "remediation": "Bind Ollama/llama.cpp strictly to 127.0.0.1 or ::1 loopback so untrusted LAN devices cannot query your local model.",
    },
    "PKE006": {
        "title": "Missing SQLite FTS5 Full-Text Index or Trigger Synchronization",
        "severity": "MEDIUM",
        "cwe": "CWE-407",
        "remediation": "Enable sqlite_fts5_enabled: true with INSERT/UPDATE/DELETE triggers so note search stays sub-5ms offline.",
    },
    "PKE007": {
        "title": "Missing Content-Hash (SHA-256) Incremental Indexing Watermark",
        "severity": "MEDIUM",
        "cwe": "CWE-400",
        "remediation": "Enable incremental_sha256_index: true to avoid full-vault re-embedding storms on every file save.",
    },
    "PKE008": {
        "title": "Plaintext Secrets, API Keys, or Private Keys Stored Inside Markdown Notes",
        "severity": "CRITICAL",
        "cwe": "CWE-798",
        "remediation": "Move secrets into a dedicated password manager and enable secret_scanner_pre_index: true before indexing notes.",
    },
    "PKE009": {
        "title": "Missing Deterministic YAML Frontmatter Schema Enforcement",
        "severity": "LOW",
        "cwe": "CWE-20",
        "remediation": "Set frontmatter_schema_strict: true requiring stable id, created, updated, tags, and visibility fields.",
    },
    "PKE010": {
        "title": "Excessive Dangling Wikilink Ratio Degrading Knowledge Graph Integrity",
        "severity": "LOW",
        "cwe": "CWE-1164",
        "remediation": "Keep max_broken_link_pct <= 5.0 and run automated backlink integrity checks on weekly vault maintenance.",
    },
    "PKE011": {
        "title": "Missing Verified 3-2-1 Offline Encrypted Backup Restore Drill",
        "severity": "HIGH",
        "cwe": "CWE-693",
        "remediation": "Maintain 3 copies across 2 media with 1 offline encrypted copy and verify backup_restore_verified: true quarterly.",
    },
    "PKE012": {
        "title": "Unbounded Local LLM Context Window / Missing RAM & KV-Cache Guard",
        "severity": "HIGH",
        "cwe": "CWE-770",
        "remediation": "Cap local_context_tokens <= 32768 (or sized to machine RAM) with kv_cache_budget_guard: true to avoid swap thrashing and OOM.",
    },
    "PKE013": {
        "title": "Missing Untrusted Web-Clipper Prompt-Injection Quarantine Tag",
        "severity": "HIGH",
        "cwe": "CWE-74",
        "remediation": "Enable web_clipper_quarantine: true so clipped web pages are sanitized and fenced before local AI synthesis.",
    },
    "PKE014": {
        "title": "Unsafe Markdown Plugin Arbitrary Shell / JavaScript Execution Enabled",
        "severity": "CRITICAL",
        "cwe": "CWE-94",
        "remediation": "Set allow_plugin_shell_exec: false and markdown_inline_js: false to block malicious note or community-plugin RCE.",
    },
    "PKE015": {
        "title": "Missing Conflict-Safe Sync Strategy (Silent Note Clobber Risk)",
        "severity": "HIGH",
        "cwe": "CWE-362",
        "remediation": "Configure sync_conflict_mode to conflict_copy or crdt_vector_clock instead of silent_overwrite.",
    },
    "PKE016": {
        "title": "Unpinned Local Embedding Model or Vector Dimension Drift",
        "severity": "MEDIUM",
        "cwe": "CWE-829",
        "remediation": "Pin embedding_model_id and embedding_dims explicitly in SQLite metadata to prevent silent cosine similarity corruption.",
    },
    "PKE017": {
        "title": "Missing Private-Vault Isolation Filter on Local RAG & Exports",
        "severity": "HIGH",
        "cwe": "CWE-200",
        "remediation": "Enforce private_folder_isolation: true so visibility: private notes never leak into shared exports or public RAG indexes.",
    },
    "PKE018": {
        "title": "Missing SQLite Integrity Check & Append-Only AI Edit Audit Log",
        "severity": "MEDIUM",
        "cwe": "CWE-778",
        "remediation": "Enable periodic_integrity_check: true and ai_edit_audit_log: true so automated local LLM rewrites are always reversible.",
    },
}

SEVERITY_WEIGHTS = {"CRITICAL": 22, "HIGH": 12, "MEDIUM": 6, "LOW": 2}
SARIF_LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}

_SECRET_PATTERNS = (
    re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_\-]{16,}\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
)
_CLOUD_AI_EGRESS_RE = re.compile(r"https?://(?:api\.openai\.com|api\.anthropic\.com|generativelanguage\.googleapis\.com|api\.mistral\.ai)", re.I)


@dataclass(frozen=True)
class AuditFinding:
    rule_id: str
    severity: str
    title: str
    cwe: str
    source: str
    line: int
    evidence: str
    remediation: str


def _find_line(text: str, needle: str) -> int:
    if not needle:
        return 1
    low = needle.lower()
    for idx, ln in enumerate(text.splitlines(), 1):
        if low in ln.lower():
            return idx
    return 1


def _add(findings: list[AuditFinding], rule_id: str, source: str, line: int, evidence: str) -> None:
    meta = RULE_CATALOG[rule_id]
    findings.append(
        AuditFinding(
            rule_id=rule_id,
            severity=meta["severity"],
            title=meta["title"],
            cwe=meta["cwe"],
            source=source,
            line=max(1, line),
            evidence=evidence[:180],
            remediation=meta["remediation"],
        )
    )


def audit_pke_vault_config(config_text: str, source_name: str = "vault_policy.yaml") -> list[AuditFinding]:
    """Audit a local-first knowledge vault configuration across all 18 rules (PKE001-PKE018)."""
    findings: list[AuditFinding] = []
    low = config_text.lower()

    # PKE001: SQLite WAL + safe synchronous
    wal_ok = bool(re.search(r"journal_mode\s*[:=]\s*['\"]?wal\b", low))
    sync_bad = bool(re.search(r"synchronous\s*[:=]\s*['\"]?(off|0)\b", low))
    if not wal_ok or sync_bad:
        _add(findings, "PKE001", source_name, _find_line(config_text, "journal_mode"), "SQLite journal_mode != WAL or synchronous=OFF")

    # PKE002: foreign_keys=ON and busy_timeout>=3000
    fk_ok = bool(re.search(r"foreign_keys\s*[:=]\s*['\"]?(on|true|1)\b", low))
    m_bt = re.search(r"busy_timeout(?:_ms)?\s*[:=]\s*(\d+)", low)
    if not fk_ok or not m_bt or int(m_bt.group(1)) < 3000:
        _add(findings, "PKE002", source_name, _find_line(config_text, "foreign_keys"), "Missing foreign_keys=ON or busy_timeout >= 3000ms")

    # PKE003: At-rest encryption
    if re.search(r"vault_at_rest_encryption\s*[:=]\s*false", low) or "vault_at_rest_encryption" not in low:
        _add(findings, "PKE003", source_name, _find_line(config_text, "vault_at_rest_encryption"), "vault_at_rest_encryption disabled or missing")

    # PKE004: Zero-cloud egress / telemetry block
    cloud_url = _CLOUD_AI_EGRESS_RE.search(config_text)
    if (
        cloud_url
        or re.search(r"telemetry_enabled\s*[:=]\s*true", low)
        or re.search(r"zero_cloud_egress_block\s*[:=]\s*false", low)
        or "zero_cloud_egress_block" not in low
    ):
        ev = f"External cloud AI endpoint detected: {cloud_url.group(0)}" if cloud_url else "Cloud telemetry enabled or zero_cloud_egress_block missing"
        _add(findings, "PKE004", source_name, _find_line(config_text, "zero_cloud_egress_block"), ev)

    # PKE005: Local LLM loopback binding
    if re.search(r"llm_bind_host\s*[:=]\s*['\"]?(?:0\.0\.0\.0|\*|::)(?:['\"]|\s|$)", low) or not re.search(
        r"llm_bind_host\s*[:=]\s*['\"]?(?:127\.0\.0\.1|localhost|::1)(?:['\"]|\s|$)", low
    ):
        _add(findings, "PKE005", source_name, _find_line(config_text, "llm_bind_host"), "Local LLM host not strictly bound to 127.0.0.1/localhost")

    # PKE006: SQLite FTS5 enabled
    if re.search(r"sqlite_fts5_enabled\s*[:=]\s*false", low) or "sqlite_fts5_enabled" not in low:
        _add(findings, "PKE006", source_name, _find_line(config_text, "sqlite_fts5_enabled"), "SQLite FTS5 full-text index disabled or missing")

    # PKE007: Content-hash incremental indexing
    if re.search(r"incremental_sha256_index\s*[:=]\s*false", low) or "incremental_sha256_index" not in low:
        _add(findings, "PKE007", source_name, _find_line(config_text, "incremental_sha256_index"), "SHA-256 incremental indexing disabled or missing")

    # PKE008: Plaintext secrets in vault config/notes
    for sp in _SECRET_PATTERNS:
        m_sec = sp.search(config_text)
        if m_sec:
            _add(findings, "PKE008", source_name, _find_line(config_text, m_sec.group(0)), "Plaintext secret or private key material found")
            break
    else:
        if re.search(r"secret_scanner_pre_index\s*[:=]\s*false", low):
            _add(findings, "PKE008", source_name, _find_line(config_text, "secret_scanner_pre_index"), "Pre-index secret scanner explicitly disabled")

    # PKE009: Frontmatter schema enforcement
    if re.search(r"frontmatter_schema_strict\s*[:=]\s*false", low) or "frontmatter_schema_strict" not in low:
        _add(findings, "PKE009", source_name, _find_line(config_text, "frontmatter_schema_strict"), "Strict YAML frontmatter schema not enabled")

    # PKE010: Broken link threshold
    m_brk = re.search(r"max_broken_link_pct\s*[:=]\s*([0-9]+(?:\.[0-9]+)?)", low)
    if not m_brk or float(m_brk.group(1)) > 5.0:
        _add(findings, "PKE010", source_name, _find_line(config_text, "max_broken_link_pct"), "max_broken_link_pct unset or > 5.0%")

    # PKE011: 3-2-1 backup verified
    if re.search(r"backup_restore_verified\s*[:=]\s*false", low) or "backup_restore_verified" not in low:
        _add(findings, "PKE011", source_name, _find_line(config_text, "backup_restore_verified"), "3-2-1 offline encrypted backup restore not verified")

    # PKE012: Local context window & KV-cache RAM guard
    m_ctx = re.search(r"local_context_tokens\s*[:=]\s*(\d+)", low)
    kv_off = bool(re.search(r"kv_cache_budget_guard\s*[:=]\s*false", low)) or "kv_cache_budget_guard" not in low
    if kv_off or not m_ctx or int(m_ctx.group(1)) == 0 or int(m_ctx.group(1)) > 32768:
        _add(findings, "PKE012", source_name, _find_line(config_text, "local_context_tokens"), "Local context window unbounded or KV-cache RAM guard disabled")

    # PKE013: Web-clipper injection quarantine
    if re.search(r"web_clipper_quarantine\s*[:=]\s*false", low) or "web_clipper_quarantine" not in low:
        _add(findings, "PKE013", source_name, _find_line(config_text, "web_clipper_quarantine"), "Web-clipper untrusted text quarantine disabled")

    # PKE014: Plugin shell / inline JS RCE guard
    if re.search(r"allow_plugin_shell_exec\s*[:=]\s*true", low) or re.search(r"markdown_inline_js\s*[:=]\s*true", low):
        _add(findings, "PKE014", source_name, _find_line(config_text, "allow_plugin_shell_exec"), "Arbitrary plugin shell execution or inline JS enabled")

    # PKE015: Conflict-safe sync strategy
    sync_ok = bool(re.search(r"sync_conflict_mode\s*[:=]\s*['\"]?(conflict_copy|crdt_vector_clock|append_only)\b", low))
    if not sync_ok or re.search(r"sync_conflict_mode\s*[:=]\s*['\"]?silent_overwrite\b", low):
        _add(findings, "PKE015", source_name, _find_line(config_text, "sync_conflict_mode"), "Sync conflict mode allows silent overwrite or is unset")

    # PKE016: Pinned local embedding model & dimensions
    has_model = bool(re.search(r"embedding_model_id\s*[:=]\s*['\"]?[a-z0-9._/\-]{4,}", low))
    m_dims = re.search(r"embedding_dims\s*[:=]\s*(\d+)", low)
    if not has_model or not m_dims or int(m_dims.group(1)) not in (256, 384, 512, 768, 1024, 1536):
        _add(findings, "PKE016", source_name, _find_line(config_text, "embedding_model_id"), "Unpinned embedding_model_id or invalid embedding_dims")

    # PKE017: Private folder isolation
    if re.search(r"private_folder_isolation\s*[:=]\s*false", low) or "private_folder_isolation" not in low:
        _add(findings, "PKE017", source_name, _find_line(config_text, "private_folder_isolation"), "Private-vault isolation filter disabled or missing")

    # PKE018: Integrity check & AI edit audit log
    if (
        re.search(r"periodic_integrity_check\s*[:=]\s*false", low)
        or re.search(r"ai_edit_audit_log\s*[:=]\s*false", low)
        or "periodic_integrity_check" not in low
        or "ai_edit_audit_log" not in low
    ):
        _add(findings, "PKE018", source_name, _find_line(config_text, "ai_edit_audit_log"), "SQLite integrity_check or AI edit audit log missing")

    return findings


def compute_readiness_score(findings: list[AuditFinding]) -> dict[str, Any]:
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    penalty = 0
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
        penalty += SEVERITY_WEIGHTS.get(f.severity, 2)
    score = max(0, 100 - penalty)
    grade = "A" if score >= 90 else ("B" if score >= 75 else ("C" if score >= 60 else ("D" if score >= 40 else "F")))
    return {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "score": score,
        "grade": grade,
        "total_findings": len(findings),
        "severity_counts": counts,
        "release_blocked": counts["CRITICAL"] > 0 or counts["HIGH"] > 0,
        "findings": [asdict(f) for f in findings],
    }


def export_sarif(findings: list[AuditFinding]) -> dict[str, Any]:
    """Export findings in OASIS SARIF 2.1.0 format."""
    rules_payload = [
        {
            "id": rid,
            "name": RULE_CATALOG[rid]["title"],
            "shortDescription": {"text": RULE_CATALOG[rid]["title"]},
            "help": {"text": RULE_CATALOG[rid]["remediation"]},
            "properties": {"severity": RULE_CATALOG[rid]["severity"], "cwe": RULE_CATALOG[rid]["cwe"]},
        }
        for rid in sorted(RULE_CATALOG.keys())
    ]
    results_payload = [
        {
            "ruleId": f.rule_id,
            "level": SARIF_LEVEL.get(f.severity, "warning"),
            "message": {"text": f"{f.title}: {f.evidence}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.source},
                        "region": {"startLine": f.line},
                    }
                }
            ],
        }
        for f in findings
    ]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "informationUri": "https://laabe-studio.pages.dev/",
                        "rules": rules_payload,
                    }
                },
                "results": results_payload,
            }
        ],
    }


if __name__ == "__main__":
    print(json.dumps(compute_readiness_score(audit_pke_vault_config("journal_mode: delete\n")), indent=2))
