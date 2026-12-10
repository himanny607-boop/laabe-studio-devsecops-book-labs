#!/usr/bin/env python3
"""
Book150 Zero-Dependency Vault, KMS & Secrets Security Auditor (150th Edition)
Aligned with LS-76 & tool_141 — Zero-Trust Secrets & Cryptographic Identity Foundations.

Pure Python 3.11+ standard library only. No third-party packages.
Run with: PYTHONDONTWRITEBYTECODE=1 python3 -B vault_secrets_auditor.py <path> [--json]
"""

from __future__ import annotations

import argparse
import base64
import dataclasses
import json
import math
import pathlib
import re
import sys
from typing import Any


SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}

RULE_CATALOG: dict[str, dict[str, Any]] = {
    "VAULT-001": {
        "title": "Global or Root Wildcard Path in Vault HCL Policy",
        "severity": "CRITICAL",
        "cwe": "CWE-732",
        "security_severity": "9.6",
        "remediation": "Replace wildcard root/mount paths ('*', '/*', 'secret/*', 'sys/*') with narrow, workload-scoped paths.",
    },
    "VAULT-002": {
        "title": "Root-Equivalent 'sudo' Capability Granted in Vault Policy",
        "severity": "CRITICAL",
        "cwe": "CWE-269",
        "security_severity": "9.5",
        "remediation": "Remove 'sudo' from application and operator policies; reserve 'sudo' exclusively for break-glass root recovery workflows.",
    },
    "VAULT-003": {
        "title": "Broad Mutating Capabilities Paired with Wildcard Path Segment",
        "severity": "HIGH",
        "cwe": "CWE-272",
        "security_severity": "8.2",
        "remediation": "Scope create/update/delete/patch capabilities to exact leaf paths or restrict to read-only access.",
    },
    "VAULT-004": {
        "title": "Over-Privileged Access to Sensitive Vault System or Identity Mounts",
        "severity": "HIGH",
        "cwe": "CWE-284",
        "security_severity": "8.6",
        "remediation": "Deny workload access to sys/policies, sys/mounts, sys/auth, sys/raw, and identity/entity administrative endpoints.",
    },
    "VAULT-005": {
        "title": "Missing Parameter Guardrails on High-Risk Write Policy",
        "severity": "MEDIUM",
        "cwe": "CWE-266",
        "security_severity": "6.4",
        "remediation": "Add explicit allowed_parameters or denied_parameters constraints on auth/token/create and pki/roles write paths.",
    },
    "VAULT-006": {
        "title": "Excessive Dynamic Secret or Token Lease TTL (>24h max_ttl or >12h ttl)",
        "severity": "HIGH",
        "cwe": "CWE-613",
        "security_severity": "7.8",
        "remediation": "Enforce short-lived leases: default ttl <= 12h (43200s) and max_ttl <= 24h (86400s); avoid long periodic tokens.",
    },
    "VAULT-007": {
        "title": "Permissive Vault PKI Role Configuration or Excessive Certificate TTL",
        "severity": "HIGH",
        "cwe": "CWE-295",
        "security_severity": "8.1",
        "remediation": "Cap PKI role max_ttl <= 720h (30d), disable allow_any_name and allow_wildcard_certificates, and set enforce_hostnames = true.",
    },
    "VAULT-008": {
        "title": "Insecure Vault Server Listener, TLS Downgrade, or Unprotected Swap",
        "severity": "CRITICAL",
        "cwe": "CWE-319",
        "security_severity": "9.3",
        "remediation": "Set tls_disable = false, tls_min_version = 'tls12' or 'tls13', disable_mlock = false, and avoid exposing UI on 0.0.0.0.",
    },
    "VAULT-009": {
        "title": "Hardcoded AWS Access Key or Secret Access Key Detected",
        "severity": "CRITICAL",
        "cwe": "CWE-798",
        "security_severity": "9.8",
        "remediation": "Revoke the exposed AWS key immediately and migrate to Vault AWS dynamic STS credentials or IRSA/Workload Identity.",
    },
    "VAULT-010": {
        "title": "Hardcoded GitHub Personal or App Access Token Detected",
        "severity": "CRITICAL",
        "cwe": "CWE-798",
        "security_severity": "9.4",
        "remediation": "Revoke the GitHub token and use short-lived OIDC federation or Vault-brokered GitHub App installation tokens.",
    },
    "VAULT-011": {
        "title": "Hardcoded HashiCorp Vault Token Detected",
        "severity": "CRITICAL",
        "cwe": "CWE-798",
        "security_severity": "9.7",
        "remediation": "Revoke the static Vault token and authenticate workloads via Kubernetes Auth, SPIFFE JWT, or AppRole with response wrapping.",
    },
    "VAULT-012": {
        "title": "Embedded PEM Private Key Material Detected in Repository",
        "severity": "CRITICAL",
        "cwe": "CWE-321",
        "security_severity": "9.6",
        "remediation": "Remove private keys from source control immediately, rotate the keypair, and issue ephemeral certificates via Vault PKI or SPIRE.",
    },
    "VAULT-013": {
        "title": "Hardcoded JSON Web Token (JWT) Credential Detected",
        "severity": "HIGH",
        "cwe": "CWE-798",
        "security_severity": "8.0",
        "remediation": "Eliminate hardcoded JWTs; mint short-lived tokens dynamically at runtime with audience and expiration validation.",
    },
    "VAULT-014": {
        "title": "High-Entropy Hardcoded Secret Detected via Shannon Entropy Engine",
        "severity": "HIGH",
        "cwe": "CWE-798",
        "security_severity": "8.3",
        "remediation": "Replace high-entropy literals assigned to secret-bearing keys with Vault dynamic lookups or ExternalSecrets references.",
    },
    "VAULT-015": {
        "title": "Plaintext or Inline Encoded Credentials in Kubernetes Secret Manifest",
        "severity": "CRITICAL",
        "cwe": "CWE-312",
        "security_severity": "9.1",
        "remediation": "Do not commit Kubernetes Secret data/stringData to Git; synchronize secrets at runtime via ExternalSecrets Operator or Vault CSI.",
    },
    "VAULT-016": {
        "title": "ExternalSecret Missing Refresh Interval or Exceeding 24h Rotation Window",
        "severity": "HIGH",
        "cwe": "CWE-613",
        "security_severity": "7.5",
        "remediation": "Set spec.refreshInterval between 5m and 24h on all ExternalSecret resources to guarantee automated secret rotation.",
    },
    "VAULT-017": {
        "title": "ExternalSecret / SecretStore Uses Cleartext HTTP or Disables TLS Verification",
        "severity": "HIGH",
        "cwe": "CWE-295",
        "security_severity": "8.5",
        "remediation": "Use https:// endpoints exclusively, configure caProvider/caBundle, and remove insecureSkipVerify: true.",
    },
    "VAULT-018": {
        "title": "ExternalSecret Uses Orphan Creation Policy or Unbounded Wildcard Extraction",
        "severity": "MEDIUM",
        "cwe": "CWE-732",
        "security_severity": "6.2",
        "remediation": "Use creationPolicy: Owner and enumerate explicit secret keys instead of unbounded dataFrom.find regex '.*'.",
    },
    "VAULT-019": {
        "title": "Weak KMS Envelope Encryption Ordering or Stale Key Auto-Rotation (>90d)",
        "severity": "HIGH",
        "cwe": "CWE-311",
        "security_severity": "8.4",
        "remediation": "Place kms/v2 provider first in Kubernetes EncryptionConfiguration (never identity first) and set KMS auto_rotate_period <= 90d.",
    },
    "VAULT-020": {
        "title": "Vault Audit Device Misconfigured or Logging Raw Unhashed Secrets",
        "severity": "MEDIUM",
        "cwe": "CWE-532",
        "security_severity": "6.8",
        "remediation": "Enable at least one Vault audit sink and enforce log_raw = false so sensitive fields remain HMAC-SHA256 hashed.",
    },
}


@dataclasses.dataclass(frozen=True)
class VaultFinding:
    rule_id: str
    severity: str
    title: str
    file_path: str
    line: int
    message: str
    remediation: str
    cwe: str = ""
    evidence: str = ""

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


def shannon_entropy(value: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not value:
        return 0.0
    freq: dict[str, int] = {}
    for ch in value:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(value)
    entropy = 0.0
    for count in freq.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


def parse_duration_seconds(raw: str | int | float) -> int | None:
    """Parse Vault/Go/K8s duration strings (e.g., '24h', '720h', '30m', '15d', '86400s', '3600') into seconds."""
    if isinstance(raw, (int, float)):
        return int(raw)
    text = str(raw).strip().strip('"').strip("'")
    if not text:
        return None
    if re.fullmatch(r"\d+", text):
        return int(text)
    total = 0
    matched = False
    for num_str, unit in re.findall(r"(\d+)\s*(ns|us|ms|s|m|h|d|w|y)", text.lower()):
        matched = True
        n = int(num_str)
        if unit == "s":
            total += n
        elif unit == "m":
            total += n * 60
        elif unit == "h":
            total += n * 3600
        elif unit == "d":
            total += n * 86400
        elif unit == "w":
            total += n * 604800
        elif unit == "y":
            total += n * 31536000
        else:
            total += 0
    return total if matched else None


def _make_finding(
    rule_id: str,
    file_path: str,
    line: int,
    message: str,
    evidence: str = "",
) -> VaultFinding:
    meta = RULE_CATALOG[rule_id]
    return VaultFinding(
        rule_id=rule_id,
        severity=meta["severity"],
        title=meta["title"],
        file_path=file_path,
        line=max(1, line),
        message=message,
        remediation=meta["remediation"],
        cwe=meta["cwe"],
        evidence=evidence[:160],
    )


def _strip_comments_preserve_lines(text: str) -> list[str]:
    """Return lines with simple # or // comments stripped (outside double quotes)."""
    result: list[str] = []
    for line in text.splitlines():
        out_chars: list[str] = []
        in_double = False
        in_single = False
        i = 0
        while i < len(line):
            ch = line[i]
            if ch == '"' and not in_single and (i == 0 or line[i - 1] != "\\"):
                in_double = not in_double
                out_chars.append(ch)
            elif ch == "'" and not in_double and (i == 0 or line[i - 1] != "\\"):
                in_single = not in_single
                out_chars.append(ch)
            elif not in_double and not in_single:
                if ch == "#":
                    break
                if ch == "/" and i + 1 < len(line) and line[i + 1] == "/":
                    break
                out_chars.append(ch)
            else:
                out_chars.append(ch)
            i += 1
        result.append("".join(out_chars))
    return result


def _extract_hcl_path_blocks(content: str) -> list[dict[str, Any]]:
    """Lightweight deterministic parser for Vault HCL `path "..." { ... }` blocks."""
    lines = _strip_comments_preserve_lines(content)
    blocks: list[dict[str, Any]] = []
    i = 0
    path_header_re = re.compile(r'^\s*path\s+"([^"]+)"\s*\{')
    while i < len(lines):
        m = path_header_re.search(lines[i])
        if not m:
            i += 1
            continue
        path_val = m.group(1)
        start_line = i + 1
        depth = lines[i].count("{") - lines[i].count("}")
        body_lines = [lines[i][m.end():]]
        j = i + 1
        while j < len(lines) and depth > 0:
            depth += lines[j].count("{") - lines[j].count("}")
            body_lines.append(lines[j])
            j += 1
        body = "\n".join(body_lines)
        caps_match = re.search(r"capabilities\s*=\s*\[([^\]]*)\]", body, re.DOTALL)
        capabilities: list[str] = []
        if caps_match:
            capabilities = [c.strip().lower() for c in re.findall(r'"([^"]+)"', caps_match.group(1))]
        has_param_guard = bool(
            re.search(r"\b(allowed_parameters|denied_parameters|required_parameters)\b", body)
        )
        blocks.append(
            {
                "path": path_val,
                "line": start_line,
                "capabilities": capabilities,
                "has_param_guard": has_param_guard,
                "body": body,
            }
        )
        i = max(i + 1, j)
    return blocks


def audit_vault_hcl_policy(content: str, file_path: str = "<memory>.hcl") -> list[VaultFinding]:
    """Audit HashiCorp Vault HCL policy files for least-privilege violations (VAULT-001..005)."""
    findings: list[VaultFinding] = []
    blocks = _extract_hcl_path_blocks(content)
    root_wildcards = {"*", "/*", "secret/*", "secret/data/*", "auth/*", "sys/*", "kv/*", "kv/data/*"}
    sensitive_prefixes = (
        "sys/policies",
        "sys/policy",
        "sys/mounts",
        "sys/auth",
        "sys/raw",
        "sys/audit",
        "sys/seal",
        "identity/entity",
        "identity/group",
        "auth/token/roles",
    )
    high_risk_write_prefixes = ("auth/token/create", "pki/roles", "pki_int/roles", "database/roles")
    mutating_caps = {"create", "update", "delete", "patch", "root", "*"}

    for blk in blocks:
        path = blk["path"].strip()
        line = blk["line"]
        caps = set(blk["capabilities"])
        if caps == {"deny"}:
            continue

        # VAULT-001: global or root-level wildcard path
        if path in root_wildcards or path.endswith("/**") or path == "+":
            findings.append(
                _make_finding(
                    "VAULT-001",
                    file_path,
                    line,
                    f"Vault policy grants access to overly broad wildcard path '{path}' with capabilities {sorted(caps)}.",
                    evidence=f'path "{path}" capabilities={sorted(caps)}',
                )
            )

        # VAULT-002: sudo capability
        if "sudo" in caps or "root" in caps:
            findings.append(
                _make_finding(
                    "VAULT-002",
                    file_path,
                    line,
                    f"Vault policy path '{path}' grants root-equivalent capability ({sorted(caps & {'sudo', 'root'})}).",
                    evidence=f'path "{path}" capabilities={sorted(caps)}',
                )
            )

        # VAULT-003: mutating capabilities paired with wildcard segment
        if ("*" in path or "+" in path) and (caps & mutating_caps) and path not in root_wildcards:
            findings.append(
                _make_finding(
                    "VAULT-003",
                    file_path,
                    line,
                    f"Vault policy grants mutating capabilities {sorted(caps & mutating_caps)} on wildcard path '{path}'.",
                    evidence=f'path "{path}"',
                )
            )

        # VAULT-004: sensitive system or identity mount access
        norm_path = path.lstrip("/")
        if any(norm_path.startswith(prefix) for prefix in sensitive_prefixes) and (caps - {"deny"}):
            findings.append(
                _make_finding(
                    "VAULT-004",
                    file_path,
                    line,
                    f"Vault policy exposes sensitive control-plane mount '{path}' with capabilities {sorted(caps)}.",
                    evidence=f'path "{path}"',
                )
            )

        # VAULT-005: missing parameter guardrails on high-risk write policies
        if (
            any(norm_path.startswith(p) for p in high_risk_write_prefixes)
            and (caps & {"create", "update"})
            and not blk["has_param_guard"]
        ):
            findings.append(
                _make_finding(
                    "VAULT-005",
                    file_path,
                    line,
                    f"High-risk write path '{path}' lacks allowed_parameters/denied_parameters guardrails.",
                    evidence=f'path "{path}"',
                )
            )

    return findings


def audit_vault_config_and_leases(content: str, file_path: str = "<memory>.hcl") -> list[VaultFinding]:
    """Audit Vault server HCL/JSON config, dynamic lease TTLs, PKI roles, and audit settings (VAULT-006..008, 019, 020)."""
    findings: list[VaultFinding] = []
    lines = _strip_comments_preserve_lines(content)
    joined = "\n".join(lines)

    # VAULT-006: Excessive dynamic secret / token lease TTLs
    ttl_patterns = [
        (r'(?<![A-Za-z0-9_])(?:"?max_lease_ttl"?|"?max_ttl"?)\s*[:=]\s*"?([0-9a-zA-Z]+)"?', 86400, "max_ttl"),
        (r'(?<![A-Za-z0-9_])(?:"?default_lease_ttl"?|"?default_ttl"?|"?token_ttl"?|"?token_period"?|"?period"?)\s*[:=]\s*"?([0-9a-zA-Z]+)"?', 43200, "lease/token ttl"),
    ]
    is_pki_context = bool(re.search(r"\b(allow_any_name|allow_subdomains|enforce_hostnames|pki|key_bits)\b", joined))
    for idx, line in enumerate(lines, start=1):
        if is_pki_context and re.search(r"\bmax_ttl\b", line):
            continue
        for pat, threshold, label in ttl_patterns:
            m = re.search(pat, line)
            if m:
                secs = parse_duration_seconds(m.group(1))
                if secs is not None and secs > threshold:
                    findings.append(
                        _make_finding(
                            "VAULT-006",
                            file_path,
                            idx,
                            f"Excessive Vault {label} '{m.group(1)}' ({secs}s exceeds {threshold}s zero-trust limit).",
                            evidence=line.strip(),
                        )
                    )

    # VAULT-007: PKI role excessive max_ttl or dangerous hostname/wildcard settings
    if is_pki_context:
        for idx, line in enumerate(lines, start=1):
            m_pki_ttl = re.search(r'"?(?:max_ttl|ttl)"?\s*[:=]\s*"?([0-9a-zA-Z]+)"?', line)
            if m_pki_ttl:
                secs = parse_duration_seconds(m_pki_ttl.group(1))
                if secs is not None and secs > 720 * 3600:
                    findings.append(
                        _make_finding(
                            "VAULT-007",
                            file_path,
                            idx,
                            f"PKI role certificate TTL '{m_pki_ttl.group(1)}' exceeds 720h (30 days) maximum lifetime.",
                            evidence=line.strip(),
                        )
                    )
            if re.search(r'"?allow_any_name"?\s*[:=]\s*true\b', line, re.IGNORECASE):
                findings.append(
                    _make_finding(
                        "VAULT-007",
                        file_path,
                        idx,
                        "PKI role enables allow_any_name = true, permitting arbitrary CN/SAN issuance.",
                        evidence=line.strip(),
                    )
                )
            if re.search(r'"?allow_wildcard_certificates"?\s*[:=]\s*true\b', line, re.IGNORECASE):
                findings.append(
                    _make_finding(
                        "VAULT-007",
                        file_path,
                        idx,
                        "PKI role enables allow_wildcard_certificates = true, expanding certificate blast radius.",
                        evidence=line.strip(),
                    )
                )
            if re.search(r'"?enforce_hostnames"?\s*[:=]\s*false\b', line, re.IGNORECASE):
                findings.append(
                    _make_finding(
                        "VAULT-007",
                        file_path,
                        idx,
                        "PKI role disables enforce_hostnames, bypassing RFC 1123 hostname validation.",
                        evidence=line.strip(),
                    )
                )

    # VAULT-008: Vault server TLS / mlock / public UI
    is_server_cfg = bool(re.search(r'\blistener\s+"tcp"|\bdisable_mlock\b|\btls_disable\b|\btls_min_version\b', joined))
    if is_server_cfg:
        ui_enabled = False
        binds_all = False
        ui_line = 1
        for idx, line in enumerate(lines, start=1):
            if re.search(r'"?tls_disable"?\s*[:=]\s*(true|1|"true"|"1")\b', line, re.IGNORECASE):
                findings.append(
                    _make_finding(
                        "VAULT-008",
                        file_path,
                        idx,
                        "Vault listener disables TLS (tls_disable = true), exposing secrets in cleartext.",
                        evidence=line.strip(),
                    )
                )
            m_tls = re.search(r'"?tls_min_version"?\s*[:=]\s*"?(tls10|tls11|ssl3)"?', line, re.IGNORECASE)
            if m_tls:
                findings.append(
                    _make_finding(
                        "VAULT-008",
                        file_path,
                        idx,
                        f"Vault listener permits deprecated TLS version '{m_tls.group(1)}'; require tls12 or tls13.",
                        evidence=line.strip(),
                    )
                )
            if re.search(r'"?disable_mlock"?\s*[:=]\s*true\b', line, re.IGNORECASE):
                findings.append(
                    _make_finding(
                        "VAULT-008",
                        file_path,
                        idx,
                        "Vault server sets disable_mlock = true, allowing sensitive memory pages to swap to disk.",
                        evidence=line.strip(),
                    )
                )
            if re.search(r'"?ui"?\s*[:=]\s*true\b', line, re.IGNORECASE):
                ui_enabled = True
                ui_line = idx
            if re.search(r'"?address"?\s*[:=]\s*"0\.0\.0\.0:\d+"', line):
                binds_all = True
        if ui_enabled and binds_all:
            findings.append(
                _make_finding(
                    "VAULT-008",
                    file_path,
                    ui_line,
                    "Vault Web UI is enabled on wildcard interface 0.0.0.0; restrict UI or bind to private management interface.",
                    evidence="ui = true with address = 0.0.0.0",
                )
            )

    # VAULT-019: KMS key rotation period > 90d
    for idx, line in enumerate(lines, start=1):
        m_rot = re.search(r'"?auto_rotate_period"?\s*[:=]\s*"?([0-9a-zA-Z]+)"?', line)
        if m_rot:
            secs = parse_duration_seconds(m_rot.group(1))
            if secs is not None and (secs == 0 or secs > 90 * 86400):
                findings.append(
                    _make_finding(
                        "VAULT-019",
                        file_path,
                        idx,
                        f"KMS/Transit auto_rotate_period '{m_rot.group(1)}' exceeds 90-day rotation policy.",
                        evidence=line.strip(),
                    )
                )

    # VAULT-020: Audit device raw logging or missing audit device in server config
    for idx, line in enumerate(lines, start=1):
        if re.search(r'"?log_raw"?\s*[:=]\s*true\b', line, re.IGNORECASE):
            findings.append(
                _make_finding(
                    "VAULT-020",
                    file_path,
                    idx,
                    "Vault audit device enables log_raw = true, leaking unhashed secret payloads into audit logs.",
                    evidence=line.strip(),
                )
            )
    if re.search(r'\bstorage\s+"', joined) and re.search(r'\blistener\s+"tcp"', joined):
        if not re.search(r"\b(audit_device|audit|telemetry)\b", joined):
            findings.append(
                _make_finding(
                    "VAULT-020",
                    file_path,
                    1,
                    "Vault server configuration defines storage and listener without audit/telemetry observability declarations.",
                    evidence="missing audit/telemetry block",
                )
            )

    return findings


# Compiled regexes for credential detection (VAULT-009..014)
_AWS_ACCESS_KEY_RE = re.compile(r"\b((?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16})\b")
_AWS_SECRET_ASSIGN_RE = re.compile(
    r"""(?i)\baws[_-]?secret(?:[_-]?access)?[_-]?key\b\s*[:=]\s*['"]?([A-Za-z0-9/+=]{40})['"]?"""
)
_GITHUB_TOKEN_RE = re.compile(
    r"\b(ghp_[A-Za-z0-9]{36}|gho_[A-Za-z0-9]{36}|ghu_[A-Za-z0-9]{36}|ghs_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})\b"
)
_VAULT_TOKEN_RE = re.compile(
    r"\b(hvs\.[A-Za-z0-9_-]{20,}|hvb\.[A-Za-z0-9_-]{20,}|hvr\.[A-Za-z0-9_-]{20,})\b"
)
_VAULT_LEGACY_TOKEN_RE = re.compile(
    r"""(?i)\b(?:vault[_-]?token|x-vault-token)\b\s*[:=]\s*['"]?(s\.[A-Za-z0-9]{20,})['"]?"""
)
_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----"
)
_JWT_RE = re.compile(
    r"\b(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{10,})\b"
)
_SECRET_ASSIGN_RE = re.compile(
    r"""(?i)\b([a-z0-9_.-]*(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|db[_-]?pass|signing[_-]?key)[a-z0-9_.-]*)\b\s*[:=]\s*['"]([^'"]{20,})['"]"""
)

_SAFE_PLACEHOLDER_MARKERS = (
    "example",
    "placeholder",
    "changeme",
    "dummy",
    "sample",
    "your_",
    "<",
    ">",
    "${",
    "{{",
    "vault:",
    "ref+vault",
    "arn:aws:",
    "http://",
    "https://",
    "/var/run/",
    "/etc/",
)


def _is_safe_placeholder(value: str) -> bool:
    low = value.lower()
    if any(marker in low for marker in _SAFE_PLACEHOLDER_MARKERS):
        return True
    if re.fullmatch(r"[xX*0_-]{10,}", value):
        return True
    return False


def audit_hardcoded_secrets(content: str, file_path: str = "<memory>") -> list[VaultFinding]:
    """Scan text/code/config for AWS/GitHub/Vault tokens, PEM keys, JWTs, and high-entropy secrets (VAULT-009..014)."""
    findings: list[VaultFinding] = []
    lines = content.splitlines()
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped:
            continue

        matched_specific = False

        # VAULT-009: AWS Access Key / Secret Key
        m_aws = _AWS_ACCESS_KEY_RE.search(line)
        if m_aws and not m_aws.group(1).endswith("EXAMPLE"):
            matched_specific = True
            findings.append(
                _make_finding(
                    "VAULT-009",
                    file_path,
                    idx,
                    f"Hardcoded AWS Access Key ID detected ({m_aws.group(1)[:8]}***).",
                    evidence=f"AWS Key prefix {m_aws.group(1)[:8]}...",
                )
            )
        m_aws_sec = _AWS_SECRET_ASSIGN_RE.search(line)
        if m_aws_sec and not _is_safe_placeholder(m_aws_sec.group(1)):
            matched_specific = True
            findings.append(
                _make_finding(
                    "VAULT-009",
                    file_path,
                    idx,
                    "Hardcoded AWS Secret Access Key assignment detected.",
                    evidence="aws_secret_access_key=<redacted>",
                )
            )

        # VAULT-010: GitHub token
        m_gh = _GITHUB_TOKEN_RE.search(line)
        if m_gh:
            matched_specific = True
            findings.append(
                _make_finding(
                    "VAULT-010",
                    file_path,
                    idx,
                    f"Hardcoded GitHub token detected ({m_gh.group(1)[:8]}***).",
                    evidence=f"GitHub token prefix {m_gh.group(1)[:8]}...",
                )
            )

        # VAULT-011: Vault token
        m_vt = _VAULT_TOKEN_RE.search(line) or _VAULT_LEGACY_TOKEN_RE.search(line)
        if m_vt:
            matched_specific = True
            findings.append(
                _make_finding(
                    "VAULT-011",
                    file_path,
                    idx,
                    f"Hardcoded HashiCorp Vault token detected ({m_vt.group(1)[:6]}***).",
                    evidence=f"Vault token prefix {m_vt.group(1)[:6]}...",
                )
            )

        # VAULT-012: Private key PEM header
        if _PRIVATE_KEY_RE.search(line):
            matched_specific = True
            findings.append(
                _make_finding(
                    "VAULT-012",
                    file_path,
                    idx,
                    "Embedded PEM private key header detected in source/config.",
                    evidence=stripped[:64],
                )
            )

        # VAULT-013: Hardcoded JWT
        m_jwt = _JWT_RE.search(line)
        if m_jwt:
            matched_specific = True
            findings.append(
                _make_finding(
                    "VAULT-013",
                    file_path,
                    idx,
                    "Hardcoded JWT token literal detected in source/config.",
                    evidence=f"JWT prefix {m_jwt.group(1)[:18]}...",
                )
            )

        # VAULT-014: Shannon entropy engine on secret-bearing assignments
        if not matched_specific:
            for m_sec in _SECRET_ASSIGN_RE.finditer(line):
                key_name, val = m_sec.group(1), m_sec.group(2)
                if _is_safe_placeholder(val):
                    continue
                if val.startswith("sha256:") or re.fullmatch(r"[0-9a-f]{64}", val):
                    continue
                ent = shannon_entropy(val)
                if ent >= 4.0:
                    findings.append(
                        _make_finding(
                            "VAULT-014",
                            file_path,
                            idx,
                            f"High-entropy secret literal assigned to '{key_name}' (Shannon entropy={ent:.2f} bits/char, len={len(val)}).",
                            evidence=f"{key_name}=<redacted len={len(val)} H={ent:.2f}>",
                        )
                    )

    return findings


def _split_yaml_docs(content: str) -> list[tuple[int, str]]:
    """Split multi-document YAML into (start_line, doc_text) tuples."""
    docs: list[tuple[int, str]] = []
    cur_lines: list[str] = []
    start_line = 1
    for idx, line in enumerate(content.splitlines(), start=1):
        if re.match(r"^\s*---\s*$", line):
            if cur_lines and any(l.strip() and not l.strip().startswith("#") for l in cur_lines):
                docs.append((start_line, "\n".join(cur_lines)))
            cur_lines = []
            start_line = idx + 1
        else:
            cur_lines.append(line)
    if cur_lines and any(l.strip() and not l.strip().startswith("#") for l in cur_lines):
        docs.append((start_line, "\n".join(cur_lines)))
    return docs


def audit_k8s_secrets_and_kms_yaml(content: str, file_path: str = "<memory>.yaml") -> list[VaultFinding]:
    """Audit Kubernetes Secret, ExternalSecret, SecretStore, and EncryptionConfiguration YAML (VAULT-015..019)."""
    findings: list[VaultFinding] = []
    for doc_start, doc in _split_yaml_docs(content):
        doc_lines = doc.splitlines()
        kind_m = re.search(r"^\s*kind\s*:\s*([A-Za-z0-9_-]+)", doc, re.MULTILINE)
        if not kind_m:
            continue
        kind = kind_m.group(1)

        # VAULT-015: Kubernetes Secret with inline data/stringData
        if kind == "Secret":
            in_data_section = False
            section_indent = 0
            for rel_idx, line in enumerate(doc_lines):
                abs_line = doc_start + rel_idx
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                indent = len(line) - len(line.lstrip())
                if re.match(r"^(stringData|data)\s*:\s*$", stripped):
                    in_data_section = True
                    section_indent = indent
                    continue
                if in_data_section:
                    if indent <= section_indent:
                        in_data_section = False
                        continue
                    kv = re.match(r'^([A-Za-z0-9_.-]+)\s*:\s*["\']?([^"\'#\n]+?)["\']?\s*$', stripped)
                    if kv:
                        key, val = kv.group(1), kv.group(2).strip()
                        if val and not _is_safe_placeholder(val):
                            # Check if base64 decodes to non-empty plaintext or raw stringData
                            decoded_hint = ""
                            try:
                                raw_b = base64.b64decode(val, validate=True)
                                if raw_b:
                                    decoded_hint = " (base64 inline)"
                            except Exception:
                                decoded_hint = " (plaintext stringData)"
                            findings.append(
                                _make_finding(
                                    "VAULT-015",
                                    file_path,
                                    abs_line,
                                    f"Kubernetes Secret commits credential key '{key}' directly in manifest{decoded_hint}; use ExternalSecret/Vault CSI.",
                                    evidence=f"Secret key '{key}' committed inline",
                                )
                            )
                            break

        # VAULT-016, 017, 018: ExternalSecret / SecretStore / ClusterSecretStore
        if kind == "ExternalSecret":
            ref_m = re.search(r"^\s*refreshInterval\s*:\s*['\"]?([0-9a-zA-Z]+)['\"]?", doc, re.MULTILINE)
            if not ref_m:
                findings.append(
                    _make_finding(
                        "VAULT-016",
                        file_path,
                        doc_start,
                        "ExternalSecret omits spec.refreshInterval; secret rotation cadence is undefined.",
                        evidence="missing refreshInterval",
                    )
                )
            else:
                line_no = doc_start + doc[: ref_m.start()].count("\n")
                secs = parse_duration_seconds(ref_m.group(1))
                if secs is None or secs == 0 or secs > 86400:
                    findings.append(
                        _make_finding(
                            "VAULT-016",
                            file_path,
                            line_no,
                            f"ExternalSecret refreshInterval '{ref_m.group(1)}' is disabled or exceeds 24h maximum rotation window.",
                            evidence=ref_m.group(0).strip(),
                        )
                    )

            orphan_m = re.search(r"^\s*creationPolicy\s*:\s*Orphan\b", doc, re.MULTILINE)
            if orphan_m:
                line_no = doc_start + doc[: orphan_m.start()].count("\n")
                findings.append(
                    _make_finding(
                        "VAULT-018",
                        file_path,
                        line_no,
                        "ExternalSecret uses creationPolicy: Orphan, leaving stale Kubernetes Secrets behind after deletion.",
                        evidence=orphan_m.group(0).strip(),
                    )
                )

            wildcard_find = re.search(r"""^\s*regexp\s*:\s*['"]?\.\*['"]?\s*$""", doc, re.MULTILINE)
            if wildcard_find:
                line_no = doc_start + doc[: wildcard_find.start()].count("\n")
                findings.append(
                    _make_finding(
                        "VAULT-018",
                        file_path,
                        line_no,
                        "ExternalSecret dataFrom.find uses unbounded wildcard regexp '.*', pulling all secrets into namespace.",
                        evidence=wildcard_find.group(0).strip(),
                    )
                )

        if kind in {"SecretStore", "ClusterSecretStore", "ExternalSecret"}:
            http_m = re.search(r"""^\s*server\s*:\s*['"]?(http://[^\s'"]+)""", doc, re.MULTILINE)
            if http_m:
                line_no = doc_start + doc[: http_m.start()].count("\n")
                findings.append(
                    _make_finding(
                        "VAULT-017",
                        file_path,
                        line_no,
                        f"{kind} connects to Vault/secret backend over cleartext HTTP ({http_m.group(1)}).",
                        evidence=http_m.group(0).strip(),
                    )
                )
            skip_m = re.search(r"^\s*insecureSkipVerify\s*:\s*true\b", doc, re.MULTILINE | re.IGNORECASE)
            if skip_m:
                line_no = doc_start + doc[: skip_m.start()].count("\n")
                findings.append(
                    _make_finding(
                        "VAULT-017",
                        file_path,
                        line_no,
                        f"{kind} disables TLS certificate verification (insecureSkipVerify: true).",
                        evidence=skip_m.group(0).strip(),
                    )
                )

        # VAULT-019: Kubernetes EncryptionConfiguration provider ordering
        if kind == "EncryptionConfiguration":
            provider_matches = list(
                re.finditer(r"^\s*-\s*(identity|kms|aescbc|aesgcm|secretbox)\s*:", doc, re.MULTILINE)
            )
            if provider_matches and provider_matches[0].group(1) == "identity":
                line_no = doc_start + doc[: provider_matches[0].start()].count("\n")
                findings.append(
                    _make_finding(
                        "VAULT-019",
                        file_path,
                        line_no,
                        "EncryptionConfiguration lists 'identity' provider first, writing etcd Secrets in plaintext.",
                        evidence="providers[0] = identity",
                    )
                )

    return findings


def audit_vault_content(content: str, file_path: str = "<memory>") -> list[VaultFinding]:
    """Run all applicable Vault, KMS, ExternalSecrets, and hardcoded secret checks against a file's content."""
    findings: list[VaultFinding] = []
    lower_path = file_path.lower()

    if lower_path.endswith((".hcl", ".tf", ".vault", ".json")) or re.search(r'^\s*path\s+"[^"]+"\s*\{', content, re.MULTILINE):
        findings.extend(audit_vault_hcl_policy(content, file_path))
        findings.extend(audit_vault_config_and_leases(content, file_path))

    if lower_path.endswith((".yaml", ".yml")) or re.search(r"^\s*kind\s*:\s*(Secret|ExternalSecret|SecretStore|ClusterSecretStore|EncryptionConfiguration)\b", content, re.MULTILINE):
        findings.extend(audit_k8s_secrets_and_kms_yaml(content, file_path))

    # Always run hardcoded secret & entropy checks across supported text/config/source files
    findings.extend(audit_hardcoded_secrets(content, file_path))
    return findings


def audit_vault_path(target: str | pathlib.Path) -> list[VaultFinding]:
    """Recursively audit a file or directory for Vault & secrets findings."""
    p = pathlib.Path(target)
    findings: list[VaultFinding] = []
    supported_ext = {".hcl", ".yaml", ".yml", ".json", ".env", ".tf", ".py", ".sh", ".conf", ".cfg", ".ini", ".toml"}
    if p.is_file():
        text = p.read_text(encoding="utf-8", errors="replace")
        return audit_vault_content(text, str(p))
    if p.is_dir():
        for child in sorted(p.rglob("*")):
            if child.is_file() and (child.suffix.lower() in supported_ext or child.name.startswith(".env")):
                if "__pycache__" in child.parts or ".git" in child.parts:
                    continue
                text = child.read_text(encoding="utf-8", errors="replace")
                findings.extend(audit_vault_content(text, str(child)))
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Book150 Zero-Dependency Vault & Secrets Auditor (VAULT-001..020)")
    parser.add_argument("target", help="File or directory to audit")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")
    parser.add_argument("--fail-on", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"], default="HIGH")
    args = parser.parse_args(argv)

    target = pathlib.Path(args.target)
    if not target.exists():
        print(f"Error: target not found: {target}", file=sys.stderr)
        return 1

    findings = audit_vault_path(target)
    if args.as_json:
        print(json.dumps({"tool": "vault_secrets_auditor", "count": len(findings), "findings": [f.to_dict() for f in findings]}, indent=2))
    else:
        for f in findings:
            print(f"[{f.severity}] {f.rule_id} {f.file_path}:{f.line} — {f.message}")
        print(f"Total Vault/Secrets findings: {len(findings)}")

    threshold = SEVERITY_ORDER[args.fail_on]
    if any(SEVERITY_ORDER.get(f.severity, 0) >= threshold for f in findings):
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
