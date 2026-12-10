#!/usr/bin/env python3
"""
Book162_EN — Zero-Trust Identity & Workload Attestation Auditor
===============================================================
Pure Python 3.11+ standard-library static analyzer implementing 20 deterministic
enterprise Zero-Trust identity, SPIFFE/SPIRE, OIDC, ABAC/IAM, and workload
attestation rules (ZTID-001 through ZTID-020).

Zero external dependencies. Air-gapped CI/CD safe.
Companion to LS-87 ($599 700-SKU 100-Seat Enterprise Master Vault Flagship),
tool_167, tool_170, and tool_172.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import re
import sys
from pathlib import Path
from typing import Any

__all__ = [
    "IdentityFinding",
    "IDENTITY_RULE_CATALOG",
    "audit_identity_document",
    "audit_identity_file",
    "audit_identity_path",
    "parse_structured_documents",
]

SEVERITY_ORDER: dict[str, int] = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}


@dataclasses.dataclass(frozen=True)
class IdentityRuleMeta:
    rule_id: str
    title: str
    severity: str
    pillar: str
    nist_800_207: tuple[str, ...]
    soc2: tuple[str, ...]
    iso27001: tuple[str, ...]
    cis_cloud_native: tuple[str, ...]
    remediation: str


@dataclasses.dataclass(frozen=True)
class IdentityFinding:
    rule_id: str
    title: str
    severity: str
    pillar: str
    file_path: str
    line: int
    resource: str
    message: str
    remediation: str
    evidence: str = ""

    def to_dict(self) -> dict[str, Any]:
        meta = IDENTITY_RULE_CATALOG[self.rule_id]
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "pillar": self.pillar,
            "file_path": self.file_path,
            "line": self.line,
            "resource": self.resource,
            "message": self.message,
            "remediation": self.remediation,
            "evidence": self.evidence,
            "compliance": {
                "nist_800_207": list(meta.nist_800_207),
                "soc2": list(meta.soc2),
                "iso27001": list(meta.iso27001),
                "cis_cloud_native": list(meta.cis_cloud_native),
            },
        }


IDENTITY_RULE_CATALOG: dict[str, IdentityRuleMeta] = {
    "ZTID-001": IdentityRuleMeta(
        rule_id="ZTID-001",
        title="NIST SP 800-207 Policy Decision Point (PDP) Fail-Open or Disabled",
        severity="CRITICAL",
        pillar="Identity",
        nist_800_207=("T1", "T4", "§2.1-PDP/PEP"),
        soc2=("CC6.1", "CC6.2"),
        iso27001=("A.5.15", "A.8.2"),
        cis_cloud_native=("CIS-K8S-5.1.1",),
        remediation=(
            "Configure the Policy Engine / Policy Decision Point in enforce mode with "
            "default_decision: deny and fail_open: false across all production tenants."
        ),
    ),
    "ZTID-002": IdentityRuleMeta(
        rule_id="ZTID-002",
        title="Invalid, Wildcard, or Placeholder SPIFFE ID / Trust Domain",
        severity="CRITICAL",
        pillar="Workloads",
        nist_800_207=("T3", "T4", "§3.1-Identity"),
        soc2=("CC6.1", "CC6.6"),
        iso27001=("A.5.16", "A.8.5"),
        cis_cloud_native=("CIS-K8S-5.1.5",),
        remediation=(
            "Assign RFC-compliant spiffe://<org-trust-domain>/ns/<ns>/sa/<sa> identifiers "
            "without wildcards or example.org placeholders."
        ),
    ),
    "ZTID-003": IdentityRuleMeta(
        rule_id="ZTID-003",
        title="Excessive SPIRE X.509-SVID Lifetime (> 3600s)",
        severity="HIGH",
        pillar="Workloads",
        nist_800_207=("T3", "T4", "§3.2-Session"),
        soc2=("CC6.1", "CC6.7"),
        iso27001=("A.8.5", "A.8.24"),
        cis_cloud_native=("CIS-K8S-4.2.1",),
        remediation=(
            "Set SPIRE default_x509_svid_ttl / svid_ttl_seconds to <= 3600 seconds (1h) "
            "to minimize blast radius on workload compromise."
        ),
    ),
    "ZTID-004": IdentityRuleMeta(
        rule_id="ZTID-004",
        title="Excessive SPIRE JWT-SVID Lifetime (> 300s)",
        severity="HIGH",
        pillar="Workloads",
        nist_800_207=("T3", "T4", "§3.2-Session"),
        soc2=("CC6.1", "CC6.7"),
        iso27001=("A.8.5", "A.8.24"),
        cis_cloud_native=("CIS-K8S-4.2.1",),
        remediation=(
            "Restrict JWT-SVID lifetime (default_jwt_svid_ttl / jwt_svid_ttl_seconds) "
            "to <= 300 seconds (5m) because JWT-SVIDs are bearer tokens."
        ),
    ),
    "ZTID-005": IdentityRuleMeta(
        rule_id="ZTID-005",
        title="Legacy Static ServiceAccount Token or Unscoped automountServiceAccountToken",
        severity="CRITICAL",
        pillar="Workloads",
        nist_800_207=("T3", "T6", "§4.1-Workload"),
        soc2=("CC6.1", "CC6.3"),
        iso27001=("A.5.17", "A.8.2"),
        cis_cloud_native=("CIS-K8S-5.1.6",),
        remediation=(
            "Disable automountServiceAccountToken: false by default, remove legacy "
            "kubernetes.io/service-account-token Secrets, and use bound projected volumes."
        ),
    ),
    "ZTID-006": IdentityRuleMeta(
        rule_id="ZTID-006",
        title="Kubernetes OIDC Projected Token Missing Strict Audience or TTL > 3600s",
        severity="HIGH",
        pillar="Workloads",
        nist_800_207=("T3", "T4", "§3.1-OIDC"),
        soc2=("CC6.1", "CC6.2"),
        iso27001=("A.5.17", "A.8.5"),
        cis_cloud_native=("CIS-K8S-5.1.6",),
        remediation=(
            "Bind every projected serviceAccountToken volume to an explicit non-wildcard "
            "audience and set expirationSeconds <= 3600."
        ),
    ),
    "ZTID-007": IdentityRuleMeta(
        rule_id="ZTID-007",
        title="Long-Lived Static Cloud Credentials Detected Instead of Workload Federation",
        severity="CRITICAL",
        pillar="Identity",
        nist_800_207=("T6", "§3.1-Federation"),
        soc2=("CC6.1", "CC6.2", "CC6.6"),
        iso27001=("A.5.17", "A.8.5"),
        cis_cloud_native=("CIS-CLOUD-1.12", "CIS-CLOUD-1.14"),
        remediation=(
            "Eliminate static IAM access keys (AKIA/aws_iam_access_key) and migrate "
            "workloads to short-lived OIDC / SPIFFE Workload Identity Federation."
        ),
    ),
    "ZTID-008": IdentityRuleMeta(
        rule_id="ZTID-008",
        title="Wildcard IAM / ABAC / RBAC Action or Resource Grant",
        severity="CRITICAL",
        pillar="Identity",
        nist_800_207=("T4", "T6", "§2.1-LeastPrivilege"),
        soc2=("CC6.1", "CC6.3"),
        iso27001=("A.5.15", "A.5.18", "A.8.2"),
        cis_cloud_native=("CIS-K8S-5.1.3", "CIS-CLOUD-1.16"),
        remediation=(
            "Replace wildcard actions, verbs, or resources ('*') with explicit minimal "
            "scoped operations and exact ARN or resource names."
        ),
    ),
    "ZTID-009": IdentityRuleMeta(
        rule_id="ZTID-009",
        title="Unrestricted Cross-Account Trust Policy Missing ExternalId or Org Condition",
        severity="CRITICAL",
        pillar="Identity",
        nist_800_207=("T2", "T4", "§4.1-CrossDomain"),
        soc2=("CC6.1", "CC6.2", "CC6.6"),
        iso27001=("A.5.15", "A.5.16"),
        cis_cloud_native=("CIS-CLOUD-1.15",),
        remediation=(
            "Prohibit wildcard Principal '*' in AssumeRole policies and require "
            "aws:PrincipalOrgID, sts:ExternalId, or strict OIDC subject conditions."
        ),
    ),
    "ZTID-010": IdentityRuleMeta(
        rule_id="ZTID-010",
        title="Missing ABAC Principal-to-Resource Attribute Conditions on Sensitive Policy",
        severity="HIGH",
        pillar="Identity",
        nist_800_207=("T4", "§2.1-DynamicPolicy"),
        soc2=("CC6.1", "CC6.3"),
        iso27001=("A.5.15", "A.5.18"),
        cis_cloud_native=("CIS-CLOUD-1.16",),
        remediation=(
            "Enforce attribute-based conditions (e.g., aws:PrincipalTag/env == "
            "aws:ResourceTag/env or tenant_id claim binding) on production IAM/ABAC policies."
        ),
    ),
    "ZTID-011": IdentityRuleMeta(
        rule_id="ZTID-011",
        title="Break-Glass or Tier-0 Admin Missing Phishing-Resistant MFA or Standing Privilege",
        severity="CRITICAL",
        pillar="Identity",
        nist_800_207=("T6", "§3.1-AuthN"),
        soc2=("CC6.1", "CC6.2"),
        iso27001=("A.5.17", "A.8.2", "A.8.5"),
        cis_cloud_native=("CIS-CLOUD-1.5", "CIS-CLOUD-1.10"),
        remediation=(
            "Require FIDO2/WebAuthn hardware MFA on all break-glass and Tier-0 accounts "
            "and eliminate always-on standing_admin assignments."
        ),
    ),
    "ZTID-012": IdentityRuleMeta(
        rule_id="ZTID-012",
        title="Excessive Break-Glass or Privileged Admin Session TTL (> 3600s)",
        severity="HIGH",
        pillar="Identity",
        nist_800_207=("T3", "T6", "§3.2-Session"),
        soc2=("CC6.1", "CC6.2"),
        iso27001=("A.8.2", "A.8.5"),
        cis_cloud_native=("CIS-CLOUD-1.10",),
        remediation=(
            "Cap privileged and break-glass session_ttl_seconds / max_session_duration "
            "at <= 3600 seconds (1h) with mandatory re-authentication."
        ),
    ),
    "ZTID-013": IdentityRuleMeta(
        rule_id="ZTID-013",
        title="Non-Human Identity (NHI) / ServiceAccount Sprawl or Default Account Binding",
        severity="HIGH",
        pillar="Workloads",
        nist_800_207=("T3", "T4", "§7.1-NHI"),
        soc2=("CC6.2", "CC6.3"),
        iso27001=("A.5.16", "A.5.18"),
        cis_cloud_native=("CIS-K8S-5.1.5",),
        remediation=(
            "Assign a dedicated ServiceAccount per microservice, never bind permissions "
            "to the 'default' ServiceAccount, and prune inactive NHIs (> 30 days)."
        ),
    ),
    "ZTID-014": IdentityRuleMeta(
        rule_id="ZTID-014",
        title="Missing Hardware-Backed Node or Cryptographic Key Attestation (TPM / Cloud IID)",
        severity="HIGH",
        pillar="Workloads",
        nist_800_207=("T5", "T6", "§3.1-Attestation"),
        soc2=("CC6.1", "CC6.8"),
        iso27001=("A.8.5", "A.8.24"),
        cis_cloud_native=("CIS-K8S-4.1.1",),
        remediation=(
            "Replace standalone static join_token node attestation with TPM 2.0, "
            "AWS IID, GCP IIT, or Azure MSI hardware-rooted attestation."
        ),
    ),
    "ZTID-015": IdentityRuleMeta(
        rule_id="ZTID-015",
        title="Continuous Session & Device Posture Verification Disabled or Stale",
        severity="HIGH",
        pillar="Identity",
        nist_800_207=("T5", "T6", "§2.1-Continuous"),
        soc2=("CC6.1", "CC7.1"),
        iso27001=("A.8.5", "A.8.9"),
        cis_cloud_native=("CIS-CLOUD-1.1",),
        remediation=(
            "Enable continuous_verification: true, device_posture_required: true, and "
            "set reauth_interval_seconds <= 1800 for enterprise access planes."
        ),
    ),
    "ZTID-016": IdentityRuleMeta(
        rule_id="ZTID-016",
        title="Overly Broad OIDC Workload Identity Federation Subject Claim Wildcard",
        severity="MEDIUM",
        pillar="Identity",
        nist_800_207=("T4", "T6", "§3.1-OIDC"),
        soc2=("CC6.1", "CC6.2"),
        iso27001=("A.5.16", "A.8.5"),
        cis_cloud_native=("CIS-CLOUD-1.15",),
        remediation=(
            "Pin OIDC federation sub claims to exact org, repository, and protected "
            "branch/environment (e.g., repo:org/svc:ref:refs/heads/main) rather than '*'."
        ),
    ),
    "ZTID-017": IdentityRuleMeta(
        rule_id="ZTID-017",
        title="Missing Just-In-Time (JIT) Dual-Control Approval for Privileged Roles",
        severity="HIGH",
        pillar="Identity",
        nist_800_207=("T4", "T6", "§7.2-PAM"),
        soc2=("CC6.2", "CC6.3"),
        iso27001=("A.5.18", "A.8.2"),
        cis_cloud_native=("CIS-CLOUD-1.16",),
        remediation=(
            "Enforce jit_approval_required: true and dual_control_approval: true for "
            "all Tier-0 administrative and production break-glass escalations."
        ),
    ),
    "ZTID-018": IdentityRuleMeta(
        rule_id="ZTID-018",
        title="Unrotated SPIRE Upstream CA or OIDC Signing Key Governance Gap",
        severity="HIGH",
        pillar="Data",
        nist_800_207=("T5", "§3.1-PKI"),
        soc2=("CC6.1", "CC6.7"),
        iso27001=("A.8.24",),
        cis_cloud_native=("CIS-CLOUD-2.8",),
        remediation=(
            "Enable automated key/CA rotation (key_rotation_enabled: true) and keep "
            "ca_rotation_days <= 90 for intermediate signing authorities."
        ),
    ),
    "ZTID-019": IdentityRuleMeta(
        rule_id="ZTID-019",
        title="Workload Identity Selector Missing Immutable Image Digest or Binary Hash",
        severity="MEDIUM",
        pillar="Workloads",
        nist_800_207=("T5", "§4.1-WorkloadIntegrity"),
        soc2=("CC6.8", "CC8.1"),
        iso27001=("A.8.9", "A.8.25"),
        cis_cloud_native=("CIS-K8S-5.5.1",),
        remediation=(
            "Include immutable selectors such as k8s:pod-image-digest or unix:sha256 "
            "(digest_attestation: true) alongside namespace/SA selectors."
        ),
    ),
    "ZTID-020": IdentityRuleMeta(
        rule_id="ZTID-020",
        title="Missing Immutable PDP Decision Telemetry or Short Audit Retention (< 365d)",
        severity="HIGH",
        pillar="Telemetry",
        nist_800_207=("T5", "T7", "§2.1-SIEM"),
        soc2=("CC7.1", "CC7.2", "CC7.3"),
        iso27001=("A.8.15",),
        cis_cloud_native=("CIS-K8S-3.2.1", "CIS-CLOUD-3.1"),
        remediation=(
            "Enable immutable PDP decision audit logging (pdp_audit_logging: true) "
            "streaming to SIEM with audit_retention_days >= 365."
        ),
    ),
}

# ---------------------------------------------------------------------------
# Pure-Stdlib Structured YAML / JSON / HCL Parsing Helpers
# ---------------------------------------------------------------------------

_DURATION_RE = re.compile(r"^\s*(\d+)\s*([smhdSMHD]?)\s*$")
_SPIFFE_RE = re.compile(
    r"^spiffe://([a-z0-9](?:[a-z0-9._-]{0,253}[a-z0-9])?)(/[A-Za-z0-9._\-/]+)?$"
)
_AKIA_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")


def parse_duration_seconds(value: Any) -> int | None:
    """Convert integer seconds or compact duration strings ('1h', '10m', '300s', '2d') to seconds."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return int(value)
    if isinstance(value, str):
        m = _DURATION_RE.match(value.strip().strip('"').strip("'"))
        if not m:
            return None
        num = int(m.group(1))
        unit = m.group(2).lower()
        mult = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[unit]
        return num * mult
    return None


def _parse_scalar(raw: str) -> Any:
    val = raw.strip()
    if not val:
        return ""
    if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
        return val[1:-1]
    low = val.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if low in ("null", "none", "~"):
        return None
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(part) for part in _split_inline_csv(inner)]
    if val.startswith("{") and val.endswith("}"):
        inner = val[1:-1].strip()
        if not inner:
            return {}
        out: dict[str, Any] = {}
        for part in _split_inline_csv(inner):
            if ":" in part:
                k, v = part.split(":", 1)
                out[str(_parse_scalar(k))] = _parse_scalar(v)
        return out
    try:
        return int(val)
    except ValueError:
        pass
    try:
        return float(val)
    except ValueError:
        return val


def _split_inline_csv(text: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    quote: str | None = None
    depth = 0
    for ch in text:
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = None
        else:
            if ch in ("'", '"'):
                quote = ch
                buf.append(ch)
            elif ch in ("[", "{"):
                depth += 1
                buf.append(ch)
            elif ch in ("]", "}"):
                depth = max(0, depth - 1)
                buf.append(ch)
            elif ch == "," and depth == 0:
                parts.append("".join(buf).strip())
                buf = []
            else:
                buf.append(ch)
    if buf:
        parts.append("".join(buf).strip())
    return parts


def _strip_yaml_comment(line: str) -> str:
    quote: str | None = None
    for idx, ch in enumerate(line):
        if quote:
            if ch == quote:
                quote = None
        else:
            if ch in ("'", '"'):
                quote = ch
            elif ch == "#" and (idx == 0 or line[idx - 1].isspace()):
                return line[:idx]
    return line


def _parse_yaml_block(lines: list[tuple[int, str]], start: int, base_indent: int) -> tuple[Any, int]:
    """Minimal indentation-aware pure-stdlib YAML parser supporting dicts, lists, and inline collections."""
    n = len(lines)
    idx = start
    while idx < n and not lines[idx][1].strip():
        idx += 1
    if idx >= n:
        return {}, idx

    first_line = lines[idx][1]
    first_indent = len(first_line) - len(first_line.lstrip(" "))
    if first_indent < base_indent:
        return {}, idx

    is_list = first_line.lstrip(" ").startswith("- ") or first_line.lstrip(" ") == "-"
    if is_list:
        arr: list[Any] = []
        while idx < n:
            raw = lines[idx][1]
            if not raw.strip():
                idx += 1
                continue
            indent = len(raw) - len(raw.lstrip(" "))
            stripped = raw.lstrip(" ")
            if indent < first_indent or not (stripped.startswith("- ") or stripped == "-"):
                break
            after = stripped[2:].strip() if stripped.startswith("- ") else ""
            idx += 1
            if not after:
                child, idx = _parse_yaml_block(lines, idx, indent + 1)
                arr.append(child)
            elif ":" in after and not (
                after.startswith('"') or after.startswith("'") or after.startswith("{")
            ):
                k, v = after.split(":", 1)
                item: dict[str, Any] = {}
                key = str(_parse_scalar(k))
                v_str = v.strip()
                if v_str:
                    item[key] = _parse_scalar(v_str)
                else:
                    child, idx = _parse_yaml_block(lines, idx, indent + 3)
                    item[key] = child
                # Collect sibling keys indented deeper than '-'
                while idx < n:
                    nxt = lines[idx][1]
                    if not nxt.strip():
                        idx += 1
                        continue
                    n_indent = len(nxt) - len(nxt.lstrip(" "))
                    if n_indent <= indent:
                        break
                    n_strip = nxt.lstrip(" ")
                    if ":" not in n_strip or n_strip.startswith("- "):
                        break
                    nk, nv = n_strip.split(":", 1)
                    nkey = str(_parse_scalar(nk))
                    nv_str = nv.strip()
                    idx += 1
                    if nv_str:
                        item[nkey] = _parse_scalar(nv_str)
                    else:
                        child, idx = _parse_yaml_block(lines, idx, n_indent + 1)
                        item[nkey] = child
                arr.append(item)
            else:
                arr.append(_parse_scalar(after))
        return arr, idx

    obj: dict[str, Any] = {}
    while idx < n:
        raw = lines[idx][1]
        if not raw.strip():
            idx += 1
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if indent < first_indent:
            break
        if indent > first_indent:
            # Unexpected over-indented line; skip gracefully
            idx += 1
            continue
        stripped = raw.lstrip(" ")
        if stripped.startswith("- "):
            break
        if ":" not in stripped:
            idx += 1
            continue
        k, v = stripped.split(":", 1)
        key = str(_parse_scalar(k))
        v_str = v.strip()
        idx += 1
        if v_str:
            obj[key] = _parse_scalar(v_str)
        else:
            # Peek next non-empty line
            peek = idx
            while peek < n and not lines[peek][1].strip():
                peek += 1
            if peek < n:
                p_line = lines[peek][1]
                p_indent = len(p_line) - len(p_line.lstrip(" "))
                p_strip = p_line.lstrip(" ")
                if p_indent > indent or (p_indent == indent and p_strip.startswith("- ")):
                    child, idx = _parse_yaml_block(lines, peek, p_indent)
                    obj[key] = child
                else:
                    obj[key] = {}
            else:
                obj[key] = {}
    return obj, idx


def parse_structured_documents(text: str, file_path: str = "<memory>") -> list[tuple[int, dict[str, Any]]]:
    """Parse JSON or multi-document YAML into (start_line, dict) tuples."""
    stripped = text.strip()
    if not stripped:
        return []
    suffix = Path(file_path).suffix.lower()
    if suffix == ".json" or stripped.startswith("{") or stripped.startswith("["):
        try:
            loaded = json.loads(stripped)
            if isinstance(loaded, dict):
                return [(1, loaded)]
            if isinstance(loaded, list):
                return [(1, item) for item in loaded if isinstance(item, dict)]
        except json.JSONDecodeError:
            if suffix == ".json":
                return []

    # Multi-document YAML split on '---'
    docs: list[tuple[int, list[tuple[int, str]]]] = []
    current: list[tuple[int, str]] = []
    start_line = 1
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        clean = _strip_yaml_comment(raw_line.replace("\t", "  "))
        if clean.strip() == "---":
            if current:
                docs.append((start_line, current))
                current = []
            start_line = lineno + 1
            continue
        if clean.strip() == "...":
            if current:
                docs.append((start_line, current))
                current = []
            start_line = lineno + 1
            continue
        if clean.strip():
            if not current:
                start_line = lineno
            current.append((lineno, clean))
    if current:
        docs.append((start_line, current))

    parsed: list[tuple[int, dict[str, Any]]] = []
    for sline, block in docs:
        val, _ = _parse_yaml_block(block, 0, 0)
        if isinstance(val, dict) and val:
            parsed.append((sline, val))
    return parsed


def _make_finding(
    rule_id: str,
    file_path: str,
    line: int,
    resource: str,
    message: str,
    evidence: str = "",
) -> IdentityFinding:
    meta = IDENTITY_RULE_CATALOG[rule_id]
    return IdentityFinding(
        rule_id=rule_id,
        title=meta.title,
        severity=meta.severity,
        pillar=meta.pillar,
        file_path=file_path,
        line=line,
        resource=resource,
        message=message,
        remediation=meta.remediation,
        evidence=evidence,
    )


def _as_list(val: Any) -> list[Any]:
    if val is None:
        return []
    if isinstance(val, list):
        return val
    return [val]


def _check_iam_statements(
    statements: list[Any],
    file_path: str,
    line: int,
    resource: str,
    findings: list[IdentityFinding],
    is_trust_policy: bool = False,
) -> None:
    for stmt in statements:
        if not isinstance(stmt, dict):
            continue
        effect = str(stmt.get("Effect", stmt.get("effect", "Allow"))).lower()
        if effect != "allow":
            continue
        actions = [str(a) for a in _as_list(stmt.get("Action", stmt.get("actions")))]
        resources = [str(r) for r in _as_list(stmt.get("Resource", stmt.get("resources")))]
        if not is_trust_policy and (
            any(a == "*" or a.endswith(":*") for a in actions)
            or any(r == "*" for r in resources)
        ):
            findings.append(
                _make_finding(
                    "ZTID-008",
                    file_path,
                    line,
                    resource,
                    f"IAM statement grants wildcard privileges (Action={actions}, Resource={resources}).",
                    evidence=f"Action={actions[:3]} Resource={resources[:3]}",
                )
            )

        # Cross-account trust policy validation
        principal = stmt.get("Principal", stmt.get("principal"))
        condition = stmt.get("Condition", stmt.get("condition")) or {}
        cond_str = json.dumps(condition, sort_keys=True) if isinstance(condition, dict) else str(condition)
        if is_trust_policy or any("assumerole" in a.lower() for a in actions):
            is_wildcard_principal = False
            is_cross_account = False
            if principal == "*":
                is_wildcard_principal = True
            elif isinstance(principal, dict):
                aws_p = _as_list(principal.get("AWS"))
                for p in aws_p:
                    ps = str(p)
                    if ps == "*":
                        is_wildcard_principal = True
                    elif ":root" in ps or "arn:aws:iam::" in ps:
                        is_cross_account = True
            has_guard = any(
                k in cond_str
                for k in (
                    "sts:ExternalId",
                    "aws:PrincipalOrgID",
                    "aws:PrincipalOrgPaths",
                    ":sub",
                    "spiffe",
                )
            )
            if is_wildcard_principal or (is_cross_account and not has_guard):
                findings.append(
                    _make_finding(
                        "ZTID-009",
                        file_path,
                        line,
                        resource,
                        "Cross-account trust policy allows wildcard principal or lacks ExternalId/PrincipalOrgID condition.",
                        evidence=f"Principal={principal}",
                    )
                )
            # ZTID-016: OIDC sub wildcard check
            if ":sub" in cond_str:
                sub_matches = re.findall(r'"[^"]*:sub"\s*:\s*(?:\[([^\]]+)\]|"([^"]+)")', cond_str)
                for grp_list, grp_single in sub_matches:
                    raw_sub = grp_list or grp_single
                    cleaned = raw_sub.strip().strip('"')
                    if cleaned == "*" or "repo:*" in raw_sub or ":*" in raw_sub or "/*" in raw_sub:
                        findings.append(
                            _make_finding(
                                "ZTID-016",
                                file_path,
                                line,
                                resource,
                                f"OIDC workload federation subject condition contains overly broad wildcard ({raw_sub}).",
                                evidence=raw_sub[:120],
                            )
                        )
                        break

        # ZTID-010: Sensitive policy without ABAC attribute conditions
        sensitive = bool(stmt.get("sensitive", False)) or any(
            any(tok in a.lower() for tok in ("kms:", "secretsmanager:", "s3:put", "s3:delete", "iam:", "db:", "admin"))
            for a in actions
        )
        if sensitive and not is_trust_policy:
            has_abac = any(
                tok in cond_str
                for tok in (
                    "PrincipalTag",
                    "ResourceTag",
                    "abac",
                    "tenant",
                    "department",
                    "environment",
                    "request.auth.claims",
                )
            )
            if not has_abac:
                findings.append(
                    _make_finding(
                        "ZTID-010",
                        file_path,
                        line,
                        resource,
                        "Sensitive IAM/ABAC policy lacks principal-to-resource attribute tag or claim conditions.",
                        evidence=f"Action={actions[:3]} Condition={cond_str[:80]}",
                    )
                )


def audit_identity_document(
    doc: dict[str, Any],
    file_path: str = "<memory>",
    start_line: int = 1,
) -> list[IdentityFinding]:
    """Evaluate a parsed JSON/YAML document against ZTID-001 through ZTID-020."""
    findings: list[IdentityFinding] = []
    if not isinstance(doc, dict):
        return findings

    kind = str(doc.get("kind", doc.get("type", ""))).strip()
    meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
    res_name = str(
        meta.get("name")
        or doc.get("name")
        or doc.get("service")
        or doc.get("workload")
        or kind
        or Path(file_path).name
    )

    # 1. NIST SP 800-207 PDP Evaluation (ZTID-001, ZTID-020)
    pdp = doc.get("pdp") or doc.get("policy_decision_point") or doc.get("policy_engine")
    if isinstance(pdp, dict):
        enabled = pdp.get("enabled", True)
        mode = str(pdp.get("mode", pdp.get("enforcement_mode", "enforce"))).lower()
        default_dec = str(pdp.get("default_decision", "deny")).lower()
        fail_open = bool(pdp.get("fail_open", False))
        if enabled is False or mode in ("audit", "audit_only", "permissive", "disabled", "monitor") or default_dec == "allow" or fail_open:
            findings.append(
                _make_finding(
                    "ZTID-001",
                    file_path,
                    start_line,
                    f"{res_name}:pdp",
                    (
                        f"PDP misconfiguration (enabled={enabled}, mode={mode}, "
                        f"default_decision={default_dec}, fail_open={fail_open})."
                    ),
                    evidence=f"mode={mode} default_decision={default_dec} fail_open={fail_open}",
                )
            )
        audit_log = pdp.get("pdp_audit_logging", pdp.get("audit_logging", True))
        retention = pdp.get("audit_retention_days")
        if audit_log is False or (isinstance(retention, (int, float)) and retention < 365):
            findings.append(
                _make_finding(
                    "ZTID-020",
                    file_path,
                    start_line,
                    f"{res_name}:pdp_telemetry",
                    f"PDP audit logging disabled or retention below 365 days (enabled={audit_log}, retention={retention}).",
                    evidence=f"pdp_audit_logging={audit_log} audit_retention_days={retention}",
                )
            )

    # Top-level telemetry block check (ZTID-020)
    telemetry = doc.get("telemetry") or doc.get("identity_audit")
    if isinstance(telemetry, dict):
        pdp_log = telemetry.get("pdp_audit_logging", telemetry.get("enabled", True))
        retention = telemetry.get("audit_retention_days", telemetry.get("retention_days"))
        if pdp_log is False or (isinstance(retention, (int, float)) and retention < 365):
            findings.append(
                _make_finding(
                    "ZTID-020",
                    file_path,
                    start_line,
                    f"{res_name}:telemetry",
                    f"Identity audit telemetry disabled or retention < 365 days (enabled={pdp_log}, retention={retention}).",
                    evidence=f"enabled={pdp_log} retention_days={retention}",
                )
            )

    # 2. SPIFFE / SPIRE Workload Identity & SVID TTLs (ZTID-002, 003, 004, 014, 018, 019)
    spire = doc.get("spire") or doc.get("spiffe") or (doc if kind in ("SpireConfig", "ClusterSPIFFEID", "SpireEntry") else None)
    if isinstance(spire, dict):
        spiffe_ids: list[str] = []
        if "spiffe_id" in spire:
            spiffe_ids.append(str(spire["spiffe_id"]))
        if "spiffeIDTemplate" in spire:
            spiffe_ids.append(str(spire["spiffeIDTemplate"]))
        trust_domain = spire.get("trust_domain")
        if trust_domain is not None:
            td = str(trust_domain).strip()
            if not td or "*" in td or td in ("example.org", "example.com", "local", "default"):
                findings.append(
                    _make_finding(
                        "ZTID-002",
                        file_path,
                        start_line,
                        f"{res_name}:spiffe",
                        f"Invalid or placeholder SPIFFE trust domain '{td}'.",
                        evidence=f"trust_domain={td}",
                    )
                )
        for sid in spiffe_ids:
            if "*" in sid or "example.org" in sid or not _SPIFFE_RE.match(sid):
                findings.append(
                    _make_finding(
                        "ZTID-002",
                        file_path,
                        start_line,
                        f"{res_name}:spiffe",
                        f"Invalid or wildcard SPIFFE ID '{sid}'.",
                        evidence=f"spiffe_id={sid}",
                    )
                )

        x509_raw = spire.get("default_x509_svid_ttl", spire.get("svid_ttl_seconds", spire.get("x509_svid_ttl")))
        x509_sec = parse_duration_seconds(x509_raw)
        if x509_sec is not None and x509_sec > 3600:
            findings.append(
                _make_finding(
                    "ZTID-003",
                    file_path,
                    start_line,
                    f"{res_name}:spire_x509",
                    f"SPIRE X.509-SVID TTL {x509_sec}s exceeds Zero-Trust maximum of 3600s.",
                    evidence=f"x509_svid_ttl={x509_raw}",
                )
            )

        jwt_raw = spire.get("default_jwt_svid_ttl", spire.get("jwt_svid_ttl_seconds", spire.get("jwt_svid_ttl")))
        jwt_sec = parse_duration_seconds(jwt_raw)
        if jwt_sec is not None and jwt_sec > 300:
            findings.append(
                _make_finding(
                    "ZTID-004",
                    file_path,
                    start_line,
                    f"{res_name}:spire_jwt",
                    f"SPIRE JWT-SVID TTL {jwt_sec}s exceeds Zero-Trust maximum of 300s.",
                    evidence=f"jwt_svid_ttl={jwt_raw}",
                )
            )

        # ZTID-014: Node / Hardware attestation
        attestor = str(spire.get("node_attestor", spire.get("attestation_method", ""))).lower()
        hw_attest = spire.get("hardware_attestation", spire.get("tpm_backed"))
        if attestor in ("join_token", "static_token", "none", "insecure") or hw_attest is False:
            findings.append(
                _make_finding(
                    "ZTID-014",
                    file_path,
                    start_line,
                    f"{res_name}:attestation",
                    f"Weak node attestation configured (node_attestor={attestor or 'unset'}, hardware_attestation={hw_attest}).",
                    evidence=f"node_attestor={attestor} hardware_attestation={hw_attest}",
                )
            )

        # ZTID-018: Upstream CA / Signing Key Rotation
        ca_rot = spire.get("ca_rotation_days")
        key_rot = spire.get("key_rotation_enabled")
        if key_rot is False or (isinstance(ca_rot, (int, float)) and ca_rot > 90):
            findings.append(
                _make_finding(
                    "ZTID-018",
                    file_path,
                    start_line,
                    f"{res_name}:ca_rotation",
                    f"SPIRE CA / signing key rotation policy is weak (key_rotation_enabled={key_rot}, ca_rotation_days={ca_rot}).",
                    evidence=f"key_rotation_enabled={key_rot} ca_rotation_days={ca_rot}",
                )
            )

        # ZTID-019: Digest / Binary Hash Attestation in Workload Selectors
        selectors = [str(s) for s in _as_list(spire.get("selectors"))]
        digest_attest = spire.get("digest_attestation")
        if digest_attest is False or (
            selectors
            and not any(
                tok in s.lower() for s in selectors for tok in ("digest", "sha256", "binary-hash")
            )
        ):
            findings.append(
                _make_finding(
                    "ZTID-019",
                    file_path,
                    start_line,
                    f"{res_name}:selectors",
                    "Workload identity selectors omit immutable container image digest or binary SHA-256 hash.",
                    evidence=f"selectors={selectors[:4]} digest_attestation={digest_attest}",
                )
            )

    # 3. Kubernetes Workloads, ServiceAccounts, Secrets & RBAC (ZTID-005, 006, 008, 013)
    if kind == "Secret" and str(doc.get("type", "")) == "kubernetes.io/service-account-token":
        findings.append(
            _make_finding(
                "ZTID-005",
                file_path,
                start_line,
                f"Secret/{res_name}",
                "Legacy non-expiring kubernetes.io/service-account-token Secret detected.",
                evidence="type=kubernetes.io/service-account-token",
            )
        )

    if kind == "ServiceAccount":
        if doc.get("automountServiceAccountToken") is True:
            findings.append(
                _make_finding(
                    "ZTID-005",
                    file_path,
                    start_line,
                    f"ServiceAccount/{res_name}",
                    "ServiceAccount sets automountServiceAccountToken: true instead of explicit opt-in projected tokens.",
                    evidence="automountServiceAccountToken=true",
                )
            )

    if kind in ("Pod", "Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob"):
        spec = doc.get("spec") if isinstance(doc.get("spec"), dict) else {}
        if kind in ("Deployment", "StatefulSet", "DaemonSet", "Job"):
            tpl = spec.get("template") if isinstance(spec.get("template"), dict) else {}
            pod_spec = tpl.get("spec") if isinstance(tpl.get("spec"), dict) else {}
        elif kind == "CronJob":
            jt = spec.get("jobTemplate") if isinstance(spec.get("jobTemplate"), dict) else {}
            jspec = jt.get("spec") if isinstance(jt.get("spec"), dict) else {}
            tpl = jspec.get("template") if isinstance(jspec.get("template"), dict) else {}
            pod_spec = tpl.get("spec") if isinstance(tpl.get("spec"), dict) else {}
        else:
            pod_spec = spec

        sa_name = str(pod_spec.get("serviceAccountName", pod_spec.get("serviceAccount", "")))
        if sa_name == "default":
            findings.append(
                _make_finding(
                    "ZTID-013",
                    file_path,
                    start_line,
                    f"{kind}/{res_name}",
                    "Workload uses the shared 'default' Kubernetes ServiceAccount.",
                    evidence="serviceAccountName=default",
                )
            )

        volumes = _as_list(pod_spec.get("volumes"))
        has_projected_sa_token = False
        for vol in volumes:
            if not isinstance(vol, dict):
                continue
            proj = vol.get("projected")
            if not isinstance(proj, dict):
                continue
            for src in _as_list(proj.get("sources")):
                if isinstance(src, dict) and isinstance(src.get("serviceAccountToken"), dict):
                    has_projected_sa_token = True
                    sat = src["serviceAccountToken"]
                    aud = str(sat.get("audience", "")).strip()
                    exp = parse_duration_seconds(sat.get("expirationSeconds"))
                    if not aud or aud == "*" or (exp is not None and exp > 3600) or exp is None:
                        findings.append(
                            _make_finding(
                                "ZTID-006",
                                file_path,
                                start_line,
                                f"{kind}/{res_name}",
                                f"Projected OIDC token has missing/wildcard audience ('{aud}') or expirationSeconds > 3600 ({exp}).",
                                evidence=f"audience={aud} expirationSeconds={exp}",
                            )
                        )

        automount = pod_spec.get("automountServiceAccountToken")
        if automount is True and not has_projected_sa_token:
            findings.append(
                _make_finding(
                    "ZTID-005",
                    file_path,
                    start_line,
                    f"{kind}/{res_name}",
                    "Pod mounts default ServiceAccount token automatically without bounded projected token volume.",
                    evidence="automountServiceAccountToken=true",
                )
            )

    if kind in ("Role", "ClusterRole"):
        for rule in _as_list(doc.get("rules")):
            if not isinstance(rule, dict):
                continue
            verbs = [str(v) for v in _as_list(rule.get("verbs"))]
            resources = [str(r) for r in _as_list(rule.get("resources"))]
            if "*" in verbs or "*" in resources:
                findings.append(
                    _make_finding(
                        "ZTID-008",
                        file_path,
                        start_line,
                        f"{kind}/{res_name}",
                        f"Kubernetes {kind} grants wildcard RBAC verbs={verbs} or resources={resources}.",
                        evidence=f"verbs={verbs} resources={resources}",
                    )
                )

    if kind in ("RoleBinding", "ClusterRoleBinding"):
        for subj in _as_list(doc.get("subjects")):
            if isinstance(subj, dict) and str(subj.get("kind", "")) == "ServiceAccount" and str(subj.get("name", "")) == "default":
                findings.append(
                    _make_finding(
                        "ZTID-013",
                        file_path,
                        start_line,
                        f"{kind}/{res_name}",
                        f"{kind} binds permissions directly to the 'default' ServiceAccount.",
                        evidence="subject=ServiceAccount/default",
                    )
                )

    # 4. OIDC / Workload Identity Federation Config (ZTID-006, 007, 016, 018)
    oidc = doc.get("oidc") or doc.get("workload_identity_federation")
    if isinstance(oidc, dict):
        aud = str(oidc.get("audience", "valid-aud")).strip()
        exp = parse_duration_seconds(oidc.get("token_ttl_seconds", oidc.get("expirationSeconds")))
        if not aud or aud == "*" or (exp is not None and exp > 3600):
            findings.append(
                _make_finding(
                    "ZTID-006",
                    file_path,
                    start_line,
                    f"{res_name}:oidc",
                    f"OIDC workload token config has invalid audience ('{aud}') or TTL > 3600s ({exp}).",
                    evidence=f"audience={aud} ttl={exp}",
                )
            )
        sub_claim = str(oidc.get("subject_claim", oidc.get("sub_pattern", "")))
        if sub_claim and (sub_claim == "*" or sub_claim.endswith(":*") or "repo:*" in sub_claim):
            findings.append(
                _make_finding(
                    "ZTID-016",
                    file_path,
                    start_line,
                    f"{res_name}:oidc_federation",
                    f"OIDC federation subject pattern '{sub_claim}' is overly permissive.",
                    evidence=f"subject_claim={sub_claim}",
                )
            )
        if oidc.get("key_rotation_enabled") is False or (
            isinstance(oidc.get("signing_key_rotation_days"), (int, float))
            and oidc["signing_key_rotation_days"] > 90
        ):
            findings.append(
                _make_finding(
                    "ZTID-018",
                    file_path,
                    start_line,
                    f"{res_name}:oidc_keys",
                    "OIDC signing key rotation is disabled or exceeds 90 days.",
                    evidence=f"key_rotation_enabled={oidc.get('key_rotation_enabled')}",
                )
            )

    # 5. Static Credentials & IAM / ABAC Policies (ZTID-007, 008, 009, 010)
    creds = doc.get("credentials") or doc.get("secrets_management")
    if isinstance(creds, dict):
        if creds.get("static_credentials_enabled") is True or creds.get("long_lived_keys_allowed") is True:
            findings.append(
                _make_finding(
                    "ZTID-007",
                    file_path,
                    start_line,
                    f"{res_name}:credentials",
                    "Static long-lived cloud credentials are enabled instead of short-lived federation.",
                    evidence=f"static_credentials_enabled={creds.get('static_credentials_enabled')}",
                )
            )
        raw_creds_json = json.dumps(creds)
        if _AKIA_RE.search(raw_creds_json):
            findings.append(
                _make_finding(
                    "ZTID-007",
                    file_path,
                    start_line,
                    f"{res_name}:credentials",
                    "Hardcoded AWS static access key identifier detected in configuration.",
                    evidence="AKIA/ASIA key pattern matched",
                )
            )

    if "Statement" in doc or "statements" in doc:
        stmts = _as_list(doc.get("Statement", doc.get("statements")))
        is_trust = bool(doc.get("is_trust_policy", False)) or "trust" in res_name.lower()
        _check_iam_statements(stmts, file_path, start_line, res_name, findings, is_trust_policy=is_trust)

    iam = doc.get("iam") or doc.get("abac")
    if isinstance(iam, dict):
        if iam.get("Statement") or iam.get("statements"):
            _check_iam_statements(
                _as_list(iam.get("Statement", iam.get("statements"))),
                file_path,
                start_line,
                f"{res_name}:iam",
                findings,
                is_trust_policy=False,
            )
        if iam.get("trust_policy") and isinstance(iam["trust_policy"], dict):
            _check_iam_statements(
                _as_list(iam["trust_policy"].get("Statement", iam["trust_policy"].get("statements"))),
                file_path,
                start_line,
                f"{res_name}:trust_policy",
                findings,
                is_trust_policy=True,
            )
        if iam.get("abac_enforced") is False:
            findings.append(
                _make_finding(
                    "ZTID-010",
                    file_path,
                    start_line,
                    f"{res_name}:abac",
                    "Attribute-Based Access Control (ABAC) enforcement is disabled.",
                    evidence="abac_enforced=false",
                )
            )

    # 6. Break-Glass MFA, Session TTL, JIT Approval & Continuous Posture (ZTID-011, 012, 015, 017)
    bg = doc.get("break_glass") or doc.get("privileged_access") or doc.get("admin_access")
    if isinstance(bg, dict):
        mfa_req = bg.get("mfa_required", True)
        mfa_type = str(bg.get("mfa_type", "fido2")).lower()
        standing = bool(bg.get("standing_admin", False))
        phishing_resistant = {"fido2", "webauthn", "hardware_token", "piv", "cac", "passkey_hardware"}
        if mfa_req is False or standing or (mfa_type and mfa_type not in phishing_resistant):
            findings.append(
                _make_finding(
                    "ZTID-011",
                    file_path,
                    start_line,
                    f"{res_name}:break_glass",
                    f"Break-glass/privileged access violates phishing-resistant MFA or zero standing privilege (mfa_required={mfa_req}, mfa_type={mfa_type}, standing_admin={standing}).",
                    evidence=f"mfa_type={mfa_type} standing_admin={standing}",
                )
            )
        sess_ttl = parse_duration_seconds(bg.get("session_ttl_seconds", bg.get("max_session_duration")))
        if sess_ttl is not None and sess_ttl > 3600:
            findings.append(
                _make_finding(
                    "ZTID-012",
                    file_path,
                    start_line,
                    f"{res_name}:break_glass_ttl",
                    f"Privileged session TTL {sess_ttl}s exceeds 3600s boundary.",
                    evidence=f"session_ttl_seconds={sess_ttl}",
                )
            )
        if bg.get("jit_approval_required") is False or bg.get("dual_control_approval") is False:
            findings.append(
                _make_finding(
                    "ZTID-017",
                    file_path,
                    start_line,
                    f"{res_name}:jit_pam",
                    "Privileged elevation lacks mandatory Just-In-Time (JIT) or dual-control approval.",
                    evidence=f"jit_approval_required={bg.get('jit_approval_required')} dual_control_approval={bg.get('dual_control_approval')}",
                )
            )

    posture = doc.get("session_policy") or doc.get("device_posture") or doc.get("continuous_auth")
    if isinstance(posture, dict):
        cont = posture.get("continuous_verification", True)
        dev = posture.get("device_posture_required", True)
        reauth = parse_duration_seconds(posture.get("reauth_interval_seconds"))
        if cont is False or dev is False or (reauth is not None and reauth > 1800):
            findings.append(
                _make_finding(
                    "ZTID-015",
                    file_path,
                    start_line,
                    f"{res_name}:continuous_posture",
                    f"Continuous session/device posture verification is weakened (continuous={cont}, device_posture={dev}, reauth={reauth}).",
                    evidence=f"continuous={cont} device_posture={dev} reauth={reauth}",
                )
            )

    # 7. Non-Human Identity (NHI) Inventory Sprawl (ZTID-013)
    nhi = doc.get("non_human_identities") or doc.get("service_accounts_inventory")
    if isinstance(nhi, dict):
        shared = bool(nhi.get("shared_service_account", False))
        unused_days = nhi.get("max_unused_days", 0)
        sprawl_ratio = nhi.get("identities_per_workload", 1.0)
        if shared or (isinstance(unused_days, (int, float)) and unused_days > 30) or (
            isinstance(sprawl_ratio, (int, float)) and sprawl_ratio > 2.0
        ):
            findings.append(
                _make_finding(
                    "ZTID-013",
                    file_path,
                    start_line,
                    f"{res_name}:nhi_sprawl",
                    f"Non-human identity sprawl detected (shared={shared}, max_unused_days={unused_days}, ratio={sprawl_ratio}).",
                    evidence=f"shared={shared} unused_days={unused_days} ratio={sprawl_ratio}",
                )
            )

    # 8. Standalone Hardware Key / Attestation Block (ZTID-014)
    hw = doc.get("hardware_attestation_policy") or doc.get("key_attestation")
    if isinstance(hw, dict):
        if hw.get("hardware_backed") is False or hw.get("tpm_required") is False:
            findings.append(
                _make_finding(
                    "ZTID-014",
                    file_path,
                    start_line,
                    f"{res_name}:hardware_attestation",
                    "Hardware-backed cryptographic key or TPM node attestation is disabled.",
                    evidence=f"hardware_backed={hw.get('hardware_backed')} tpm_required={hw.get('tpm_required')}",
                )
            )

    return findings


def _audit_hcl_text(text: str, file_path: str) -> list[IdentityFinding]:
    """Scan Terraform HCL (.tf) resources for ZTID identity/IAM violations."""
    findings: list[IdentityFinding] = []
    lines = text.splitlines()
    for lineno, line in enumerate(lines, start=1):
        if re.search(r'resource\s+"aws_iam_access_key"\s+"', line) or _AKIA_RE.search(line):
            findings.append(
                _make_finding(
                    "ZTID-007",
                    file_path,
                    lineno,
                    Path(file_path).name,
                    "Terraform defines a static aws_iam_access_key or embeds an AKIA/ASIA credential.",
                    evidence=line.strip()[:100],
                )
            )
        if re.search(r"max_session_duration\s*=\s*(\d+)", line):
            m = re.search(r"max_session_duration\s*=\s*(\d+)", line)
            if m and int(m.group(1)) > 3600:
                findings.append(
                    _make_finding(
                        "ZTID-012",
                        file_path,
                        lineno,
                        Path(file_path).name,
                        f"Terraform IAM role max_session_duration ({m.group(1)}s) exceeds 3600s.",
                        evidence=line.strip()[:100],
                    )
                )
        if re.search(r'enable_key_rotation\s*=\s*false', line, re.IGNORECASE):
            findings.append(
                _make_finding(
                    "ZTID-018",
                    file_path,
                    lineno,
                    Path(file_path).name,
                    "Terraform KMS/signing key sets enable_key_rotation = false.",
                    evidence=line.strip()[:100],
                )
            )
    # Extract embedded JSON policy heredocs (<<EOF ... EOF)
    for m in re.finditer(r"<<-?(\w+)\s*\n(.*?)\n\s*\1", text, re.DOTALL):
        body = m.group(2).strip()
        if body.startswith("{"):
            try:
                parsed = json.loads(body)
                start_ln = text[: m.start()].count("\n") + 1
                if isinstance(parsed, dict):
                    findings.extend(audit_identity_document(parsed, file_path, start_ln))
            except json.JSONDecodeError:
                pass
    return findings


def audit_identity_file(path: Path) -> list[IdentityFinding]:
    """Audit a single JSON, YAML, or Terraform HCL file."""
    try:
        raw = path.read_bytes()
        text = raw.decode("utf-8", errors="replace")
    except OSError:
        return []

    findings: list[IdentityFinding] = []
    suffix = path.suffix.lower()
    if suffix == ".tf":
        findings.extend(_audit_hcl_text(text, str(path)))
        return findings

    if suffix in (".json", ".yaml", ".yml"):
        docs = parse_structured_documents(text, str(path))
        for sline, doc in docs:
            findings.extend(audit_identity_document(doc, str(path), sline))
        # Also catch bare AKIA credentials in raw YAML/JSON text if not already flagged
        if not any(f.rule_id == "ZTID-007" for f in findings):
            for idx, ln in enumerate(text.splitlines(), start=1):
                if _AKIA_RE.search(ln):
                    findings.append(
                        _make_finding(
                            "ZTID-007",
                            str(path),
                            idx,
                            path.name,
                            "Hardcoded AWS static access key pattern detected in manifest.",
                            evidence="AKIA/ASIA pattern matched",
                        )
                    )
                    break
    return findings


def audit_identity_path(target: str | Path) -> list[IdentityFinding]:
    """Recursively audit a file or directory for ZTID-001..ZTID-020."""
    p = Path(target)
    if not p.exists():
        raise FileNotFoundError(f"Target path not found: {p}")
    if p.is_file():
        return audit_identity_file(p)

    findings: list[IdentityFinding] = []
    supported = {".json", ".yaml", ".yml", ".tf"}
    for child in sorted(p.rglob("*")):
        if child.is_file() and child.suffix.lower() in supported:
            findings.extend(audit_identity_file(child))
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Book162_EN Zero-Trust Identity & Workload Attestation Auditor (ZTID-001..ZTID-020)"
    )
    parser.add_argument("target", help="Target file or directory to audit")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    parser.add_argument(
        "--fail-on",
        choices=["LOW", "MEDIUM", "HIGH", "CRITICAL", "NONE"],
        default="HIGH",
        help="Fail-closed severity threshold (default: HIGH)",
    )
    args = parser.parse_args(argv)

    try:
        findings = audit_identity_path(args.target)
    except (FileNotFoundError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(
            json.dumps(
                {
                    "auditor": "zt_identity_workload_auditor",
                    "rules_supported": len(IDENTITY_RULE_CATALOG),
                    "finding_count": len(findings),
                    "findings": [f.to_dict() for f in findings],
                },
                indent=2,
            )
        )
    else:
        print(f"[ZTID] Scanned {args.target}: {len(findings)} finding(s)")
        for f in findings:
            print(f"  [{f.severity}] {f.rule_id} ({f.file_path}:{f.line}) {f.resource} - {f.message}")

    if args.fail_on != "NONE":
        threshold = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER[f.severity] >= threshold for f in findings):
            return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
