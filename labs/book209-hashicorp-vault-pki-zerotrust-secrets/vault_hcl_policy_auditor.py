#!/usr/bin/env python3
"""
HashiCorp Vault HCL Policy, Auth & Cluster Hardening Auditor (Pillar I)
=======================================================================
Zero-dependency Python 3.11+ deterministic static security auditor for
HashiCorp Vault ACL policies (.hcl), Vault server configurations (vault.hcl),
Terraform Vault provider modules (.tf), and normalized JSON snapshots (.json).

Implements 15 deterministic security rules (VHCL-001 through VHCL-015) aligned
with LS-122 ($129), LS-115 ($799), and tool_262:
  - VHCL-001: Wildcard Global Path ("*", "/*", "+")
  - VHCL-002: Unscoped sudo or root Capability on Broad/Wildcard Paths
  - VHCL-003: Unpinned sys/* Control-Plane Write/Delete/Sudo Access
  - VHCL-004: Unpinned auth/* Mount or Token-Creator Escalation
  - VHCL-005: Missing allowed_parameters/denied_parameters on Sensitive Paths
  - VHCL-006: KV v2 Missing cas_required or Unbounded max_versions
  - VHCL-007: KV v2 Policy Over-Privilege (Mixing data/*, metadata/*, destroy)
  - VHCL-008: AppRole Auth Hardening Deficit (secret_id, CIDRs, num_uses)
  - VHCL-009: OIDC / JWT Auth Role Missing Claim or Audience Pinning
  - VHCL-010: Excessive Token TTL/Max-TTL or Unbounded Periodic Governance
  - VHCL-011: Missing Dual Audit Device Redundancy or log_raw Plaintext Leak
  - VHCL-012: Vault Listener TLS Hardening Failure (tls_disable / < TLS 1.3)
  - VHCL-013: Missing KMS/HSM Auto-Unseal or Non-HA Storage Backend
  - VHCL-014: Vault Server Hardening Directives Missing (raw_storage/sealwrap/ui)
  - VHCL-015: Persistent Root Tokens, Namespace Isolation, or Default Policy Drift

Usage:
  PYTHONDONTWRITEBYTECODE=1 python3 -B vault_hcl_policy_auditor.py \
      --target ./vault_configs --json vault_hcl_report.json
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

TOOL_NAME = "VaultHCLPolicyAuditor"
TOOL_VERSION = "1.0.0"
PILLAR = "PILLAR_I_VAULT_HCL"

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}


@dataclass(frozen=True)
class RuleSpec:
    rule_id: str
    title: str
    severity: str
    category: str
    description: str
    remediation: str
    compliance: tuple[str, ...]
    product_alignment: str = "LS-122 ($129) / tool_262"


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    category: str
    file_path: str
    line: int
    resource: str
    evidence: str
    remediation: str
    compliance: list[str] = field(default_factory=list)
    pillar: str = PILLAR
    product_alignment: str = "LS-122 ($129) / tool_262"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


RULES: dict[str, RuleSpec] = {
    "VHCL-001": RuleSpec(
        rule_id="VHCL-001",
        title="Wildcard Global Vault HCL Policy Path",
        severity="CRITICAL",
        category="HCL_LEAST_PRIVILEGE",
        description=(
            "A Vault ACL policy defines a global wildcard path ('*', '/*', or '+'), "
            "granting unrestricted traversal across secret engines, auth methods, and system endpoints."
        ),
        remediation=(
            "Replace global wildcard paths with explicit mount-scoped, prefix-pinned paths "
            "(for example, 'secret/data/payments/prod/*') paired with minimal capabilities."
        ),
        compliance=("NIST SP 800-207", "SOC 2 CC6.1", "ISO 27001:2022 A.8.2", "PCI-DSS 4.0 Req 7.2", "FedRAMP AC-6"),
    ),
    "VHCL-002": RuleSpec(
        rule_id="VHCL-002",
        title="Unscoped sudo or root Capability in Vault HCL Policy",
        severity="CRITICAL",
        category="HCL_LEAST_PRIVILEGE",
        description=(
            "A Vault ACL policy grants the 'root' capability or assigns 'sudo' to broad, "
            "wildcard, or non-break-glass paths, creating an immediate control-plane takeover vector."
        ),
        remediation=(
            "Eliminate 'root' capabilities from ACL policies and restrict 'sudo' strictly to "
            "audited break-glass roles scoped to exact endpoint paths without wildcards."
        ),
        compliance=("NIST SP 800-207", "SOC 2 CC6.2", "ISO 27001:2022 A.8.2", "PCI-DSS 4.0 Req 7.2", "FedRAMP AC-6"),
    ),
    "VHCL-003": RuleSpec(
        rule_id="VHCL-003",
        title="Unpinned sys/* Control-Plane Write, Delete, or Sudo Access",
        severity="CRITICAL",
        category="CONTROL_PLANE_ISOLATION",
        description=(
            "An ACL policy grants mutating or privileged capabilities on broad sys/* paths "
            "(such as sys/*, sys/policies/*, sys/mounts/*, sys/audit/*, sys/raw/*, or sys/auth/*)."
        ),
        remediation=(
            "Restrict sys/* mutations to automated Terraform CI pipelines using short-lived OIDC "
            "tokens with explicit path pinning and prohibit sys/raw/* access completely."
        ),
        compliance=("NIST SP 800-207", "SOC 2 CC6.1", "ISO 27001:2022 A.8.3", "PCI-DSS 4.0 Req 7.2", "FedRAMP CM-5"),
    ),
    "VHCL-004": RuleSpec(
        rule_id="VHCL-004",
        title="Unpinned auth/* Mount or Unrestricted Token-Creator Escalation",
        severity="HIGH",
        category="CONTROL_PLANE_ISOLATION",
        description=(
            "An ACL policy grants broad create/update/sudo permissions on auth/* or unrestricted "
            "auth/token/create* endpoints, enabling unauthorized role creation or token minting."
        ),
        remediation=(
            "Pin auth/* policies to dedicated role subpaths, require auth/token/create/<role_name> "
            "with explicit token roles, and enforce allowed_parameters/denied_parameters."
        ),
        compliance=("NIST SP 800-207", "SOC 2 CC6.1", "ISO 27001:2022 A.8.5", "PCI-DSS 4.0 Req 8.6", "FedRAMP IA-5"),
    ),
    "VHCL-005": RuleSpec(
        rule_id="VHCL-005",
        title="Missing Parameter Guardrails on Sensitive Vault Write Paths",
        severity="HIGH",
        category="HCL_PARAMETER_CONSTRAINTS",
        description=(
            "A policy grants create or update capabilities on sensitive configuration paths "
            "(auth/*/role/*, pki*/roles/*, database/roles/*, sys/policies/acl/*) without "
            "allowed_parameters or denied_parameters constraints."
        ),
        remediation=(
            "Add explicit allowed_parameters and denied_parameters stanzas to prevent callers "
            "from escalating token_policies, allow_any_name, or TTL ceilings during writes."
        ),
        compliance=("NIST SP 800-207", "SOC 2 CC8.1", "ISO 27001:2022 A.8.9", "FedRAMP AC-6"),
    ),
    "VHCL-006": RuleSpec(
        rule_id="VHCL-006",
        title="KV v2 Missing Check-and-Set (cas_required) or Unbounded Version History",
        severity="HIGH",
        category="KV_V2_GOVERNANCE",
        description=(
            "A KV v2 secret mount lacks cas_required = true or sets max_versions to 0 (unlimited) "
            "or above 20, risking race-condition secret clobbering and excessive historical credential sprawl."
        ),
        remediation=(
            "Configure cas_required = true, set max_versions between 5 and 20, and enforce "
            "delete_version_after (for example, '720h') on every production KV v2 mount."
        ),
        compliance=("SOC 2 CC6.1", "ISO 27001:2022 A.8.10", "PCI-DSS 4.0 Req 3.5", "HIPAA 164.312(a)", "FedRAMP SC-28"),
    ),
    "VHCL-007": RuleSpec(
        rule_id="VHCL-007",
        title="KV v2 Policy Over-Privilege Mixing Data, Metadata, and Destroy Rights",
        severity="HIGH",
        category="KV_V2_GOVERNANCE",
        description=(
            "An ACL policy grants broad KV mount wildcards (e.g., secret/*) or grants destructive "
            "delete/destroy capabilities on KV v2 metadata/destroy paths to application readers."
        ),
        remediation=(
            "Separate KV v2 paths strictly into secret/data/<app>/* (read-only for consumers) "
            "and restrict secret/metadata/* and secret/destroy/* to audited secret-rotation jobs."
        ),
        compliance=("NIST SP 800-207", "SOC 2 CC6.1", "ISO 27001:2022 A.8.3", "PCI-DSS 4.0 Req 7.2"),
    ),
    "VHCL-008": RuleSpec(
        rule_id="VHCL-008",
        title="AppRole Authentication Hardening Deficit",
        severity="HIGH",
        category="AUTH_METHOD_HARDENING",
        description=(
            "An AppRole role disables bind_secret_id, allows unlimited or multi-use SecretIDs "
            "(secret_id_num_uses == 0 or > 1), sets secret_id_ttl > 24h, or omits CIDR bindings."
        ),
        remediation=(
            "Set bind_secret_id = true, secret_id_num_uses = 1, secret_id_ttl <= 15m (max 24h), "
            "and enforce explicit secret_id_bound_cidrs and token_bound_cidrs."
        ),
        compliance=("NIST SP 800-207", "SOC 2 CC6.2", "ISO 27001:2022 A.8.5", "PCI-DSS 4.0 Req 8.6", "FedRAMP IA-5"),
    ),
    "VHCL-009": RuleSpec(
        rule_id="VHCL-009",
        title="OIDC / JWT Auth Role Missing Strict Audience or Claim Pinning",
        severity="HIGH",
        category="AUTH_METHOD_HARDENING",
        description=(
            "A Vault JWT or OIDC auth role omits bound_audiences, lacks bound_claims/bound_subject "
            "pinning, or uses wildcard '*' values in claim matching."
        ),
        remediation=(
            "Pin exact bound_audiences, non-wildcard bound_claims (e.g., repository, ref, job_workflow_ref), "
            "and explicit user_claim on every OIDC/JWT role."
        ),
        compliance=("NIST SP 800-207", "SOC 2 CC6.2", "ISO 27001:2022 A.8.5", "PCI-DSS 4.0 Req 8.4", "FedRAMP IA-2"),
    ),
    "VHCL-010": RuleSpec(
        rule_id="VHCL-010",
        title="Excessive Token TTL, Max-TTL, or Unbounded Periodic Token Governance",
        severity="HIGH",
        category="TOKEN_LIFECYCLE",
        description=(
            "A Vault auth role or token role configures token_ttl > 3600s (1h), token_max_ttl > 86400s (24h), "
            "or creates a periodic token without a bounded token_explicit_max_ttl ceiling."
        ),
        remediation=(
            "Cap workload token_ttl to <= 3600s (ideally 900s-1800s), token_max_ttl to <= 86400s, "
            "and enforce token_explicit_max_ttl on periodic or service tokens."
        ),
        compliance=("NIST SP 800-207", "SOC 2 CC6.1", "ISO 27001:2022 A.8.5", "PCI-DSS 4.0 Req 8.6", "FedRAMP AC-12"),
    ),
    "VHCL-011": RuleSpec(
        rule_id="VHCL-011",
        title="Missing Dual Audit Device Redundancy or Plaintext log_raw Enabled",
        severity="CRITICAL",
        category="AUDIT_LOGGING",
        description=(
            "Vault configures fewer than two independent audit devices (risking complete Vault write "
            "blockage on single sink failure or silent blind spots) or enables log_raw = true."
        ),
        remediation=(
            "Enable at least two independent audit devices (for example, local file + syslog/socket "
            "to immutable SIEM) and strictly enforce log_raw = false."
        ),
        compliance=("SOC 2 CC7.2", "ISO 27001:2022 A.8.15", "PCI-DSS 4.0 Req 10.2", "HIPAA 164.312(b)", "FedRAMP AU-2"),
    ),
    "VHCL-012": RuleSpec(
        rule_id="VHCL-012",
        title="Vault Server Listener TLS Hardening Failure",
        severity="CRITICAL",
        category="TRANSPORT_SECURITY",
        description=(
            "A Vault TCP listener disables TLS (tls_disable = true/1), permits legacy TLS versions "
            "below tls13, omits TLS certificate files, or disables mTLS where required."
        ),
        remediation=(
            "Set tls_disable = false, enforce tls_min_version = 'tls13', configure valid "
            "tls_cert_file and tls_key_file, and enable client certificate verification where applicable."
        ),
        compliance=("NIST SP 800-207", "SOC 2 CC6.7", "ISO 27001:2022 A.8.24", "PCI-DSS 4.0 Req 4.2", "HIPAA 164.312(e)", "FedRAMP SC-8"),
    ),
    "VHCL-013": RuleSpec(
        rule_id="VHCL-013",
        title="Missing Cloud KMS / HSM Auto-Unseal or Non-HA Storage Backend",
        severity="HIGH",
        category="CLUSTER_RESILIENCE",
        description=(
            "A production Vault server configuration lacks a KMS/HSM seal stanza (awskms, gcpckms, "
            "azurekeyvault, pkcs11, transit) or uses non-HA local file/inmem storage."
        ),
        remediation=(
            "Configure Cloud KMS or PKCS#11 HSM Auto-Unseal and deploy Raft Integrated Storage "
            "with TLS-authenticated retry_join peers for HA quorum resilience."
        ),
        compliance=("SOC 2 CC6.1", "ISO 27001:2022 A.8.24", "PCI-DSS 4.0 Req 3.6", "FedRAMP SC-12"),
    ),
    "VHCL-014": RuleSpec(
        rule_id="VHCL-014",
        title="Vault Server Hardening Directives Misconfigured",
        severity="MEDIUM",
        category="SERVER_HARDENING",
        description=(
            "Vault server config enables raw_storage_endpoint = true, sets disable_sealwrap = true, "
            "exposes unguarded public UI without boundary controls, or sets disable_mlock = true on non-Raft storage."
        ),
        remediation=(
            "Set raw_storage_endpoint = false, keep sealwrap enabled (disable_sealwrap = false), "
            "restrict UI behind private network/mTLS ingress, and enforce OS memory locking or encrypted Raft."
        ),
        compliance=("SOC 2 CC6.6", "ISO 27001:2022 A.8.9", "PCI-DSS 4.0 Req 2.2", "FedRAMP CM-6"),
    ),
    "VHCL-015": RuleSpec(
        rule_id="VHCL-015",
        title="Active Standing Root Tokens, Namespace Drift, or Default Policy Over-Privilege",
        severity="HIGH",
        category="GOVERNANCE_HYGIENE",
        description=(
            "Standing root tokens remain active in the cluster, multi-tenant namespaces are not "
            "isolated, or the built-in 'default' policy grants access to secret engines."
        ),
        remediation=(
            "Revoke all standing root tokens immediately after initialization (use generate-root "
            "quorum ceremony only for emergencies), isolate tenants in namespaces, and keep 'default' minimal."
        ),
        compliance=("NIST SP 800-207", "SOC 2 CC6.2", "ISO 27001:2022 A.8.2", "PCI-DSS 4.0 Req 7.2", "FedRAMP AC-6"),
    ),
}


def parse_duration_seconds(value: Any) -> int | None:
    """Parse Vault duration strings ('1h', '30m', '86400s', '7d', '1h30m') or numeric seconds."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return int(value)
    text = str(value).strip().strip('"').strip("'").lower()
    if not text:
        return None
    if text.isdigit():
        return int(text)
    unit_map = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800, "y": 31536000}
    matches = re.findall(r"(\d+)\s*([smhdwy])", text)
    if not matches:
        return None
    reconstructed = "".join(f"{n}{u}" for n, u in matches)
    if reconstructed != re.sub(r"\s+", "", text):
        return None
    return sum(int(n) * unit_map[u] for n, u in matches)


def _strip_hcl_comments(text: str) -> str:
    """Remove #, //, and /* ... */ comments outside double quotes while preserving line count."""
    out_lines: list[str] = []
    in_block = False
    for line in text.splitlines():
        result_chars: list[str] = []
        in_quote = False
        i = 0
        n = len(line)
        while i < n:
            ch = line[i]
            if in_block:
                if ch == "*" and i + 1 < n and line[i + 1] == "/":
                    in_block = False
                    i += 2
                else:
                    i += 1
            elif in_quote:
                result_chars.append(ch)
                if ch == '"' and (i == 0 or line[i - 1] != "\\"):
                    in_quote = False
                i += 1
            else:
                if ch == '"':
                    in_quote = True
                    result_chars.append(ch)
                    i += 1
                elif ch == "#":
                    break
                elif ch == "/" and i + 1 < n and line[i + 1] == "/":
                    break
                elif ch == "/" and i + 1 < n and line[i + 1] == "*":
                    in_block = True
                    i += 2
                else:
                    result_chars.append(ch)
                    i += 1
        out_lines.append("".join(result_chars))
    return "\n".join(out_lines)


def _extract_braced_blocks(text: str, header_pattern: str) -> list[tuple[re.Match[str], str, int]]:
    """Extract balanced { ... } blocks matching header_pattern with 1-based start line."""
    blocks: list[tuple[re.Match[str], str, int]] = []
    pattern = re.compile(header_pattern, re.MULTILINE)
    pos = 0
    while True:
        m = pattern.search(text, pos)
        if not m:
            break
        brace_idx = text.find("{", m.end() - 1)
        if brace_idx == -1:
            pos = m.end()
            continue
        depth = 0
        in_quote = False
        i = brace_idx
        while i < len(text):
            ch = text[i]
            if ch == '"' and (i == 0 or text[i - 1] != "\\"):
                in_quote = not in_quote
            elif not in_quote:
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 0:
                        body = text[brace_idx + 1 : i]
                        line_no = text.count("\n", 0, m.start()) + 1
                        blocks.append((m, body, line_no))
                        pos = i + 1
                        break
            i += 1
        else:
            break
    return blocks


def _extract_hcl_string_list(body: str, key: str) -> list[str] | None:
    m = re.search(rf"\b{re.escape(key)}\s*=\s*\[([^\]]*)\]", body, re.DOTALL)
    if not m:
        return None
    return re.findall(r'"([^"]*)"', m.group(1))


def _extract_hcl_scalar(body: str, key: str) -> str | None:
    m = re.search(rf'\b{re.escape(key)}\s*=\s*("[^"]*"|[^\s\n#]+)', body)
    if not m:
        return None
    return m.group(1).strip().strip('"')


def _extract_hcl_bool(body: str, key: str) -> bool | None:
    val = _extract_hcl_scalar(body, key)
    if val is None:
        return None
    low = val.lower()
    if low in ("true", "1"):
        return True
    if low in ("false", "0"):
        return False
    return None


def _extract_hcl_int(body: str, key: str) -> int | None:
    val = _extract_hcl_scalar(body, key)
    if val is None:
        return None
    try:
        return int(val)
    except ValueError:
        return None


def _make_finding(
    rule_id: str,
    file_path: str,
    line: int,
    resource: str,
    evidence: str,
) -> Finding:
    spec = RULES[rule_id]
    return Finding(
        rule_id=spec.rule_id,
        title=spec.title,
        severity=spec.severity,
        category=spec.category,
        file_path=file_path,
        line=max(1, line),
        resource=resource,
        evidence=evidence,
        remediation=spec.remediation,
        compliance=list(spec.compliance),
        pillar=PILLAR,
        product_alignment=spec.product_alignment,
    )


def _audit_policy_stanza(
    path_expr: str,
    capabilities: list[str],
    has_param_guard: bool,
    policy_name: str,
    file_path: str,
    line: int,
    findings: list[Finding],
) -> None:
    """Evaluate a single Vault ACL policy path stanza against VHCL-001..005, 007, 015."""
    p = path_expr.strip().lstrip("/")
    raw_p = path_expr.strip()
    caps = {c.lower() for c in capabilities}
    mutating = bool(caps & {"create", "update", "delete", "sudo", "root", "patch"})
    is_deny_only = caps == {"deny"}

    if is_deny_only:
        return

    # VHCL-001: Wildcard global path
    if raw_p in ("*", "/*", "+", "/+") or p in ("*", "+"):
        findings.append(
            _make_finding(
                "VHCL-001",
                file_path,
                line,
                f"policy:{policy_name}[{raw_p}]",
                f"Global wildcard path '{raw_p}' with capabilities {sorted(caps)}",
            )
        )

    # VHCL-002: root capability or broad sudo
    if "root" in caps:
        findings.append(
            _make_finding(
                "VHCL-002",
                file_path,
                line,
                f"policy:{policy_name}[{raw_p}]",
                f"Policy assigns forbidden 'root' capability on path '{raw_p}'",
            )
        )
    elif "sudo" in caps and ("*" in raw_p or "+" in raw_p or p.startswith("sys/") or p.startswith("auth/")):
        findings.append(
            _make_finding(
                "VHCL-002",
                file_path,
                line,
                f"policy:{policy_name}[{raw_p}]",
                f"Policy assigns 'sudo' capability on broad/control-plane path '{raw_p}'",
            )
        )

    # VHCL-003: Unpinned sys/* control-plane write/delete/sudo
    sensitive_sys_prefixes = (
        "sys/*",
        "sys/policies/*",
        "sys/mounts/*",
        "sys/auth/*",
        "sys/audit/*",
        "sys/raw",
        "sys/seal",
        "sys/replication/*",
        "sys/plugins/*",
        "sys/config/*",
    )
    if p.startswith("sys/") and (
        p.startswith("sys/raw")
        or (mutating and (any(p == sp or p.startswith(sp.rstrip("*")) and "*" in p for sp in sensitive_sys_prefixes) or p in ("sys/*", "sys/seal")))
    ):
        findings.append(
            _make_finding(
                "VHCL-003",
                file_path,
                line,
                f"policy:{policy_name}[{raw_p}]",
                f"Control-plane sys path '{raw_p}' granted capabilities {sorted(caps)}",
            )
        )

    # VHCL-004: Unpinned auth/* or unrestricted auth/token/create
    if p.startswith("auth/"):
        if (p == "auth/*" or (p.startswith("auth/") and "*" in p and mutating)) and not p.startswith("auth/token/lookup-self"):
            findings.append(
                _make_finding(
                    "VHCL-004",
                    file_path,
                    line,
                    f"policy:{policy_name}[{raw_p}]",
                    f"Unpinned auth path '{raw_p}' with mutating capabilities {sorted(caps)}",
                )
            )
        elif p in ("auth/token/create", "auth/token/create-orphan", "auth/token/create/*") and mutating and not has_param_guard:
            findings.append(
                _make_finding(
                    "VHCL-004",
                    file_path,
                    line,
                    f"policy:{policy_name}[{raw_p}]",
                    f"Unrestricted token minting on '{raw_p}' without role pinning or parameter guards",
                )
            )

    # VHCL-005: Missing allowed_parameters/denied_parameters on sensitive role/policy write paths
    sensitive_write_re = re.compile(
        r"^(auth/[^/]+/role[s]?/|pki[^/]*/roles/|database/roles/|sys/policies/acl/)"
    )
    if sensitive_write_re.match(p) and (caps & {"create", "update"}) and not has_param_guard:
        findings.append(
            _make_finding(
                "VHCL-005",
                file_path,
                line,
                f"policy:{policy_name}[{raw_p}]",
                f"Write access to '{raw_p}' lacks allowed_parameters or denied_parameters guardrails",
            )
        )

    # VHCL-007: KV v2 over-privilege (global secret/* or destroy/metadata mutation)
    if re.match(r"^(secret|kv[^/]*)/\*$", p) and (caps & {"read", "create", "update", "delete", "list", "sudo"}):
        findings.append(
            _make_finding(
                "VHCL-007",
                file_path,
                line,
                f"policy:{policy_name}[{raw_p}]",
                f"Broad KV wildcard '{raw_p}' conflates data/, metadata/, and destroy/ paths",
            )
        )
    elif re.match(r"^(secret|kv[^/]*)/(metadata|destroy|undelete)/", p) and (caps & {"delete", "update", "create"}):
        if "*" in p and not has_param_guard:
            findings.append(
                _make_finding(
                    "VHCL-007",
                    file_path,
                    line,
                    f"policy:{policy_name}[{raw_p}]",
                    f"Broad destructive KV v2 path '{raw_p}' granted {sorted(caps)}",
                )
            )

    # VHCL-015: Default policy modified to grant secret engine reads/writes
    if policy_name.lower() == "default" and not p.startswith(("auth/token/", "cubbyhole/", "sys/wrapping/", "sys/capabilities-self")):
        if caps & {"read", "list", "create", "update", "delete", "sudo"}:
            findings.append(
                _make_finding(
                    "VHCL-015",
                    file_path,
                    line,
                    f"policy:default[{raw_p}]",
                    f"Built-in 'default' policy grants {sorted(caps)} on non-self path '{raw_p}'",
                )
            )


def _audit_policy_hcl_text(
    hcl_text: str,
    policy_name: str,
    file_path: str,
    base_line: int,
    findings: list[Finding],
) -> None:
    cleaned = _strip_hcl_comments(hcl_text)
    blocks = _extract_braced_blocks(cleaned, r'path\s+"([^"]+)"\s*\{')
    for m, body, rel_line in blocks:
        path_expr = m.group(1)
        caps = _extract_hcl_string_list(body, "capabilities") or []
        has_param_guard = bool(
            re.search(r"\b(allowed_parameters|denied_parameters|required_parameters)\s*(?:=\s*)?[\{\[]", body)
        )
        _audit_policy_stanza(
            path_expr=path_expr,
            capabilities=caps,
            has_param_guard=has_param_guard,
            policy_name=policy_name,
            file_path=file_path,
            line=base_line + rel_line - 1,
            findings=findings,
        )


def _audit_vault_server_hcl(cleaned: str, file_path: str, findings: list[Finding]) -> None:
    """Audit HashiCorp Vault server configuration HCL (vault.hcl)."""
    listeners = _extract_braced_blocks(cleaned, r'listener\s+"([^"]+)"\s*\{')
    storages = _extract_braced_blocks(cleaned, r'storage\s+"([^"]+)"\s*\{')
    seals = _extract_braced_blocks(cleaned, r'seal\s+"([^"]+)"\s*\{')

    if not listeners and not storages and not seals:
        return

    # VHCL-012: Listener TLS hardening
    for m, body, line_no in listeners:
        ltype = m.group(1).lower()
        tls_disable = _extract_hcl_bool(body, "tls_disable")
        tls_min = (_extract_hcl_scalar(body, "tls_min_version") or "").lower()
        tls_cert = _extract_hcl_scalar(body, "tls_cert_file")
        tls_key = _extract_hcl_scalar(body, "tls_key_file")

        if tls_disable is True:
            findings.append(
                _make_finding(
                    "VHCL-012",
                    file_path,
                    line_no,
                    f"listener.{ltype}",
                    "Vault listener sets tls_disable = true (cleartext HTTP API exposed)",
                )
            )
        else:
            weak_tls = tls_min in ("tls10", "tls11", "tls12", "ssl3", "")
            if tls_min and tls_min != "tls13":
                findings.append(
                    _make_finding(
                        "VHCL-012",
                        file_path,
                        line_no,
                        f"listener.{ltype}",
                        f"Vault listener tls_min_version='{tls_min}' is below required 'tls13'",
                    )
                )
            elif not tls_min and (not tls_cert or not tls_key):
                findings.append(
                    _make_finding(
                        "VHCL-012",
                        file_path,
                        line_no,
                        f"listener.{ltype}",
                        "Vault listener omits tls_min_version='tls13' and explicit TLS cert/key files",
                    )
                )
            elif weak_tls and tls_min == "":
                findings.append(
                    _make_finding(
                        "VHCL-012",
                        file_path,
                        line_no,
                        f"listener.{ltype}",
                        "Vault listener omits explicit tls_min_version = 'tls13'",
                    )
                )

    # VHCL-013: Auto-unseal KMS/HSM & HA storage backend
    ha_storages = {"raft", "consul", "dynamodb", "spanner", "cockroachdb", "postgresql", "gcs", "s3"}
    storage_types = [m.group(1).lower() for m, _, _ in storages]
    for m, _, line_no in storages:
        stype = m.group(1).lower()
        if stype in ("file", "inmem"):
            findings.append(
                _make_finding(
                    "VHCL-013",
                    file_path,
                    line_no,
                    f"storage.{stype}",
                    f"Non-HA storage backend '{stype}' configured in production Vault server HCL",
                )
            )
    kms_seal_types = {"awskms", "gcpckms", "azurekeyvault", "pkcs11", "transit", "ocikms", "alicloudkms", "kmip"}
    seal_types = {m.group(1).lower() for m, _, _ in seals}
    if storages and not (seal_types & kms_seal_types):
        first_line = storages[0][2]
        findings.append(
            _make_finding(
                "VHCL-013",
                file_path,
                first_line,
                "seal.shamir_default",
                "Missing Cloud KMS or HSM Auto-Unseal stanza (falling back to manual Shamir unseal)",
            )
        )

    # VHCL-014: Server hardening directives
    raw_storage = _extract_hcl_bool(cleaned, "raw_storage_endpoint")
    if raw_storage is True:
        line_no = cleaned[: cleaned.find("raw_storage_endpoint")].count("\n") + 1
        findings.append(
            _make_finding(
                "VHCL-014",
                file_path,
                line_no,
                "server.raw_storage_endpoint",
                "raw_storage_endpoint = true exposes encrypted barrier storage API",
            )
        )
    disable_sealwrap = _extract_hcl_bool(cleaned, "disable_sealwrap")
    if disable_sealwrap is True:
        line_no = cleaned[: cleaned.find("disable_sealwrap")].count("\n") + 1
        findings.append(
            _make_finding(
                "VHCL-014",
                file_path,
                line_no,
                "server.disable_sealwrap",
                "disable_sealwrap = true weakens FIPS/KMS critical security parameter wrapping",
            )
        )
    disable_mlock = _extract_hcl_bool(cleaned, "disable_mlock")
    if disable_mlock is True and "raft" not in storage_types:
        line_no = cleaned[: cleaned.find("disable_mlock")].count("\n") + 1
        findings.append(
            _make_finding(
                "VHCL-014",
                file_path,
                line_no,
                "server.disable_mlock",
                "disable_mlock = true without Raft integrated storage risks secret memory swapping to disk",
            )
        )
    ui_enabled = _extract_hcl_bool(cleaned, "ui")
    if ui_enabled is True:
        for m, body, line_no in listeners:
            addr = _extract_hcl_scalar(body, "address") or ""
            if addr.startswith("0.0.0.0") and _extract_hcl_bool(body, "tls_require_and_verify_client_cert") is not True:
                findings.append(
                    _make_finding(
                        "VHCL-014",
                        file_path,
                        line_no,
                        "server.ui",
                        f"Vault UI enabled on wildcard address '{addr}' without client-cert/mTLS restriction",
                    )
                )


def _audit_terraform_vault_hcl(cleaned: str, file_path: str, findings: list[Finding]) -> None:
    """Audit Terraform Vault provider resources in .tf files."""
    resources = _extract_braced_blocks(cleaned, r'resource\s+"(vault_[^"]+)"\s+"([^"]+)"\s*\{')
    audit_devices: list[tuple[str, int, str]] = []

    for m, body, line_no in resources:
        rtype = m.group(1)
        rname = m.group(2)
        res_id = f"{rtype}.{rname}"

        # Policy resources (inline heredoc or quoted)
        if rtype == "vault_policy":
            policy_name = _extract_hcl_scalar(body, "name") or rname
            heredoc = re.search(r"policy\s*=\s*<<-?([A-Za-z0-9_]+)\s*\n(.*?)\n\s*\1", body, re.DOTALL)
            if heredoc:
                inner_offset = body[: heredoc.start(2)].count("\n")
                _audit_policy_hcl_text(heredoc.group(2), policy_name, file_path, line_no + inner_offset, findings)

        # KV v2 mount / config (VHCL-006)
        elif rtype == "vault_kv_secret_backend_v2":
            cas_req = _extract_hcl_bool(body, "cas_required")
            max_ver = _extract_hcl_int(body, "max_versions")
            del_after = parse_duration_seconds(_extract_hcl_scalar(body, "delete_version_after"))
            issues: list[str] = []
            if cas_req is not True:
                issues.append("cas_required != true")
            if max_ver is None or max_ver == 0 or max_ver > 20:
                issues.append(f"max_versions={max_ver} (must be 1..20)")
            if del_after is None or del_after == 0:
                issues.append("delete_version_after unset")
            if issues:
                findings.append(
                    _make_finding("VHCL-006", file_path, line_no, res_id, "; ".join(issues))
                )

        # AppRole auth role (VHCL-008 & VHCL-010)
        elif rtype == "vault_approle_auth_backend_role":
            bind_sid = _extract_hcl_bool(body, "bind_secret_id")
            sid_uses = _extract_hcl_int(body, "secret_id_num_uses")
            sid_ttl = parse_duration_seconds(_extract_hcl_scalar(body, "secret_id_ttl"))
            sid_cidrs = _extract_hcl_string_list(body, "secret_id_bound_cidrs")
            tok_cidrs = _extract_hcl_string_list(body, "token_bound_cidrs")
            issues = []
            if bind_sid is False:
                issues.append("bind_secret_id=false")
            if sid_uses is None or sid_uses == 0 or sid_uses > 1:
                issues.append(f"secret_id_num_uses={sid_uses} (must be 1)")
            if sid_ttl is None or sid_ttl == 0 or sid_ttl > 86400:
                issues.append(f"secret_id_ttl={sid_ttl}s exceeds 86400s")
            if not sid_cidrs and not tok_cidrs:
                issues.append("missing secret_id_bound_cidrs/token_bound_cidrs")
            if issues:
                findings.append(
                    _make_finding("VHCL-008", file_path, line_no, res_id, "; ".join(issues))
                )
            _check_token_ttls(body, res_id, file_path, line_no, findings)

        # JWT / OIDC auth role (VHCL-009 & VHCL-010)
        elif rtype == "vault_jwt_auth_backend_role":
            bound_aud = _extract_hcl_string_list(body, "bound_audiences")
            bound_sub = _extract_hcl_scalar(body, "bound_subject")
            has_claims = bool(re.search(r"\bbound_claims\s*=\s*\{", body))
            wildcard_claim = bool(re.search(r'bound_claims\s*=\s*\{[^}]*"\*"', body, re.DOTALL))
            issues = []
            if not bound_aud or "*" in bound_aud:
                issues.append("bound_audiences missing or wildcard")
            if not has_claims and not bound_sub:
                issues.append("missing bound_claims and bound_subject")
            if wildcard_claim or bound_sub == "*":
                issues.append("wildcard '*' in bound_claims/bound_subject")
            if issues:
                findings.append(
                    _make_finding("VHCL-009", file_path, line_no, res_id, "; ".join(issues))
                )
            _check_token_ttls(body, res_id, file_path, line_no, findings)

        # Token auth backend role (VHCL-010)
        elif rtype == "vault_token_auth_backend_role":
            _check_token_ttls(body, res_id, file_path, line_no, findings)

        # Audit device (VHCL-011)
        elif rtype == "vault_audit":
            atype = (_extract_hcl_scalar(body, "type") or "unknown").lower()
            audit_devices.append((res_id, line_no, atype))
            log_raw = _extract_hcl_bool(body, "log_raw")
            if log_raw is True:
                findings.append(
                    _make_finding(
                        "VHCL-011",
                        file_path,
                        line_no,
                        res_id,
                        "vault_audit enables log_raw = true (plaintext secret leakage to audit logs)",
                    )
                )

    if len(audit_devices) == 1:
        res_id, line_no, atype = audit_devices[0]
        findings.append(
            _make_finding(
                "VHCL-011",
                file_path,
                line_no,
                res_id,
                f"Only 1 audit device ('{atype}') configured; minimum 2 independent sinks required",
            )
        )


def _check_token_ttls(
    body: str,
    res_id: str,
    file_path: str,
    line_no: int,
    findings: list[Finding],
) -> None:
    tok_ttl = parse_duration_seconds(_extract_hcl_scalar(body, "token_ttl"))
    tok_max = parse_duration_seconds(_extract_hcl_scalar(body, "token_max_ttl"))
    tok_period = parse_duration_seconds(_extract_hcl_scalar(body, "token_period"))
    tok_exp_max = parse_duration_seconds(_extract_hcl_scalar(body, "token_explicit_max_ttl"))
    issues: list[str] = []
    if tok_ttl is not None and tok_ttl > 3600:
        issues.append(f"token_ttl={tok_ttl}s exceeds 3600s")
    if tok_max is not None and tok_max > 86400:
        issues.append(f"token_max_ttl={tok_max}s exceeds 86400s")
    if tok_period and tok_period > 0 and (tok_exp_max is None or tok_exp_max == 0):
        issues.append(f"periodic token (period={tok_period}s) lacks token_explicit_max_ttl")
    if issues:
        findings.append(_make_finding("VHCL-010", file_path, line_no, res_id, "; ".join(issues)))


def audit_hcl_text(content: str, file_path: str) -> list[Finding]:
    """Audit raw Vault HCL policy, server config, or Terraform Vault .tf text."""
    findings: list[Finding] = []
    cleaned = _strip_hcl_comments(content)
    fname = Path(file_path).name

    # Standalone Vault policy .hcl
    if re.search(r'^\s*path\s+"[^"]+"\s*\{', cleaned, re.MULTILINE):
        policy_name = Path(file_path).stem
        _audit_policy_hcl_text(content, policy_name, file_path, 1, findings)

    # Vault server HCL
    if re.search(r'^\s*(listener|storage|seal)\s+"[^"]+"\s*\{', cleaned, re.MULTILINE):
        _audit_vault_server_hcl(cleaned, file_path, findings)

    # Terraform Vault resources
    if 'resource "vault_' in cleaned:
        _audit_terraform_vault_hcl(cleaned, file_path, findings)

    return findings


def audit_json_data(data: Any, file_path: str) -> list[Finding]:
    """Audit normalized JSON Vault policy/auth/server/governance inventory."""
    findings: list[Finding] = []
    if not isinstance(data, dict):
        return findings

    # 1. Policies list or dict
    policies = data.get("vault_policies") or data.get("policies")
    if isinstance(policies, list):
        for idx, pol in enumerate(policies, start=1):
            if not isinstance(pol, dict):
                continue
            pname = str(pol.get("name", f"policy_{idx}"))
            if isinstance(pol.get("hcl"), str):
                _audit_policy_hcl_text(pol["hcl"], pname, file_path, idx, findings)
            elif isinstance(pol.get("paths"), list):
                for p_entry in pol["paths"]:
                    if not isinstance(p_entry, dict):
                        continue
                    has_guard = bool(
                        p_entry.get("allowed_parameters")
                        or p_entry.get("denied_parameters")
                        or p_entry.get("required_parameters")
                    )
                    _audit_policy_stanza(
                        path_expr=str(p_entry.get("path", "")),
                        capabilities=[str(c) for c in p_entry.get("capabilities", [])],
                        has_param_guard=has_guard,
                        policy_name=pname,
                        file_path=file_path,
                        line=idx,
                        findings=findings,
                    )

    # 2. KV v2 mounts (VHCL-006)
    kv_mounts = data.get("kv_v2_mounts") or data.get("kv_mounts") or []
    if isinstance(kv_mounts, list):
        for idx, kv in enumerate(kv_mounts, start=1):
            if not isinstance(kv, dict):
                continue
            mount = str(kv.get("mount", kv.get("path", f"kv_{idx}")))
            cas = kv.get("cas_required")
            max_ver = kv.get("max_versions")
            del_after = parse_duration_seconds(kv.get("delete_version_after"))
            issues: list[str] = []
            if cas is not True:
                issues.append("cas_required != true")
            if max_ver is None or not isinstance(max_ver, int) or max_ver == 0 or max_ver > 20:
                issues.append(f"max_versions={max_ver} (must be 1..20)")
            if del_after is None or del_after == 0:
                issues.append("delete_version_after unset")
            if issues:
                findings.append(_make_finding("VHCL-006", file_path, idx, f"kv_v2:{mount}", "; ".join(issues)))

    # 3. AppRole roles (VHCL-008, VHCL-010)
    approles = data.get("approle_roles") or []
    if isinstance(approles, list):
        for idx, role in enumerate(approles, start=1):
            if not isinstance(role, dict):
                continue
            rname = str(role.get("name", f"approle_{idx}"))
            issues = []
            if role.get("bind_secret_id", True) is False:
                issues.append("bind_secret_id=false")
            sid_uses = role.get("secret_id_num_uses")
            if sid_uses is None or sid_uses == 0 or sid_uses > 1:
                issues.append(f"secret_id_num_uses={sid_uses}")
            sid_ttl = parse_duration_seconds(role.get("secret_id_ttl"))
            if sid_ttl is None or sid_ttl == 0 or sid_ttl > 86400:
                issues.append(f"secret_id_ttl={sid_ttl}s")
            if not role.get("secret_id_bound_cidrs") and not role.get("token_bound_cidrs"):
                issues.append("missing CIDR bindings")
            if issues:
                findings.append(_make_finding("VHCL-008", file_path, idx, f"approle:{rname}", "; ".join(issues)))
            _check_json_token_ttls(role, f"approle:{rname}", file_path, idx, findings)

    # 4. OIDC / JWT roles (VHCL-009, VHCL-010)
    jwt_roles = data.get("jwt_roles") or data.get("oidc_roles") or []
    if isinstance(jwt_roles, list):
        for idx, role in enumerate(jwt_roles, start=1):
            if not isinstance(role, dict):
                continue
            rname = str(role.get("name", f"jwt_{idx}"))
            auds = role.get("bound_audiences") or []
            claims = role.get("bound_claims") or {}
            sub = role.get("bound_subject")
            issues = []
            if not auds or "*" in auds:
                issues.append("bound_audiences missing or wildcard")
            if not claims and not sub:
                issues.append("missing bound_claims and bound_subject")
            if sub == "*" or any(v == "*" or (isinstance(v, list) and "*" in v) for v in claims.values()):
                issues.append("wildcard '*' in bound_claims/bound_subject")
            if issues:
                findings.append(_make_finding("VHCL-009", file_path, idx, f"jwt_role:{rname}", "; ".join(issues)))
            _check_json_token_ttls(role, f"jwt_role:{rname}", file_path, idx, findings)

    # 5. Token roles (VHCL-010)
    token_roles = data.get("token_roles") or []
    if isinstance(token_roles, list):
        for idx, role in enumerate(token_roles, start=1):
            if isinstance(role, dict):
                rname = str(role.get("name", f"token_role_{idx}"))
                _check_json_token_ttls(role, f"token_role:{rname}", file_path, idx, findings)

    # 6. Audit devices (VHCL-011)
    if "audit_devices" in data:
        devices = data.get("audit_devices")
        if not isinstance(devices, list) or len(devices) < 2:
            cnt = len(devices) if isinstance(devices, list) else 0
            findings.append(
                _make_finding(
                    "VHCL-011",
                    file_path,
                    1,
                    "sys/audit",
                    f"Only {cnt} audit device(s) enabled; require >= 2 independent sinks",
                )
            )
        if isinstance(devices, list):
            sink_types = set()
            for idx, dev in enumerate(devices, start=1):
                if not isinstance(dev, dict):
                    continue
                dtype = str(dev.get("type", "unknown")).lower()
                sink_types.add(dtype)
                opts = dev.get("options") if isinstance(dev.get("options"), dict) else {}
                log_raw = dev.get("log_raw", opts.get("log_raw"))
                if log_raw is True or str(log_raw).lower() == "true":
                    findings.append(
                        _make_finding(
                            "VHCL-011",
                            file_path,
                            idx,
                            f"sys/audit/{dev.get('path', dtype)}",
                            "Audit device enables log_raw=true leaking plaintext secrets",
                        )
                    )
            if len(devices) >= 2 and len(sink_types) < 2:
                findings.append(
                    _make_finding(
                        "VHCL-011",
                        file_path,
                        1,
                        "sys/audit",
                        f"Audit devices share a single backend type ({sorted(sink_types)}); use two independent sink types",
                    )
                )

    # 7. Server config (VHCL-012, VHCL-013, VHCL-014)
    server = data.get("vault_server") or data.get("server_config")
    if isinstance(server, dict):
        listeners = server.get("listeners") or []
        for idx, lst in enumerate(listeners, start=1):
            if not isinstance(lst, dict):
                continue
            if lst.get("tls_disable") is True:
                findings.append(
                    _make_finding("VHCL-012", file_path, idx, f"listener[{idx}]", "tls_disable=true on Vault listener")
                )
            elif str(lst.get("tls_min_version", "")).lower() != "tls13":
                findings.append(
                    _make_finding(
                        "VHCL-012",
                        file_path,
                        idx,
                        f"listener[{idx}]",
                        f"tls_min_version='{lst.get('tls_min_version', '')}' below 'tls13'",
                    )
                )
        seal_type = str(server.get("seal_type", "")).lower()
        storage_type = str(server.get("storage_type", "")).lower()
        kms_seals = {"awskms", "gcpckms", "azurekeyvault", "pkcs11", "transit", "ocikms", "kmip"}
        if seal_type not in kms_seals:
            findings.append(
                _make_finding(
                    "VHCL-013",
                    file_path,
                    1,
                    "vault_server.seal",
                    f"seal_type='{seal_type or 'shamir'}' lacks KMS/HSM Auto-Unseal",
                )
            )
        if storage_type in ("file", "inmem", ""):
            findings.append(
                _make_finding(
                    "VHCL-013",
                    file_path,
                    1,
                    "vault_server.storage",
                    f"storage_type='{storage_type or 'unspecified'}' is not an HA Raft/cluster backend",
                )
            )
        if server.get("raw_storage_endpoint") is True:
            findings.append(
                _make_finding("VHCL-014", file_path, 1, "vault_server", "raw_storage_endpoint=true enabled")
            )
        if server.get("disable_sealwrap") is True:
            findings.append(
                _make_finding("VHCL-014", file_path, 1, "vault_server", "disable_sealwrap=true enabled")
            )
        if server.get("ui_public_exposed") is True:
            findings.append(
                _make_finding("VHCL-014", file_path, 1, "vault_server", "Vault UI publicly exposed without mTLS/private boundary")
            )

    # 8. Cluster governance hygiene (VHCL-015)
    gov = data.get("vault_governance") or data.get("cluster_governance")
    if isinstance(gov, dict):
        root_cnt = gov.get("active_root_tokens", 0)
        if isinstance(root_cnt, int) and root_cnt > 0:
            findings.append(
                _make_finding(
                    "VHCL-015",
                    file_path,
                    1,
                    "vault_governance.root_tokens",
                    f"{root_cnt} standing root token(s) remain active in production cluster",
                )
            )
        if gov.get("multi_tenant") is True and gov.get("namespaces_enabled") is False:
            findings.append(
                _make_finding(
                    "VHCL-015",
                    file_path,
                    1,
                    "vault_governance.namespaces",
                    "Multi-tenant cluster operates without Vault namespace isolation",
                )
            )
        if gov.get("default_policy_grants_secrets") is True:
            findings.append(
                _make_finding(
                    "VHCL-015",
                    file_path,
                    1,
                    "vault_governance.default_policy",
                    "Built-in 'default' policy modified to grant secret engine access",
                )
            )

    return findings


def _check_json_token_ttls(
    role: dict[str, Any],
    res_id: str,
    file_path: str,
    line_no: int,
    findings: list[Finding],
) -> None:
    ttl = parse_duration_seconds(role.get("token_ttl", role.get("ttl")))
    max_ttl = parse_duration_seconds(role.get("token_max_ttl", role.get("max_ttl")))
    period = parse_duration_seconds(role.get("token_period", role.get("period")))
    exp_max = parse_duration_seconds(role.get("token_explicit_max_ttl", role.get("explicit_max_ttl")))
    issues: list[str] = []
    if ttl is not None and ttl > 3600:
        issues.append(f"token_ttl={ttl}s > 3600s")
    if max_ttl is not None and max_ttl > 86400:
        issues.append(f"token_max_ttl={max_ttl}s > 86400s")
    if period and period > 0 and (exp_max is None or exp_max == 0):
        issues.append(f"periodic token ({period}s) missing token_explicit_max_ttl")
    if issues:
        findings.append(_make_finding("VHCL-010", file_path, line_no, res_id, "; ".join(issues)))


def audit_file(path: Path) -> list[Finding]:
    """Audit a single .hcl, .tf, or .json file."""
    suffix = path.suffix.lower()
    text = path.read_text(encoding="utf-8", errors="replace")
    if suffix in (".hcl", ".tf"):
        return audit_hcl_text(text, str(path))
    if suffix == ".json":
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            return []
        return audit_json_data(data, str(path))
    return []


def audit_target(target: Path) -> list[Finding]:
    """Recursively audit a file or directory for Vault HCL/Terraform/JSON issues."""
    if not target.exists():
        raise FileNotFoundError(f"Target path does not exist: {target}")
    files = [target] if target.is_file() else sorted(
        p for p in target.rglob("*") if p.is_file() and p.suffix.lower() in (".hcl", ".tf", ".json")
    )
    findings: list[Finding] = []
    for f in files:
        findings.extend(audit_file(f))
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="HashiCorp Vault HCL Policy & Cluster Hardening Auditor (VHCL-001..015)")
    parser.add_argument("--target", required=True, help="File or directory containing Vault .hcl, .tf, or .json files")
    parser.add_argument("--json", dest="json_out", help="Optional path to write JSON report")
    parser.add_argument("--fail-on", default="HIGH", choices=list(SEVERITY_ORDER.keys()), help="Fail-closed severity threshold")
    args = parser.parse_args(argv)

    target = Path(args.target)
    if not target.exists():
        print(f"[ERROR] Target path not found: {target}", file=sys.stderr)
        return 2

    findings = audit_target(target)
    report = {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "pillar": PILLAR,
        "product_alignment": "LS-122 ($129) / LS-115 ($799) / tool_262",
        "target": str(target),
        "finding_count": len(findings),
        "findings": [f.to_dict() for f in findings],
    }
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    else:
        print(json.dumps(report, indent=2))

    threshold = SEVERITY_ORDER[args.fail_on]
    if any(SEVERITY_ORDER.get(f.severity, 0) >= threshold for f in findings):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
