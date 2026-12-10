#!/usr/bin/env python3
"""
HashiCorp Vault Kubernetes Auth, CSI, VSO & Workload Identity Auditor (Pillar III)
==================================================================================
Zero-dependency Python 3.11+ deterministic static security auditor for
Kubernetes manifests (.yaml/.yml), Terraform Vault K8s/database modules (.tf),
and normalized Vault Kubernetes integration JSON snapshots (.json).

Implements 15 deterministic security rules (VK8S-001 through VK8S-015) aligned
with LS-122 ($129), LS-115 ($799), and tool_262:
  - VK8S-001: Kubernetes Auth Wildcard bound_service_account_names ("*")
  - VK8S-002: Kubernetes Auth Wildcard bound_service_account_namespaces ("*" / default)
  - VK8S-003: Missing TokenReview Audience Pinning or Static Legacy Reviewer JWT
  - VK8S-004: Vault Agent Injector Missing Memory-Backed tmpfs or Disk Secret Leak
  - VK8S-005: Secrets Store CSI Plaintext K8s Secret Mirror or Missing Rotation Poll
  - VK8S-006: Static Kubernetes Secret Env-Var Exposure or Plaintext Git Secret
  - VK8S-007: Vault Secrets Operator (VSO) Refresh, Restart, or Auth Scope Deficit
  - VK8S-008: Projected ServiceAccount Token Hardening Deficit (automount / > 1h)
  - VK8S-009: SPIFFE / SPIRE Workload Identity URI SAN Deficit or Wildcard Trust
  - VK8S-010: PodSecurity Restricted Standard Violation on Secret-Consuming Pods
  - VK8S-011: Missing NetworkPolicy Isolating Vault Egress (8200) & Blocking IMDS
  - VK8S-012: Kubernetes RBAC Over-Privilege on secrets or serviceaccounts/token
  - VK8S-013: Vault Agent Lease Lifecycle & Revoke-on-Shutdown Hygiene Deficit
  - VK8S-014: Vault Server Deployment Hardening Deficit in Kubernetes (HA/TLS/UI)
  - VK8S-015: Dynamic Database / Cloud Secrets Engine Lease & Revocation Deficit

Usage:
  PYTHONDONTWRITEBYTECODE=1 python3 -B vault_k8s_secrets_auditor.py \
      --target ./k8s_vault_manifests --json vault_k8s_report.json
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

TOOL_NAME = "VaultK8sSecretsAuditor"
TOOL_VERSION = "1.0.0"
PILLAR = "PILLAR_III_VAULT_K8S"

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
IMDS_CIDR_MARKERS = ("169.254.169.254", "169.254.169.254/32")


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
    "VK8S-001": RuleSpec(
        rule_id="VK8S-001",
        title="Kubernetes Auth Role Wildcard bound_service_account_names",
        severity="CRITICAL",
        category="K8S_AUTH_HARDENING",
        description=(
            "A Vault Kubernetes auth role sets bound_service_account_names to ['*'] or omits it, "
            "permitting every ServiceAccount in bound namespaces to obtain the Vault role's secrets."
        ),
        remediation=(
            "Pin bound_service_account_names to exact dedicated application ServiceAccounts "
            "(for example, ['payments-api-sa']) and never use '*' or 'default'."
        ),
        compliance=("NIST SP 800-207", "SOC 2 CC6.1", "ISO 27001:2022 A.8.2", "PCI-DSS 4.0 Req 7.2", "FedRAMP AC-6"),
    ),
    "VK8S-002": RuleSpec(
        rule_id="VK8S-002",
        title="Kubernetes Auth Role Wildcard bound_service_account_namespaces",
        severity="CRITICAL",
        category="K8S_AUTH_HARDENING",
        description=(
            "A Vault Kubernetes auth role sets bound_service_account_namespaces to ['*'] or binds "
            "high-privilege secrets to the shared 'default' namespace, enabling cross-namespace escalation."
        ),
        remediation=(
            "Pin bound_service_account_namespaces to dedicated workload namespaces (e.g., ['payments-prod']) "
            "or use bound_service_account_namespace_selector with strict PodSecurity labels."
        ),
        compliance=("NIST SP 800-207", "SOC 2 CC6.1", "ISO 27001:2022 A.8.3", "PCI-DSS 4.0 Req 7.2", "FedRAMP AC-6"),
    ),
    "VK8S-003": RuleSpec(
        rule_id="VK8S-003",
        title="Missing TokenReview Audience Pinning or Static Legacy Reviewer JWT",
        severity="HIGH",
        category="K8S_AUTH_HARDENING",
        description=(
            "Vault Kubernetes auth omits explicit audience pinning on roles/configs or relies on "
            "long-lived static token_reviewer_jwt secrets instead of short-lived projected tokens."
        ),
        remediation=(
            "Configure explicit audience (for example, 'vault') on every Vault Kubernetes auth role "
            "and use short-lived projected TokenRequest JWTs with disable_local_ca_jwt = false."
        ),
        compliance=("NIST SP 800-207", "SOC 2 CC6.2", "ISO 27001:2022 A.8.5", "FedRAMP IA-5"),
    ),
    "VK8S-004": RuleSpec(
        rule_id="VK8S-004",
        title="Vault Agent Injector Missing Memory-Backed tmpfs or Disk Secret Persistence",
        severity="HIGH",
        category="SECRETS_DELIVERY",
        description=(
            "A pod using Vault Agent Injector writes secrets to a persistent volume or standard "
            "disk-backed emptyDir instead of memory-backed tmpfs (medium: Memory), or omits vault-agent tmpfs."
        ),
        remediation=(
            "Keep Vault Agent secret mounts exclusively on memory-backed emptyDir (medium: Memory) "
            "and never render Vault templates into hostPath or persistent block volumes."
        ),
        compliance=("SOC 2 CC6.1", "ISO 27001:2022 A.8.24", "PCI-DSS 4.0 Req 3.5", "HIPAA 164.312(a)"),
    ),
    "VK8S-005": RuleSpec(
        rule_id="VK8S-005",
        title="Secrets Store CSI Mirroring Plaintext K8s Secrets or Missing Rotation Poll",
        severity="HIGH",
        category="SECRETS_DELIVERY",
        description=(
            "A Secrets Store CSI SecretProviderClass mirrors Vault secrets into etcd via secretObjects "
            "without documented etcd KMS encryption, omits audience, or lacks periodic rotation."
        ),
        remediation=(
            "Consume secrets directly from the CSI tmpfs mount without secretObjects mirroring, "
            "pin 'audience' in parameters, and enable Secrets Store CSI rotation polling <= 5m."
        ),
        compliance=("NIST SP 800-207", "SOC 2 CC6.1", "ISO 27001:2022 A.8.24", "PCI-DSS 4.0 Req 3.5"),
    ),
    "VK8S-006": RuleSpec(
        rule_id="VK8S-006",
        title="Static Kubernetes Secret Env-Var Exposure or Plaintext Secret in Git YAML",
        severity="CRITICAL",
        category="SECRETS_DELIVERY",
        description=(
            "A Kubernetes workload injects static Secrets via envFrom/secretRef or secretKeyRef "
            "into process environment variables, or commits a raw kind: Secret manifest with data/stringData."
        ),
        remediation=(
            "Eliminate static kind: Secret YAML from Git and replace secretRef/secretKeyRef env vars "
            "with Vault Agent tmpfs files, Secrets Store CSI volumes, or Vault Secrets Operator dynamic rotation."
        ),
        compliance=("NIST SP 800-207", "SOC 2 CC6.1", "ISO 27001:2022 A.8.12", "PCI-DSS 4.0 Req 3.5", "HIPAA 164.312(a)", "FedRAMP SC-28"),
    ),
    "VK8S-007": RuleSpec(
        rule_id="VK8S-007",
        title="Vault Secrets Operator (VSO) Refresh, Rollout, or Auth Scope Deficit",
        severity="HIGH",
        category="SECRETS_DELIVERY",
        description=(
            "A VSO VaultStaticSecret, VaultDynamicSecret, or VaultPKISecret lacks refreshAfter, "
            "sets refreshAfter > 1h, omits rolloutRestartTargets, or permits cross-namespace VaultAuth."
        ),
        remediation=(
            "Set refreshAfter <= 1h (ideally 5m-15m), bind rolloutRestartTargets for static consumers, "
            "and pin VaultAuth allowedNamespaces strictly to the local namespace."
        ),
        compliance=("NIST SP 800-207", "SOC 2 CC6.1", "ISO 27001:2022 A.8.9", "FedRAMP CM-3"),
    ),
    "VK8S-008": RuleSpec(
        rule_id="VK8S-008",
        title="Projected ServiceAccount Token Hardening Deficit",
        severity="HIGH",
        category="WORKLOAD_IDENTITY",
        description=(
            "A Pod or ServiceAccount enables automountServiceAccountToken unnecessarily or uses "
            "a projected serviceAccountToken volume with expirationSeconds > 3600 or missing audience."
        ),
        remediation=(
            "Set automountServiceAccountToken: false by default and mount an explicit projected "
            "serviceAccountToken with audience: 'vault' and expirationSeconds <= 3600."
        ),
        compliance=("NIST SP 800-207", "SOC 2 CC6.2", "ISO 27001:2022 A.8.5", "FedRAMP IA-5"),
    ),
    "VK8S-009": RuleSpec(
        rule_id="VK8S-009",
        title="SPIFFE / SPIRE Workload Identity URI SAN Deficit or Wildcard Trust Domain",
        severity="HIGH",
        category="WORKLOAD_IDENTITY",
        description=(
            "A service-mesh PKI or JWT identity configuration lacks spiffe:// URI SAN pinning, "
            "uses a wildcard spiffe://* trust domain, or permits unverified cross-domain SVIDs."
        ),
        remediation=(
            "Bind exact SPIFFE IDs (spiffe://<trust-domain>/ns/<namespace>/sa/<service-account>) "
            "in Vault JWT bound_subject and PKI allowed_uri_sans without wildcard trust domains."
        ),
        compliance=("NIST SP 800-207", "SOC 2 CC6.2", "ISO 27001:2022 A.8.5", "FedRAMP IA-3"),
    ),
    "VK8S-010": RuleSpec(
        rule_id="VK8S-010",
        title="PodSecurity Restricted Standard Violation on Secret-Consuming Workloads",
        severity="HIGH",
        category="RUNTIME_ISOLATION",
        description=(
            "A Vault or secret-consuming Pod runs privileged, as root, with writable root filesystem, "
            "allowPrivilegeEscalation != false, missing capabilities.drop=['ALL'], or missing seccompProfile."
        ),
        remediation=(
            "Enforce PodSecurity Restricted: runAsNonRoot: true, readOnlyRootFilesystem: true, "
            "allowPrivilegeEscalation: false, capabilities.drop: ['ALL'], seccompProfile: RuntimeDefault."
        ),
        compliance=("NIST SP 800-207", "SOC 2 CC6.6", "ISO 27001:2022 A.8.9", "PCI-DSS 4.0 Req 2.2", "FedRAMP CM-7"),
    ),
    "VK8S-011": RuleSpec(
        rule_id="VK8S-011",
        title="Missing NetworkPolicy Isolating Vault Egress (8200) and Blocking Cloud IMDS",
        severity="HIGH",
        category="NETWORK_ISOLATION",
        description=(
            "A Kubernetes NetworkPolicy permits unrestricted 0.0.0.0/0 egress without blocking "
            "cloud IMDS (169.254.169.254/32) or fails to restrict egress to Vault port 8200."
        ),
        remediation=(
            "Deploy default-deny egress NetworkPolicies that explicitly block 169.254.169.254/32 "
            "and allow only scoped TCP/8200 traffic to Vault server pods/CIDRs."
        ),
        compliance=("NIST SP 800-207", "SOC 2 CC6.6", "ISO 27001:2022 A.8.22", "PCI-DSS 4.0 Req 1.3", "FedRAMP SC-7"),
    ),
    "VK8S-012": RuleSpec(
        rule_id="VK8S-012",
        title="Kubernetes RBAC Over-Privilege Enabling Secret or Token Harvesting",
        severity="HIGH",
        category="K8S_RBAC_ISOLATION",
        description=(
            "A Kubernetes Role or ClusterRole grants get/list/watch/* on secrets or create on "
            "serviceaccounts/token with wildcard resources or cluster-wide scope."
        ),
        remediation=(
            "Remove secrets read/list/watch and serviceaccounts/token create permissions from "
            "workload Roles/ClusterRoles; delegate credential retrieval strictly through Vault Auth."
        ),
        compliance=("NIST SP 800-207", "SOC 2 CC6.1", "ISO 27001:2022 A.8.2", "PCI-DSS 4.0 Req 7.2", "FedRAMP AC-6"),
    ),
    "VK8S-013": RuleSpec(
        rule_id="VK8S-013",
        title="Vault Agent Lease Renewal & Revoke-on-Shutdown Hygiene Deficit",
        severity="MEDIUM",
        category="LEASE_LIFECYCLE",
        description=(
            "A Vault Agent Injector configuration sets agent-pre-populate-only='true' on dynamic "
            "workloads, disables revoke-on-shutdown, or exposes the agent cache on a non-loopback address."
        ),
        remediation=(
            "Keep continuous Vault Agent sidecar renewal enabled for dynamic secrets, set "
            "vault.hashicorp.com/agent-revoke-on-shutdown: 'true', and bind agent cache to 127.0.0.1 only."
        ),
        compliance=("NIST SP 800-207", "SOC 2 CC6.1", "ISO 27001:2022 A.8.5", "FedRAMP AC-12"),
    ),
    "VK8S-014": RuleSpec(
        rule_id="VK8S-014",
        title="Vault Server Kubernetes Deployment Hardening Deficit (HA Raft / TLS / UI)",
        severity="HIGH",
        category="VAULT_ON_K8S",
        description=(
            "A Vault Kubernetes Helm/StatefulSet deployment runs single-replica without Raft HA, "
            "sets global.tlsDisable=true, or exposes Vault UI via a public LoadBalancer/NodePort service."
        ),
        remediation=(
            "Enable ha.raft.enabled=true with >= 3 replicas, enforce global.tlsDisable=false with "
            "mounted TLS certs, and keep ui.serviceType=ClusterIP behind private mTLS ingress."
        ),
        compliance=("SOC 2 CC6.7", "ISO 27001:2022 A.8.24", "PCI-DSS 4.0 Req 4.2", "FedRAMP SC-8"),
    ),
    "VK8S-015": RuleSpec(
        rule_id="VK8S-015",
        title="Dynamic Database / Cloud Secrets Engine Lease & Revocation Deficit",
        severity="HIGH",
        category="LEASE_LIFECYCLE",
        description=(
            "A dynamic database or cloud secrets role configures default_ttl > 1h or max_ttl > 24h, "
            "omits revocation_statements, or disables lease revocation on pod termination."
        ),
        remediation=(
            "Cap dynamic database/cloud role default_ttl <= 1h and max_ttl <= 24h, define explicit "
            "revocation_statements, and enforce revocation on VSO/Agent shutdown."
        ),
        compliance=("NIST SP 800-207", "SOC 2 CC6.1", "ISO 27001:2022 A.8.5", "PCI-DSS 4.0 Req 8.6", "HIPAA 164.312(a)"),
    ),
}


def parse_duration_seconds(value: Any) -> int | None:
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
    if "".join(f"{n}{u}" for n, u in matches) != re.sub(r"\s+", "", text):
        return None
    return sum(int(n) * unit_map[u] for n, u in matches)


def _make_finding(rule_id: str, file_path: str, line: int, resource: str, evidence: str) -> Finding:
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


# ---------------------------------------------------------------------------
# Pure-Stdlib Multi-Document YAML Subset Parser (Kubernetes Manifests & Helm)
# ---------------------------------------------------------------------------

def _parse_yaml_scalar(raw: str) -> Any:
    s = raw.strip()
    if not s:
        return ""
    if (s.startswith('"') and s.endswith('"')) or (s.startswith("'") and s.endswith("'")):
        return s[1:-1]
    if s.startswith("[") and s.endswith("]"):
        inner = s[1:-1].strip()
        if not inner:
            return []
        return [_parse_yaml_scalar(item) for item in _split_inline_csv(inner)]
    if s.startswith("{") and s.endswith("}"):
        inner = s[1:-1].strip()
        if not inner:
            return {}
        out: dict[str, Any] = {}
        for pair in _split_inline_csv(inner):
            if ":" in pair:
                k, v = pair.split(":", 1)
                out[str(_parse_yaml_scalar(k))] = _parse_yaml_scalar(v)
        return out
    low = s.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if low in ("null", "~"):
        return None
    if re.fullmatch(r"-?\d+", s):
        return int(s)
    if re.fullmatch(r"-?\d+\.\d+", s):
        return float(s)
    return s


def _split_inline_csv(inner: str) -> list[str]:
    items: list[str] = []
    buf: list[str] = []
    in_q: str | None = None
    depth = 0
    for ch in inner:
        if in_q:
            buf.append(ch)
            if ch == in_q:
                in_q = None
        else:
            if ch in ('"', "'"):
                in_q = ch
                buf.append(ch)
            elif ch in ("[", "{"):
                depth += 1
                buf.append(ch)
            elif ch in ("]", "}"):
                depth -= 1
                buf.append(ch)
            elif ch == "," and depth == 0:
                items.append("".join(buf).strip())
                buf = []
            else:
                buf.append(ch)
    if buf:
        items.append("".join(buf).strip())
    return items


def _strip_yaml_comment(line: str) -> str:
    in_q: str | None = None
    for i, ch in enumerate(line):
        if in_q:
            if ch == in_q and (i == 0 or line[i - 1] != "\\"):
                in_q = None
        else:
            if ch in ('"', "'"):
                in_q = ch
            elif ch == "#" and (i == 0 or line[i - 1].isspace()):
                return line[:i].rstrip()
    return line.rstrip()


def _parse_yaml_block(lines: list[tuple[int, str]], start_idx: int, min_indent: int) -> tuple[Any, int]:
    """Recursive indentation-driven YAML parser returning (obj, next_idx)."""
    idx = start_idx
    while idx < len(lines) and not lines[idx][1].strip():
        idx += 1
    if idx >= len(lines):
        return None, idx

    first_line = lines[idx][1]
    first_indent = len(first_line) - len(first_line.lstrip(" "))
    if first_indent < min_indent:
        return None, idx

    stripped = first_line.lstrip(" ")
    if stripped.startswith("- ") or stripped == "-":
        seq: list[Any] = []
        while idx < len(lines):
            raw_line = lines[idx][1]
            if not raw_line.strip():
                idx += 1
                continue
            indent = len(raw_line) - len(raw_line.lstrip(" "))
            if indent < first_indent:
                break
            if indent > first_indent:
                break
            st = raw_line.lstrip(" ")
            if not (st.startswith("- ") or st == "-"):
                break
            rest = st[2:].strip() if st.startswith("- ") else ""
            if not rest:
                idx += 1
                item, idx = _parse_yaml_block(lines, idx, first_indent + 1)
                seq.append(item)
            elif ":" in rest and not rest.startswith(('"', "'", "[", "{")):
                # Inline mapping start on list line: "- key: val"
                k_part, v_part = _split_yaml_kv(rest)
                item_dict: dict[str, Any] = {}
                if v_part is None or v_part == "":
                    idx += 1
                    val, idx = _parse_yaml_block(lines, idx, first_indent + 2)
                    item_dict[k_part] = val
                elif v_part in ("|", ">", "|-", ">-"):
                    idx += 1
                    block_val, idx = _collect_literal_block(lines, idx, first_indent + 2)
                    item_dict[k_part] = block_val
                else:
                    item_dict[k_part] = _parse_yaml_scalar(v_part)
                    idx += 1
                # Parse additional sibling keys indented past "- "
                if idx < len(lines):
                    nxt_line = lines[idx][1]
                    if nxt_line.strip():
                        nxt_indent = len(nxt_line) - len(nxt_line.lstrip(" "))
                        if nxt_indent >= first_indent + 2 and not nxt_line.lstrip(" ").startswith("- "):
                            extra, idx = _parse_yaml_block(lines, idx, first_indent + 2)
                            if isinstance(extra, dict):
                                item_dict.update(extra)
                seq.append(item_dict)
            else:
                seq.append(_parse_yaml_scalar(rest))
                idx += 1
        return seq, idx

    # Mapping block
    mapping: dict[str, Any] = {}
    while idx < len(lines):
        raw_line = lines[idx][1]
        if not raw_line.strip():
            idx += 1
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        if indent < first_indent:
            break
        if indent > first_indent:
            idx += 1
            continue
        st = raw_line.lstrip(" ")
        if st.startswith("- ") or st == "-":
            break
        if ":" not in st:
            idx += 1
            continue
        key, val_part = _split_yaml_kv(st)
        if val_part in ("|", ">", "|-", ">-"):
            idx += 1
            lit, idx = _collect_literal_block(lines, idx, indent + 1)
            mapping[key] = lit
        elif val_part is None or val_part == "":
            idx += 1
            sub, idx = _parse_yaml_block(lines, idx, indent + 1)
            mapping[key] = sub
        else:
            mapping[key] = _parse_yaml_scalar(val_part)
            idx += 1
    return mapping, idx


def _split_yaml_kv(text: str) -> tuple[str, str]:
    in_q: str | None = None
    for i, ch in enumerate(text):
        if in_q:
            if ch == in_q:
                in_q = None
        else:
            if ch in ('"', "'"):
                in_q = ch
            elif ch == ":" and (i + 1 == len(text) or text[i + 1].isspace()):
                key = str(_parse_yaml_scalar(text[:i]))
                val = text[i + 1 :].strip()
                return key, val
    key, _, val = text.partition(":")
    return str(_parse_yaml_scalar(key)), val.strip()


def _collect_literal_block(lines: list[tuple[int, str]], start_idx: int, min_indent: int) -> tuple[str, int]:
    idx = start_idx
    buf: list[str] = []
    block_indent: int | None = None
    while idx < len(lines):
        raw = lines[idx][1]
        if not raw.strip():
            buf.append("")
            idx += 1
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if indent < min_indent:
            break
        if block_indent is None:
            block_indent = indent
        buf.append(raw[min(block_indent, indent) :])
        idx += 1
    return "\n".join(buf).strip(), idx


def parse_yaml_documents(text: str) -> list[tuple[int, dict[str, Any]]]:
    """Parse multi-document YAML text into (start_line, dict) tuples."""
    docs: list[tuple[int, dict[str, Any]]] = []
    current: list[tuple[int, str]] = []
    doc_start = 1

    def flush() -> None:
        if not current:
            return
        parsed, _ = _parse_yaml_block(current, 0, 0)
        if isinstance(parsed, dict) and parsed:
            docs.append((doc_start, parsed))

    for lineno, raw in enumerate(text.splitlines(), start=1):
        stripped = raw.strip()
        if stripped == "---" or stripped.startswith("--- "):
            flush()
            current = []
            doc_start = lineno + 1
            continue
        if stripped == "...":
            flush()
            current = []
            doc_start = lineno + 1
            continue
        cleaned = _strip_yaml_comment(raw)
        if not cleaned.strip():
            continue
        if not current:
            doc_start = lineno
        current.append((lineno, cleaned))
    flush()
    return docs


# ---------------------------------------------------------------------------
# Terraform / HCL Helpers
# ---------------------------------------------------------------------------

def _strip_hcl_comments(text: str) -> str:
    out: list[str] = []
    for line in text.splitlines():
        in_q = False
        buf: list[str] = []
        i = 0
        while i < len(line):
            ch = line[i]
            if ch == '"' and (i == 0 or line[i - 1] != "\\"):
                in_q = not in_q
                buf.append(ch)
                i += 1
            elif not in_q and ch == "#":
                break
            elif not in_q and ch == "/" and i + 1 < len(line) and line[i + 1] == "/":
                break
            else:
                buf.append(ch)
                i += 1
        out.append("".join(buf))
    return "\n".join(out)


def _extract_braced_blocks(text: str, header_pattern: str) -> list[tuple[re.Match[str], str, int]]:
    blocks: list[tuple[re.Match[str], str, int]] = []
    pat = re.compile(header_pattern, re.MULTILINE)
    pos = 0
    while True:
        m = pat.search(text, pos)
        if not m:
            break
        b_idx = text.find("{", m.end() - 1)
        if b_idx == -1:
            pos = m.end()
            continue
        depth = 0
        in_q = False
        i = b_idx
        while i < len(text):
            ch = text[i]
            if ch == '"' and (i == 0 or text[i - 1] != "\\"):
                in_q = not in_q
            elif not in_q:
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 0:
                        blocks.append((m, text[b_idx + 1 : i], text.count("\n", 0, m.start()) + 1))
                        pos = i + 1
                        break
            i += 1
        else:
            break
    return blocks


def _hcl_scalar(body: str, key: str) -> str | None:
    m = re.search(rf'\b{re.escape(key)}\s*=\s*("[^"]*"|[^\s\n#]+)', body)
    return m.group(1).strip().strip('"') if m else None


def _hcl_bool(body: str, key: str) -> bool | None:
    v = _hcl_scalar(body, key)
    if v is None:
        return None
    return True if v.lower() in ("true", "1") else (False if v.lower() in ("false", "0") else None)


def _hcl_list(body: str, key: str) -> list[str] | None:
    m = re.search(rf"\b{re.escape(key)}\s*=\s*\[([^\]]*)\]", body, re.DOTALL)
    return re.findall(r'"([^"]*)"', m.group(1)) if m else None


# ---------------------------------------------------------------------------
# Rule Evaluators
# ---------------------------------------------------------------------------

def _audit_k8s_auth_role_dict(role: dict[str, Any], res_id: str, file_path: str, line: int, findings: list[Finding]) -> None:
    sa_names = role.get("bound_service_account_names") or []
    sa_ns = role.get("bound_service_account_namespaces") or []
    ns_selector = role.get("bound_service_account_namespace_selector")
    audience = role.get("audience")

    if not sa_names or "*" in sa_names or "default" in sa_names:
        findings.append(
            _make_finding(
                "VK8S-001",
                file_path,
                line,
                res_id,
                f"bound_service_account_names={sa_names} permits wildcard or 'default' ServiceAccount",
            )
        )
    if not ns_selector and (not sa_ns or "*" in sa_ns or "default" in sa_ns):
        findings.append(
            _make_finding(
                "VK8S-002",
                file_path,
                line,
                res_id,
                f"bound_service_account_namespaces={sa_ns} permits wildcard or 'default' namespace",
            )
        )
    if not audience or str(audience).strip() == "*":
        findings.append(
            _make_finding(
                "VK8S-003",
                file_path,
                line,
                res_id,
                "Kubernetes auth role omits explicit 'audience' claim pinning",
            )
        )


def _extract_pod_spec_and_meta(doc: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]] | None:
    kind = str(doc.get("kind", ""))
    meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
    spec = doc.get("spec") if isinstance(doc.get("spec"), dict) else {}
    if kind == "Pod":
        return meta, spec
    if kind in ("Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job"):
        tmpl = spec.get("template") if isinstance(spec.get("template"), dict) else {}
        t_meta = tmpl.get("metadata") if isinstance(tmpl.get("metadata"), dict) else {}
        t_spec = tmpl.get("spec") if isinstance(tmpl.get("spec"), dict) else {}
        merged_meta = dict(meta)
        merged_meta["annotations"] = {
            **(meta.get("annotations") if isinstance(meta.get("annotations"), dict) else {}),
            **(t_meta.get("annotations") if isinstance(t_meta.get("annotations"), dict) else {}),
        }
        return merged_meta, t_spec
    if kind == "CronJob":
        jt = spec.get("jobTemplate") if isinstance(spec.get("jobTemplate"), dict) else {}
        js = jt.get("spec") if isinstance(jt.get("spec"), dict) else {}
        tmpl = js.get("template") if isinstance(js.get("template"), dict) else {}
        t_meta = tmpl.get("metadata") if isinstance(tmpl.get("metadata"), dict) else {}
        t_spec = tmpl.get("spec") if isinstance(tmpl.get("spec"), dict) else {}
        return t_meta, t_spec
    return None


def _audit_k8s_doc(doc: dict[str, Any], file_path: str, line: int, findings: list[Finding]) -> None:
    kind = str(doc.get("kind", ""))
    meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
    name = str(meta.get("name", "unnamed"))
    ns = str(meta.get("namespace", "default"))
    res_id = f"{kind}:{ns}/{name}" if kind else f"yaml:{name}"

    # 1. Plaintext kind: Secret in Git YAML (VK8S-006)
    if kind == "Secret":
        if doc.get("data") or doc.get("stringData"):
            findings.append(
                _make_finding(
                    "VK8S-006",
                    file_path,
                    line,
                    res_id,
                    "Plaintext/base64 Kubernetes kind: Secret committed in Git YAML instead of dynamic Vault delivery",
                )
            )
        return

    # 2. ServiceAccount automount check (VK8S-008)
    if kind == "ServiceAccount":
        if doc.get("automountServiceAccountToken") is True:
            findings.append(
                _make_finding(
                    "VK8S-008",
                    file_path,
                    line,
                    res_id,
                    "ServiceAccount sets automountServiceAccountToken: true",
                )
            )
        return

    # 3. Secrets Store CSI SecretProviderClass (VK8S-005)
    if kind == "SecretProviderClass":
        spec = doc.get("spec") if isinstance(doc.get("spec"), dict) else {}
        provider = str(spec.get("provider", "")).lower()
        params = spec.get("parameters") if isinstance(spec.get("parameters"), dict) else {}
        if provider == "vault" or "vaultAddress" in params:
            issues: list[str] = []
            if spec.get("secretObjects"):
                issues.append("mirrors Vault secrets into static K8s Secret via secretObjects")
            if not params.get("audience"):
                issues.append("missing Vault TokenRequest 'audience' parameter")
            if str(params.get("vaultSkipTLSVerify", "false")).lower() == "true":
                issues.append("vaultSkipTLSVerify='true' disables TLS verification")
            if issues:
                findings.append(_make_finding("VK8S-005", file_path, line, res_id, "; ".join(issues)))
        return

    # 4. Vault Secrets Operator CRDs (VK8S-007, VK8S-015)
    if kind in ("VaultStaticSecret", "VaultDynamicSecret", "VaultPKISecret", "VaultAuth"):
        spec = doc.get("spec") if isinstance(doc.get("spec"), dict) else {}
        if kind == "VaultAuth":
            allowed_ns = spec.get("allowedNamespaces") or []
            if "*" in allowed_ns:
                findings.append(
                    _make_finding("VK8S-007", file_path, line, res_id, "VaultAuth allowedNamespaces permits wildcard '*'")
                )
            k8s_cfg = spec.get("kubernetes") if isinstance(spec.get("kubernetes"), dict) else {}
            if k8s_cfg and not k8s_cfg.get("audiences"):
                findings.append(
                    _make_finding("VK8S-003", file_path, line, res_id, "VaultAuth kubernetes block omits explicit audiences")
                )
            return

        issues = []
        refresh = parse_duration_seconds(spec.get("refreshAfter"))
        if kind in ("VaultStaticSecret", "VaultPKISecret"):
            if refresh is None or refresh > 3600:
                issues.append(f"refreshAfter={spec.get('refreshAfter')} missing or > 1h")
        if kind == "VaultStaticSecret" and not spec.get("rolloutRestartTargets"):
            issues.append("missing rolloutRestartTargets for rotated secret consumers")
        if kind == "VaultDynamicSecret":
            if spec.get("revoke") is False:
                findings.append(
                    _make_finding(
                        "VK8S-015",
                        file_path,
                        line,
                        res_id,
                        "VaultDynamicSecret sets revoke: false leaving orphaned dynamic leases",
                    )
                )
            rp = spec.get("renewalPercent")
            if isinstance(rp, int) and rp > 85:
                issues.append(f"renewalPercent={rp} dangerously close to lease expiry")
        if issues:
            findings.append(_make_finding("VK8S-007", file_path, line, res_id, "; ".join(issues)))
        return

    # 5. NetworkPolicy (VK8S-011)
    if kind == "NetworkPolicy":
        spec = doc.get("spec") if isinstance(doc.get("spec"), dict) else {}
        egress = spec.get("egress")
        if isinstance(egress, list):
            for rule in egress:
                if not isinstance(rule, dict):
                    continue
                tos = rule.get("to") or []
                for to_item in tos:
                    if not isinstance(to_item, dict):
                        continue
                    ipb = to_item.get("ipBlock") if isinstance(to_item.get("ipBlock"), dict) else {}
                    cidr = str(ipb.get("cidr", ""))
                    exc = [str(e) for e in (ipb.get("except") or [])]
                    if cidr == "0.0.0.0/0" and not any(m in e for e in exc for m in IMDS_CIDR_MARKERS):
                        findings.append(
                            _make_finding(
                                "VK8S-011",
                                file_path,
                                line,
                                res_id,
                                "NetworkPolicy allows 0.0.0.0/0 egress without excluding cloud IMDS 169.254.169.254/32",
                            )
                        )
                ports = rule.get("ports")
                if not ports and not tos:
                    findings.append(
                        _make_finding(
                            "VK8S-011",
                            file_path,
                            line,
                            res_id,
                            "NetworkPolicy defines unrestricted allow-all egress rule",
                        )
                    )
        return

    # 6. Kubernetes RBAC Role / ClusterRole (VK8S-012)
    if kind in ("Role", "ClusterRole"):
        rules = doc.get("rules") or []
        if isinstance(rules, list):
            for r in rules:
                if not isinstance(r, dict):
                    continue
                resources = [str(x).lower() for x in (r.get("resources") or [])]
                verbs = [str(x).lower() for x in (r.get("verbs") or [])]
                res_names = r.get("resourceNames") or []
                reads_secrets = any(x in resources for x in ("secrets", "*")) and any(
                    v in verbs for v in ("get", "list", "watch", "*")
                )
                mints_tokens = any(x in resources for x in ("serviceaccounts/token", "*")) and any(
                    v in verbs for v in ("create", "*")
                )
                if (reads_secrets or mints_tokens) and (kind == "ClusterRole" or not res_names):
                    findings.append(
                        _make_finding(
                            "VK8S-012",
                            file_path,
                            line,
                            res_id,
                            f"{kind} grants verbs={verbs} on resources={resources} without resourceNames pinning",
                        )
                    )
        return

    # 7. Helm Vault values YAML (VK8S-014)
    if not kind and ("server" in doc or "global" in doc or "injector" in doc):
        glob = doc.get("global") if isinstance(doc.get("global"), dict) else {}
        srv = doc.get("server") if isinstance(doc.get("server"), dict) else {}
        ui = doc.get("ui") if isinstance(doc.get("ui"), dict) else {}
        issues = []
        if glob.get("tlsDisable") is True:
            issues.append("global.tlsDisable=true disables Vault TLS in Kubernetes")
        ha = srv.get("ha") if isinstance(srv.get("ha"), dict) else {}
        if ha:
            if ha.get("enabled") is False:
                issues.append("server.ha.enabled=false (single-replica Vault)")
            raft = ha.get("raft") if isinstance(ha.get("raft"), dict) else {}
            if raft and raft.get("enabled") is False:
                issues.append("server.ha.raft.enabled=false")
            reps = ha.get("replicas")
            if isinstance(reps, int) and reps < 3:
                issues.append(f"server.ha.replicas={reps} (< 3 quorum minimum)")
        if str(ui.get("serviceType", "")).lower() in ("loadbalancer", "nodeport"):
            issues.append(f"ui.serviceType='{ui.get('serviceType')}' exposes Vault UI externally")
        if issues:
            findings.append(_make_finding("VK8S-014", file_path, line, "helm:vault-values", "; ".join(issues)))
        return

    # 8. Pod / Workload Spec (VK8S-004, VK8S-006, VK8S-008, VK8S-010, VK8S-013, VK8S-014)
    extracted = _extract_pod_spec_and_meta(doc)
    if not extracted:
        return
    p_meta, p_spec = extracted
    annotations = p_meta.get("annotations") if isinstance(p_meta.get("annotations"), dict) else {}
    containers = (p_spec.get("containers") or []) + (p_spec.get("initContainers") or [])
    volumes = p_spec.get("volumes") or []

    # Vault Agent Injector checks (VK8S-004 & VK8S-013)
    if str(annotations.get("vault.hashicorp.com/agent-inject", "")).lower() == "true":
        if str(annotations.get("vault.hashicorp.com/agent-pre-populate-only", "")).lower() == "true":
            findings.append(
                _make_finding(
                    "VK8S-013",
                    file_path,
                    line,
                    res_id,
                    "vault.hashicorp.com/agent-pre-populate-only='true' disables continuous dynamic lease renewal",
                )
            )
        if str(annotations.get("vault.hashicorp.com/agent-revoke-on-shutdown", "")).lower() == "false":
            findings.append(
                _make_finding(
                    "VK8S-013",
                    file_path,
                    line,
                    res_id,
                    "vault.hashicorp.com/agent-revoke-on-shutdown='false' leaves active leases after pod exit",
                )
            )
        cache_addr = str(annotations.get("vault.hashicorp.com/agent-cache-listener-address", ""))
        if cache_addr and not cache_addr.startswith(("127.0.0.1", "localhost")):
            findings.append(
                _make_finding(
                    "VK8S-013",
                    file_path,
                    line,
                    res_id,
                    f"Vault agent cache exposed on non-loopback address '{cache_addr}'",
                )
            )
        for k, v in annotations.items():
            if k.startswith("vault.hashicorp.com/agent-inject-file-") or k == "vault.hashicorp.com/secret-volume-path":
                val_s = str(v)
                if val_s.startswith(("/var/lib", "/mnt/ebs", "/data", "/host")):
                    findings.append(
                        _make_finding(
                            "VK8S-004",
                            file_path,
                            line,
                            res_id,
                            f"Vault Agent secret path '{val_s}' targets persistent disk rather than memory-backed tmpfs",
                        )
                    )

    # Check volumes for disk-backed vault secret volumes or weak projected tokens (VK8S-004, VK8S-008)
    for vol in volumes:
        if not isinstance(vol, dict):
            continue
        vname = str(vol.get("name", ""))
        if "vault" in vname.lower() or "secret" in vname.lower():
            if "emptyDir" in vol:
                ed = vol.get("emptyDir")
                if not isinstance(ed, dict) or str(ed.get("medium", "")).lower() != "memory":
                    findings.append(
                        _make_finding(
                            "VK8S-004",
                            file_path,
                            line,
                            f"{res_id}/volume:{vname}",
                            "Vault/secret emptyDir volume lacks medium: Memory (disk-backed secret residue risk)",
                        )
                    )
            if "hostPath" in vol or "persistentVolumeClaim" in vol:
                findings.append(
                    _make_finding(
                        "VK8S-004",
                        file_path,
                        line,
                        f"{res_id}/volume:{vname}",
                        "Vault/secret volume mounted on hostPath/PVC persistent disk instead of tmpfs",
                    )
                )
        proj = vol.get("projected") if isinstance(vol.get("projected"), dict) else None
        if proj and isinstance(proj.get("sources"), list):
            for src in proj["sources"]:
                if isinstance(src, dict) and isinstance(src.get("serviceAccountToken"), dict):
                    sat = src["serviceAccountToken"]
                    exp = sat.get("expirationSeconds")
                    aud = sat.get("audience")
                    issues = []
                    if isinstance(exp, int) and exp > 3600:
                        issues.append(f"projected token expirationSeconds={exp} > 3600")
                    if not aud:
                        issues.append("projected serviceAccountToken missing audience")
                    if issues:
                        findings.append(_make_finding("VK8S-008", file_path, line, f"{res_id}/volume:{vname}", "; ".join(issues)))

    if p_spec.get("automountServiceAccountToken") is True:
        findings.append(
            _make_finding("VK8S-008", file_path, line, res_id, "Pod sets automountServiceAccountToken: true")
        )

    # Container checks: Static K8s secret env vars (VK8S-006) & PodSecurity Restricted (VK8S-010)
    pod_sc = p_spec.get("securityContext") if isinstance(p_spec.get("securityContext"), dict) else {}
    for c in containers:
        if not isinstance(c, dict):
            continue
        cname = str(c.get("name", "container"))
        # VK8S-006: envFrom secretRef / env secretKeyRef
        for ef in (c.get("envFrom") or []):
            if isinstance(ef, dict) and "secretRef" in ef:
                findings.append(
                    _make_finding(
                        "VK8S-006",
                        file_path,
                        line,
                        f"{res_id}/{cname}",
                        "Container dumps static Kubernetes Secret into env vars via envFrom.secretRef",
                    )
                )
        for ev in (c.get("env") or []):
            if isinstance(ev, dict):
                vf = ev.get("valueFrom") if isinstance(ev.get("valueFrom"), dict) else {}
                if "secretKeyRef" in vf:
                    findings.append(
                        _make_finding(
                            "VK8S-006",
                            file_path,
                            line,
                            f"{res_id}/{cname}",
                            f"Container injects static Kubernetes Secret into env '{ev.get('name', '')}' via secretKeyRef",
                        )
                    )

        # VK8S-010: PodSecurity Restricted
        csc = c.get("securityContext") if isinstance(c.get("securityContext"), dict) else {}
        ps_issues: list[str] = []
        if csc.get("privileged") is True:
            ps_issues.append("privileged=true")
        run_non_root = csc.get("runAsNonRoot", pod_sc.get("runAsNonRoot"))
        if run_non_root is not True:
            ps_issues.append("runAsNonRoot != true")
        if csc.get("readOnlyRootFilesystem") is not True:
            ps_issues.append("readOnlyRootFilesystem != true")
        if csc.get("allowPrivilegeEscalation") is not False:
            ps_issues.append("allowPrivilegeEscalation != false")
        caps = csc.get("capabilities") if isinstance(csc.get("capabilities"), dict) else {}
        drop = [str(d).upper() for d in (caps.get("drop") or [])]
        if "ALL" not in drop:
            ps_issues.append("capabilities.drop missing 'ALL'")
        seccomp = csc.get("seccompProfile") or pod_sc.get("seccompProfile")
        if not isinstance(seccomp, dict) or str(seccomp.get("type", "")) not in ("RuntimeDefault", "Localhost"):
            ps_issues.append("seccompProfile missing RuntimeDefault")
        if ps_issues:
            findings.append(_make_finding("VK8S-010", file_path, line, f"{res_id}/{cname}", "; ".join(ps_issues)))


def _audit_terraform_k8s_hcl(text: str, file_path: str, findings: list[Finding]) -> None:
    cleaned = _strip_hcl_comments(text)
    resources = _extract_braced_blocks(cleaned, r'resource\s+"(vault_[^"]+)"\s+"([^"]+)"\s*\{')
    for m, body, line_no in resources:
        rtype = m.group(1)
        rname = m.group(2)
        res_id = f"{rtype}.{rname}"

        if rtype == "vault_kubernetes_auth_backend_role":
            role_dict = {
                "bound_service_account_names": _hcl_list(body, "bound_service_account_names") or [],
                "bound_service_account_namespaces": _hcl_list(body, "bound_service_account_namespaces") or [],
                "bound_service_account_namespace_selector": _hcl_scalar(body, "bound_service_account_namespace_selector"),
                "audience": _hcl_scalar(body, "audience"),
            }
            _audit_k8s_auth_role_dict(role_dict, res_id, file_path, line_no, findings)

        elif rtype == "vault_kubernetes_auth_backend_config":
            token_jwt = _hcl_scalar(body, "token_reviewer_jwt")
            disable_local = _hcl_bool(body, "disable_local_ca_jwt")
            if token_jwt and disable_local is True:
                findings.append(
                    _make_finding(
                        "VK8S-003",
                        file_path,
                        line_no,
                        res_id,
                        "Static token_reviewer_jwt configured with disable_local_ca_jwt=true instead of projected tokens",
                    )
                )

        elif rtype in ("vault_pki_secret_backend_role", "vault_jwt_auth_backend_role"):
            uri_sans = _hcl_list(body, "allowed_uri_sans") or []
            bsub = _hcl_scalar(body, "bound_subject") or ""
            if any(u in ("spiffe://*", "spiffe://*/*", "*") for u in uri_sans) or bsub in ("spiffe://*", "spiffe://*/*"):
                findings.append(
                    _make_finding(
                        "VK8S-009",
                        file_path,
                        line_no,
                        res_id,
                        "Wildcard SPIFFE URI SAN or bound_subject ('spiffe://*') breaks workload identity isolation",
                    )
                )

        elif rtype in ("vault_database_secret_backend_role", "vault_aws_secret_backend_role"):
            def_ttl = parse_duration_seconds(_hcl_scalar(body, "default_ttl"))
            max_ttl = parse_duration_seconds(_hcl_scalar(body, "max_ttl"))
            rev_stmts = _hcl_list(body, "revocation_statements")
            issues: list[str] = []
            if def_ttl is not None and def_ttl > 3600:
                issues.append(f"default_ttl={def_ttl}s > 3600s")
            if max_ttl is not None and max_ttl > 86400:
                issues.append(f"max_ttl={max_ttl}s > 86400s")
            if rtype == "vault_database_secret_backend_role" and not rev_stmts:
                issues.append("missing revocation_statements")
            if issues:
                findings.append(_make_finding("VK8S-015", file_path, line_no, res_id, "; ".join(issues)))


def audit_yaml_text(content: str, file_path: str) -> list[Finding]:
    findings: list[Finding] = []
    for start_line, doc in parse_yaml_documents(content):
        _audit_k8s_doc(doc, file_path, start_line, findings)
    return findings


def audit_json_data(data: Any, file_path: str) -> list[Finding]:
    findings: list[Finding] = []
    if not isinstance(data, dict):
        return findings

    # 1. Kubernetes Auth Roles (VK8S-001, VK8S-002, VK8S-003)
    for idx, role in enumerate(data.get("k8s_auth_roles") or [], start=1):
        if isinstance(role, dict):
            _audit_k8s_auth_role_dict(role, f"k8s_auth_role:{role.get('name', idx)}", file_path, idx, findings)

    # 2. Kubernetes Auth Config (VK8S-003)
    kcfg = data.get("k8s_auth_config")
    if isinstance(kcfg, dict):
        if kcfg.get("static_token_reviewer_jwt") is True or kcfg.get("disable_local_ca_jwt") is True:
            findings.append(
                _make_finding("VK8S-003", file_path, 1, "k8s_auth_config", "Uses static token_reviewer_jwt instead of projected TokenRequest JWT")
            )

    # 3. SPIFFE / SPIRE Workload Identity Config (VK8S-009)
    spiffe = data.get("spiffe_identities") or []
    if isinstance(spiffe, list):
        for idx, sp in enumerate(spiffe, start=1):
            if not isinstance(sp, dict):
                continue
            sid = str(sp.get("name", f"spiffe_{idx}"))
            uris = sp.get("allowed_uri_sans") or []
            if sp.get("mesh_workload") is True and not uris:
                findings.append(
                    _make_finding("VK8S-009", file_path, idx, f"spiffe:{sid}", "Mesh workload role omits spiffe:// allowed_uri_sans binding")
                )
            elif any(str(u) in ("spiffe://*", "spiffe://*/*", "*") for u in uris):
                findings.append(
                    _make_finding("VK8S-009", file_path, idx, f"spiffe:{sid}", f"Wildcard SPIFFE URI SAN '{uris}' breaks trust-domain isolation")
                )

    # 4. Dynamic Database / Cloud Secrets Roles (VK8S-015)
    for idx, role in enumerate(data.get("dynamic_secret_roles") or [], start=1):
        if not isinstance(role, dict):
            continue
        rname = str(role.get("name", f"dyn_{idx}"))
        def_ttl = parse_duration_seconds(role.get("default_ttl"))
        max_ttl = parse_duration_seconds(role.get("max_ttl"))
        issues: list[str] = []
        if def_ttl is not None and def_ttl > 3600:
            issues.append(f"default_ttl={def_ttl}s > 3600s")
        if max_ttl is not None and max_ttl > 86400:
            issues.append(f"max_ttl={max_ttl}s > 86400s")
        if role.get("engine", "database") == "database" and not role.get("revocation_statements"):
            issues.append("missing revocation_statements")
        if role.get("revoke_on_termination") is False:
            issues.append("revoke_on_termination=false")
        if issues:
            findings.append(_make_finding("VK8S-015", file_path, idx, f"dynamic_role:{rname}", "; ".join(issues)))

    # 5. Vault-on-K8s cluster deployment posture (VK8S-014)
    vk8s = data.get("vault_k8s_deployment")
    if isinstance(vk8s, dict):
        issues = []
        if vk8s.get("raft_ha_enabled") is False:
            issues.append("raft_ha_enabled=false")
        if isinstance(vk8s.get("replicas"), int) and vk8s["replicas"] < 3:
            issues.append(f"replicas={vk8s['replicas']} < 3")
        if vk8s.get("tls_disable") is True:
            issues.append("tls_disable=true")
        if str(vk8s.get("ui_service_type", "")).lower() in ("loadbalancer", "nodeport"):
            issues.append(f"ui_service_type={vk8s.get('ui_service_type')}")
        if issues:
            findings.append(_make_finding("VK8S-014", file_path, 1, "vault_k8s_deployment", "; ".join(issues)))

    # 6. Network isolation posture (VK8S-011)
    net = data.get("k8s_network_posture")
    if isinstance(net, dict):
        issues = []
        if net.get("vault_egress_networkpolicy_present") is False:
            issues.append("missing NetworkPolicy restricting Vault 8200/tcp egress")
        if net.get("imds_blocked") is False:
            issues.append("cloud IMDS 169.254.169.254/32 not blocked by NetworkPolicy")
        if issues:
            findings.append(_make_finding("VK8S-011", file_path, 1, "k8s_network_posture", "; ".join(issues)))

    return findings


def audit_file(path: Path) -> list[Finding]:
    suffix = path.suffix.lower()
    text = path.read_text(encoding="utf-8", errors="replace")
    if suffix in (".yaml", ".yml"):
        return audit_yaml_text(text, str(path))
    if suffix in (".tf", ".hcl"):
        findings: list[Finding] = []
        _audit_terraform_k8s_hcl(text, str(path), findings)
        return findings
    if suffix == ".json":
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            return []
        return audit_json_data(data, str(path))
    return []


def audit_target(target: Path) -> list[Finding]:
    if not target.exists():
        raise FileNotFoundError(f"Target path does not exist: {target}")
    files = [target] if target.is_file() else sorted(
        p for p in target.rglob("*") if p.is_file() and p.suffix.lower() in (".yaml", ".yml", ".tf", ".hcl", ".json")
    )
    findings: list[Finding] = []
    for f in files:
        findings.extend(audit_file(f))
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="HashiCorp Vault Kubernetes Auth, CSI & VSO Auditor (VK8S-001..015)")
    parser.add_argument("--target", required=True, help="File or directory containing K8s .yaml/.yml, .tf, or .json files")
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
