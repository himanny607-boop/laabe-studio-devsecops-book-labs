#!/usr/bin/env python3
"""
Cilium eBPF, Tetragon & Falco Runtime Security Auditor (Pillar I)
=================================================================
Zero-dependency Python 3.11+ static auditor for Book214_EN:
  Cilium eBPF, Istio Service Mesh & Kubernetes Gateway API Security

Product Alignment: LS-124 | tool_269 (Cilium eBPF & Falco Runtime Guard)

Implements 15 deterministic rules (CEBF-001 through CEBF-015) across:
  - CiliumNetworkPolicy & CiliumClusterwideNetworkPolicy (L3/L4/L7 DNS/HTTP/gRPC)
  - Cilium Helm values & cilium-config ConfigMaps (WireGuard/IPsec, kube-proxy replacement,
    BPF host-routing, Hubble TLS/observability, Policy Audit Mode, Host Firewall)
  - Tetragon TracingPolicy & TracingPolicyNamespaced (kernel priv-esc & escape enforcement)
  - Falco rules.yaml & falco.yaml / Helm values (detection coverage, anti-suppression,
    modern_ebpf CO-RE driver & syscall drop alerting)

Also provides the shared zero-dependency multi-document YAML & JSON parser used across
all three Book214_EN plane auditors.

Zero third-party dependencies. Always run with:
  PYTHONDONTWRITEBYTECODE=1 python3 -B cilium_ebpf_falco_auditor.py --target <path>
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

TOOL_NAME = "CiliumEBPFFalcoRuntimeAuditor"
TOOL_VERSION = "1.0.0"
PILLAR_NAME = "Pillar I: Cilium eBPF & Falco Runtime Security"
PRODUCT_PACK = "LS-124 / tool_269"

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}

COMPLIANCE_FRAMEWORKS = (
    "CIS Kubernetes",
    "NSA/CISA K8s",
    "NIST SP 800-204",
    "SOC 2",
    "ISO 27001:2022",
    "PCI-DSS 4.0",
)


@dataclass(frozen=True)
class RuleMeta:
    rule_id: str
    title: str
    severity: str
    pillar: str
    pack: str
    cwe: str
    compliance: tuple[str, ...]
    remediation: str


@dataclass
class Finding:
    rule_id: str
    pillar: str
    severity: str
    title: str
    resource: str
    file_path: str
    line: int
    evidence: str
    remediation: str
    compliance: list[str] = field(default_factory=list)
    pack: str = PRODUCT_PACK
    cwe: str = ""


RULES: dict[str, RuleMeta] = {
    "CEBF-001": RuleMeta(
        rule_id="CEBF-001",
        title="Missing Default-Deny CiliumNetworkPolicy or Wildcard world/all Entity Rule",
        severity="CRITICAL",
        pillar=PILLAR_NAME,
        pack=PRODUCT_PACK,
        cwe="CWE-284",
        compliance=(
            "CIS Kubernetes 5.3.2",
            "NSA/CISA K8s Network Separation",
            "NIST SP 800-204B 3.2",
            "SOC 2 CC6.6",
            "ISO 27001:2022 A.8.22",
            "PCI-DSS 4.0 Req 1.3",
        ),
        remediation=(
            "Deploy a namespace default-deny CiliumNetworkPolicy (endpointSelector: {}, ingress: [], egress: []) "
            "and replace toEntities: ['world'/'all'] or fromEntities: ['all'/'world'] and empty {} allow-all rules "
            "with explicit identity/label selectors."
        ),
    ),
    "CEBF-002": RuleMeta(
        rule_id="CEBF-002",
        title="Broad CIDR Egress (0.0.0.0/0 or ::/0) Without FQDN Allowlist or Explicit except Block",
        severity="HIGH",
        pillar=PILLAR_NAME,
        pack=PRODUCT_PACK,
        cwe="CWE-284",
        compliance=(
            "CIS Kubernetes 5.3.2",
            "NSA/CISA K8s Network Separation",
            "SOC 2 CC6.6",
            "ISO 27001:2022 A.8.20",
            "PCI-DSS 4.0 Req 1.3.2",
        ),
        remediation=(
            "Replace 0.0.0.0/0 and ::/0 toCIDR egress with Cilium L7 toFQDNs allowlists or narrow CIDRs, "
            "or attach an explicit toCIDRSet.except block excluding RFC1918 and cloud metadata ranges."
        ),
    ),
    "CEBF-003": RuleMeta(
        rule_id="CEBF-003",
        title="Missing L7 DNS Visibility (UDP/53 rules.dns) Allowing Blind DNS Exfiltration",
        severity="HIGH",
        pillar=PILLAR_NAME,
        pack=PRODUCT_PACK,
        cwe="CWE-200",
        compliance=(
            "NSA/CISA K8s Network Separation",
            "NIST SP 800-204C 4.1",
            "SOC 2 CC7.2",
            "ISO 27001:2022 A.8.20",
            "PCI-DSS 4.0 Req 1.3",
        ),
        remediation=(
            "Attach a Cilium L7 rules.dns block with explicit matchName/matchPattern domain filters to every "
            "port 53 egress rule so Cilium DNS proxy inspects and enforces all outbound queries."
        ),
    ),
    "CEBF-004": RuleMeta(
        rule_id="CEBF-004",
        title="Overly Permissive L7 HTTP/gRPC Rules (Wildcard Path or Unconstrained Methods)",
        severity="HIGH",
        pillar=PILLAR_NAME,
        pack=PRODUCT_PACK,
        cwe="CWE-863",
        compliance=(
            "NIST SP 800-204B 3.3",
            "SOC 2 CC6.1",
            "ISO 27001:2022 A.8.22",
            "PCI-DSS 4.0 Req 7.2",
        ),
        remediation=(
            "Restrict every Cilium L7 rules.http entry to explicit HTTP methods (e.g., GET, POST) and "
            "anchored least-privilege API paths rather than '.*', '*', or unconstrained method rules."
        ),
    ),
    "CEBF-005": RuleMeta(
        rule_id="CEBF-005",
        title="Cilium Transparent Node-to-Node Encryption Disabled (Missing WireGuard/IPsec)",
        severity="CRITICAL",
        pillar=PILLAR_NAME,
        pack=PRODUCT_PACK,
        cwe="CWE-319",
        compliance=(
            "CIS Kubernetes 5.3.2",
            "NSA/CISA K8s Encryption",
            "NIST SP 800-204A 3.1",
            "SOC 2 CC6.7",
            "ISO 27001:2022 A.8.24",
            "PCI-DSS 4.0 Req 4.2",
        ),
        remediation=(
            "Enable transparent kernel encryption in Cilium with encryption.enabled=true, "
            "encryption.type=wireguard (or ipsec), and encryption.nodeEncryption=true."
        ),
    ),
    "CEBF-006": RuleMeta(
        rule_id="CEBF-006",
        title="Cilium kube-proxy Replacement or BPF Host-Routing Disabled",
        severity="HIGH",
        pillar=PILLAR_NAME,
        pack=PRODUCT_PACK,
        cwe="CWE-693",
        compliance=(
            "CIS Kubernetes 5.3.2",
            "NSA/CISA K8s Network Separation",
            "SOC 2 CC6.6",
            "ISO 27001:2022 A.8.20",
        ),
        remediation=(
            "Set kubeProxyReplacement=true (strict), bpf.hostLegacyRouting=false, and bpf.masquerade=true "
            "to eliminate legacy iptables bypass paths and enforce pure eBPF datapath processing."
        ),
    ),
    "CEBF-007": RuleMeta(
        rule_id="CEBF-007",
        title="Hubble Flow Observability Disabled or Hubble Relay TLS Unencrypted",
        severity="HIGH",
        pillar=PILLAR_NAME,
        pack=PRODUCT_PACK,
        cwe="CWE-778",
        compliance=(
            "NSA/CISA K8s Audit Logging",
            "NIST SP 800-204C 5.1",
            "SOC 2 CC7.2",
            "ISO 27001:2022 A.8.15",
            "PCI-DSS 4.0 Req 10.2",
        ),
        remediation=(
            "Enable Hubble (hubble.enabled=true), enforce mTLS on Hubble Relay (hubble.tls.enabled=true), "
            "and enable L7 drop/verdict flow export for continuous kernel-level network forensics."
        ),
    ),
    "CEBF-008": RuleMeta(
        rule_id="CEBF-008",
        title="Tetragon TracingPolicy Missing Sigkill Enforcement on Kernel Privilege Escalation",
        severity="CRITICAL",
        pillar=PILLAR_NAME,
        pack=PRODUCT_PACK,
        cwe="CWE-269",
        compliance=(
            "NSA/CISA K8s Pod Security",
            "NIST SP 800-204C 4.2",
            "SOC 2 CC6.8",
            "ISO 27001:2022 A.8.7",
            "PCI-DSS 4.0 Req 11.5",
        ),
        remediation=(
            "Attach matchActions with action: Sigkill (or Override) on Tetragon kprobes/lsmHooks monitoring "
            "commit_creds, sys_setuid, sys_setresuid, prepare_kernel_cred, and security_bprm_check."
        ),
    ),
    "CEBF-009": RuleMeta(
        rule_id="CEBF-009",
        title="Tetragon TracingPolicy Ignoring or Not Enforcing Container Namespace Escape Syscalls",
        severity="CRITICAL",
        pillar=PILLAR_NAME,
        pack=PRODUCT_PACK,
        cwe="CWE-250",
        compliance=(
            "CIS Kubernetes 5.2.1",
            "NSA/CISA K8s Pod Security",
            "SOC 2 CC6.8",
            "ISO 27001:2022 A.8.7",
            "PCI-DSS 4.0 Req 2.2",
        ),
        remediation=(
            "Configure Tetragon TracingPolicy kprobes covering unshare, setns, mount, bpf, and init_module "
            "with Sigkill/Override matchActions scoped to non-privileged workload namespaces."
        ),
    ),
    "CEBF-010": RuleMeta(
        rule_id="CEBF-010",
        title="Cilium Policy Allowing Unrestricted Access to Cloud IMDS (169.254.169.254) or Node Control Ports",
        severity="HIGH",
        pillar=PILLAR_NAME,
        pack=PRODUCT_PACK,
        cwe="CWE-918",
        compliance=(
            "CIS Kubernetes 5.3.2",
            "NSA/CISA K8s Network Separation",
            "SOC 2 CC6.6",
            "ISO 27001:2022 A.8.22",
            "PCI-DSS 4.0 Req 1.3",
        ),
        remediation=(
            "Add an explicit egressDeny rule blocking 169.254.169.254/32 and restrict access to kube-apiserver "
            "(6443), Kubelet (10250/10255), and etcd (2379/2380) to authorized control-plane identities."
        ),
    ),
    "CEBF-011": RuleMeta(
        rule_id="CEBF-011",
        title="Falco Rule Set Missing High-Severity Detection for Shell Spawn, Sensitive File Reads, or Crypto-Miners",
        severity="HIGH",
        pillar=PILLAR_NAME,
        pack=PRODUCT_PACK,
        cwe="CWE-778",
        compliance=(
            "NSA/CISA K8s Threat Detection",
            "SOC 2 CC7.2",
            "ISO 27001:2022 A.8.16",
            "PCI-DSS 4.0 Req 10.6",
        ),
        remediation=(
            "Ensure production Falco rule packs include active WARNING/CRITICAL rules detecting interactive "
            "container shell spawns, /etc/shadow & Kubernetes serviceaccount token reads, and crypto-miner execution."
        ),
    ),
    "CEBF-012": RuleMeta(
        rule_id="CEBF-012",
        title="Falco Runtime Security Rule Suppressed or Downgraded to DEBUG/INFO",
        severity="CRITICAL",
        pillar=PILLAR_NAME,
        pack=PRODUCT_PACK,
        cwe="CWE-693",
        compliance=(
            "NSA/CISA K8s Threat Detection",
            "SOC 2 CC7.2",
            "ISO 27001:2022 A.8.16",
            "PCI-DSS 4.0 Req 10.2",
        ),
        remediation=(
            "Remove enabled: false and override.enabled: false suppressions on security rules, and restore "
            "priority to WARNING, ERROR, or CRITICAL for container escape and credential access detections."
        ),
    ),
    "CEBF-013": RuleMeta(
        rule_id="CEBF-013",
        title="Falco Engine Using Legacy Kernel Module Driver or Missing Syscall Drop Alerting",
        severity="HIGH",
        pillar=PILLAR_NAME,
        pack=PRODUCT_PACK,
        cwe="CWE-778",
        compliance=(
            "NSA/CISA K8s Threat Detection",
            "SOC 2 CC7.2",
            "ISO 27001:2022 A.8.15",
            "PCI-DSS 4.0 Req 10.6",
        ),
        remediation=(
            "Migrate Falco to engine.kind=modern_ebpf (CO-RE eBPF ringbuf) and configure "
            "syscall_event_drops.actions with ['log', 'alert'] so telemetry buffer drops trigger immediate SOC alerts."
        ),
    ),
    "CEBF-014": RuleMeta(
        rule_id="CEBF-014",
        title="Cilium Policy Audit Mode Permanently Enabled or Policy Enforcement Set to Never",
        severity="MEDIUM",
        pillar=PILLAR_NAME,
        pack=PRODUCT_PACK,
        cwe="CWE-693",
        compliance=(
            "CIS Kubernetes 5.3.2",
            "NSA/CISA K8s Network Separation",
            "SOC 2 CC6.6",
            "ISO 27001:2022 A.8.22",
        ),
        remediation=(
            "Disable policyAuditMode (policyAuditMode=false) and set enablePolicy=default or always "
            "so Cilium eBPF enforces drops rather than merely logging policy violations."
        ),
    ),
    "CEBF-015": RuleMeta(
        rule_id="CEBF-015",
        title="Cilium Host Firewall Disabled or Unprotected Node-Level CiliumClusterwideNetworkPolicy",
        severity="HIGH",
        pillar=PILLAR_NAME,
        pack=PRODUCT_PACK,
        cwe="CWE-284",
        compliance=(
            "CIS Kubernetes 5.3.2",
            "NSA/CISA K8s Network Separation",
            "SOC 2 CC6.6",
            "ISO 27001:2022 A.8.20",
            "PCI-DSS 4.0 Req 1.2",
        ),
        remediation=(
            "Enable Cilium Host Firewall (hostFirewall.enabled=true / enable-host-firewall=true) and "
            "bind least-privilege nodeSelector CiliumClusterwideNetworkPolicy rules restricting node ingress."
        ),
    ),
}


# =============================================================================
# Shared Zero-Dependency Multi-Document YAML & JSON Parser
# =============================================================================

@dataclass
class ParsedDocument:
    data: Any
    start_line: int
    raw_text: str
    file_path: str


def _strip_yaml_comment(line: str) -> str:
    """Strip inline '#' comments while preserving '#' inside single or double quotes."""
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx].rstrip()
    return line.rstrip()


def _split_flow_items(inner: str) -> list[str]:
    """Split top-level comma-separated items inside [...] or {...} respecting quotes and nesting."""
    items: list[str] = []
    buf: list[str] = []
    depth_sq = 0
    depth_cu = 0
    in_single = False
    in_double = False
    escaped = False

    for ch in inner:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if ch == "\\" and in_double:
            buf.append(ch)
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
        elif ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
        elif not in_single and not in_double:
            if ch == "[":
                depth_sq += 1
                buf.append(ch)
            elif ch == "]":
                depth_sq -= 1
                buf.append(ch)
            elif ch == "{":
                depth_cu += 1
                buf.append(ch)
            elif ch == "}":
                depth_cu -= 1
                buf.append(ch)
            elif ch == "," and depth_sq == 0 and depth_cu == 0:
                piece = "".join(buf).strip()
                if piece:
                    items.append(piece)
                buf = []
            else:
                buf.append(ch)
        else:
            buf.append(ch)

    tail = "".join(buf).strip()
    if tail:
        items.append(tail)
    return items


def _find_mapping_colon(text: str) -> int:
    """Return index of the key/value separating ':' outside quotes and brackets, or -1."""
    in_single = False
    in_double = False
    escaped = False
    depth_sq = 0
    depth_cu = 0
    n = len(text)
    for i, ch in enumerate(text):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif not in_single and not in_double:
            if ch == "[":
                depth_sq += 1
            elif ch == "]":
                depth_sq = max(0, depth_sq - 1)
            elif ch == "{":
                depth_cu += 1
            elif ch == "}":
                depth_cu = max(0, depth_cu - 1)
            elif ch == ":" and depth_sq == 0 and depth_cu == 0:
                if i == n - 1 or text[i + 1].isspace():
                    return i
    return -1


def _parse_scalar(raw: str) -> Any:
    """Parse a YAML scalar or inline flow list/mapping into native Python objects."""
    val = raw.strip()
    if not val:
        return None

    # Quoted strings remain exact strings
    if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
        try:
            return json.loads(val)
        except Exception:
            return val[1:-1]
    if len(val) >= 2 and val[0] == "'" and val[-1] == "'":
        return val[1:-1].replace("''", "'")

    # Inline flow sequence
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(item) for item in _split_flow_items(inner)]

    # Inline flow mapping
    if val.startswith("{") and val.endswith("}"):
        inner = val[1:-1].strip()
        if not inner:
            return {}
        out: dict[str, Any] = {}
        for item in _split_flow_items(inner):
            cidx = _find_mapping_colon(item)
            if cidx == -1:
                cidx = item.find(":")
            if cidx != -1:
                k = _unquote_key(item[:cidx].strip())
                v = _parse_scalar(item[cidx + 1:].strip())
                out[k] = v
        return out

    low = val.lower()
    if low in ("null", "~"):
        return None
    if low == "true":
        return True
    if low == "false":
        return False

    # Integers and floats
    if re.fullmatch(r"[+-]?[0-9]+", val):
        try:
            return int(val)
        except ValueError:
            return val
    if re.fullmatch(r"[+-]?[0-9]+\.[0-9]+", val):
        try:
            return float(val)
        except ValueError:
            return val

    return val


def _unquote_key(raw_key: str) -> str:
    k = raw_key.strip()
    if len(k) >= 2 and ((k[0] == '"' and k[-1] == '"') or (k[0] == "'" and k[-1] == "'")):
        return k[1:-1]
    return k


class _YamlBlockParser:
    """Indentation-driven recursive-descent YAML parser supporting K8s CRD multi-doc syntax."""

    def __init__(self, raw_lines: list[tuple[int, str]]) -> None:
        # raw_lines: list of (1-based line_no, raw_line_without_newline)
        self.lines: list[tuple[int, int, str, str]] = []
        for line_no, raw in raw_lines:
            expanded = raw.replace("\t", "  ")
            cleaned = _strip_yaml_comment(expanded)
            if not cleaned.strip():
                continue
            indent = len(cleaned) - len(cleaned.lstrip(" "))
            self.lines.append((line_no, indent, cleaned.lstrip(" "), expanded))
        self.raw_lines = raw_lines
        self.pos = 0

    def parse(self) -> Any:
        if not self.lines:
            return None
        _, indent, text, _ = self.lines[self.pos]
        if self._is_seq_line(text):
            return self._parse_sequence(indent)
        if _find_mapping_colon(text) != -1:
            return self._parse_mapping(indent)
        self.pos += 1
        return _parse_scalar(text)

    @staticmethod
    def _is_seq_line(text: str) -> bool:
        return text == "-" or text.startswith("- ")

    def _consume_block_scalar(self, parent_indent: int, style: str, start_line_no: int) -> str:
        """Collect lines belonging to a YAML '|' or '>' block scalar."""
        # Map from line_no to raw_lines index
        raw_start_idx = 0
        for idx, (lno, _) in enumerate(self.raw_lines):
            if lno == start_line_no:
                raw_start_idx = idx + 1
                break

        block_indent: int | None = None
        collected: list[str] = []
        last_consumed_lno = start_line_no

        for idx in range(raw_start_idx, len(self.raw_lines)):
            lno, raw = self.raw_lines[idx]
            expanded = raw.replace("\t", "  ")
            stripped = expanded.strip()
            if not stripped:
                collected.append("")
                last_consumed_lno = lno
                continue
            cur_indent = len(expanded) - len(expanded.lstrip(" "))
            if cur_indent <= parent_indent:
                break
            if block_indent is None:
                block_indent = cur_indent
            collected.append(expanded[block_indent:] if len(expanded) >= block_indent else stripped)
            last_consumed_lno = lno

        # Advance self.pos past all consumed lines
        while self.pos < len(self.lines) and self.lines[self.pos][0] <= last_consumed_lno:
            self.pos += 1

        # Trim trailing blank lines for chomping
        while collected and collected[-1] == "":
            collected.pop()

        if style.startswith(">"):
            result = " ".join(part if part else "\n" for part in collected)
        else:
            result = "\n".join(collected)
        if not style.endswith("-") and result:
            result += "\n"
        return result

    def _parse_value_after_colon(self, key_indent: int, rest: str, line_no: int) -> Any:
        rest_s = rest.strip()
        if rest_s in ("|", "|-", "|+", ">", ">-", ">+"):
            return self._consume_block_scalar(key_indent, rest_s, line_no)
        if rest_s:
            return _parse_scalar(rest_s)
        # Value is on subsequent indented lines (or sequence at >= key_indent)
        if self.pos >= len(self.lines):
            return None
        _, next_indent, next_text, _ = self.lines[self.pos]
        if self._is_seq_line(next_text) and next_indent >= key_indent:
            return self._parse_sequence(next_indent)
        if next_indent > key_indent:
            if self._is_seq_line(next_text):
                return self._parse_sequence(next_indent)
            if _find_mapping_colon(next_text) != -1:
                return self._parse_mapping(next_indent)
            self.pos += 1
            return _parse_scalar(next_text)
        return None

    def _parse_mapping(self, map_indent: int) -> dict[str, Any]:
        result: dict[str, Any] = {}
        while self.pos < len(self.lines):
            line_no, indent, text, _ = self.lines[self.pos]
            if indent < map_indent:
                break
            if indent > map_indent:
                # Unexpected extra indent; break back to caller
                break
            if self._is_seq_line(text):
                break
            cidx = _find_mapping_colon(text)
            if cidx == -1:
                break
            key = _unquote_key(text[:cidx])
            rest = text[cidx + 1:]
            self.pos += 1
            result[key] = self._parse_value_after_colon(map_indent, rest, line_no)
        return result

    def _parse_sequence(self, seq_indent: int) -> list[Any]:
        items: list[Any] = []
        while self.pos < len(self.lines):
            line_no, indent, text, _ = self.lines[self.pos]
            if indent < seq_indent:
                break
            if indent > seq_indent or not self._is_seq_line(text):
                break

            after_dash = text[1:]
            lead_spaces = len(after_dash) - len(after_dash.lstrip(" "))
            item_text = after_dash.strip()
            item_col = seq_indent + 1 + max(1, lead_spaces)
            self.pos += 1

            if not item_text:
                # Nested block on following line(s)
                if self.pos < len(self.lines) and self.lines[self.pos][1] > seq_indent:
                    _, ni, nt, _ = self.lines[self.pos]
                    if self._is_seq_line(nt):
                        items.append(self._parse_sequence(ni))
                    elif _find_mapping_colon(nt) != -1:
                        items.append(self._parse_mapping(ni))
                    else:
                        self.pos += 1
                        items.append(_parse_scalar(nt))
                else:
                    items.append(None)
                continue

            # Inline nested sequence: "- - foo"
            if self._is_seq_line(item_text):
                sub_val = _parse_scalar(item_text[1:].strip())
                items.append([sub_val])
                continue

            # Inline flow collection or quoted string
            if item_text[0] in ("{", "[", '"', "'"):
                # Could still be a quoted mapping key like '"foo": bar'
                cidx = _find_mapping_colon(item_text)
                if cidx == -1:
                    items.append(_parse_scalar(item_text))
                    continue

            cidx = _find_mapping_colon(item_text)
            if cidx != -1:
                entry: dict[str, Any] = {}
                key = _unquote_key(item_text[:cidx])
                rest = item_text[cidx + 1:]
                entry[key] = self._parse_value_after_colon(item_col, rest, line_no)
                # Parse sibling keys aligned at item_col (or > seq_indent)
                while self.pos < len(self.lines):
                    sib_lno, sib_indent, sib_text, _ = self.lines[self.pos]
                    if sib_indent <= seq_indent:
                        break
                    if sib_indent != item_col:
                        if sib_indent > seq_indent and not self._is_seq_line(sib_text) and _find_mapping_colon(sib_text) != -1:
                            item_col = sib_indent
                        else:
                            break
                    if self._is_seq_line(sib_text):
                        break
                    scidx = _find_mapping_colon(sib_text)
                    if scidx == -1:
                        break
                    skey = _unquote_key(sib_text[:scidx])
                    srest = sib_text[scidx + 1:]
                    self.pos += 1
                    entry[skey] = self._parse_value_after_colon(item_col, srest, sib_lno)
                items.append(entry)
            else:
                items.append(_parse_scalar(item_text))
        return items


def parse_yaml_documents(text: str, file_path: str = "<memory>") -> list[ParsedDocument]:
    """Parse a JSON or multi-document YAML string into a list of ParsedDocument objects."""
    stripped = text.strip()
    if not stripped:
        return []

    # Fast-path JSON
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            obj = json.loads(stripped)
            return [ParsedDocument(data=obj, start_line=1, raw_text=text, file_path=file_path)]
        except json.JSONDecodeError:
            pass

    docs: list[ParsedDocument] = []
    cur_lines: list[tuple[int, str]] = []
    cur_start = 1

    all_lines = text.splitlines()
    for idx, line in enumerate(all_lines, start=1):
        s = line.strip()
        if s == "---" or s.startswith("--- "):
            if cur_lines:
                parsed = _YamlBlockParser(cur_lines).parse()
                if parsed is not None:
                    docs.append(
                        ParsedDocument(
                            data=parsed,
                            start_line=cur_start,
                            raw_text="\n".join(x[1] for x in cur_lines),
                            file_path=file_path,
                        )
                    )
                cur_lines = []
            cur_start = idx + 1
            continue
        if s == "...":
            if cur_lines:
                parsed = _YamlBlockParser(cur_lines).parse()
                if parsed is not None:
                    docs.append(
                        ParsedDocument(
                            data=parsed,
                            start_line=cur_start,
                            raw_text="\n".join(x[1] for x in cur_lines),
                            file_path=file_path,
                        )
                    )
                cur_lines = []
            cur_start = idx + 1
            continue
        cur_lines.append((idx, line))

    if cur_lines:
        parsed = _YamlBlockParser(cur_lines).parse()
        if parsed is not None:
            docs.append(
                ParsedDocument(
                    data=parsed,
                    start_line=cur_start,
                    raw_text="\n".join(x[1] for x in cur_lines),
                    file_path=file_path,
                )
            )
    return docs


def parse_manifest_file(path: Path) -> list[ParsedDocument]:
    """Read and parse a .yaml, .yml, or .json manifest file."""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    return parse_yaml_documents(text, file_path=str(path))


def collect_manifest_files(target: Path) -> list[Path]:
    """Recursively collect .yaml, .yml, and .json files in deterministic sorted order."""
    if target.is_file():
        return [target] if target.suffix.lower() in {".yaml", ".yml", ".json"} else []
    if not target.is_dir():
        return []
    files: list[Path] = []
    for p in sorted(target.rglob("*")):
        if p.is_file() and p.suffix.lower() in {".yaml", ".yml", ".json"}:
            files.append(p)
    return files


def as_bool(val: Any, default: bool | None = None) -> bool | None:
    if isinstance(val, bool):
        return val
    if isinstance(val, str):
        low = val.strip().lower()
        if low in ("true", "yes", "1", "on"):
            return True
        if low in ("false", "no", "0", "off"):
            return False
    if isinstance(val, int):
        return bool(val)
    return default


def as_list(val: Any) -> list[Any]:
    if val is None:
        return []
    if isinstance(val, list):
        return val
    return [val]


def resource_label(doc: dict[str, Any], fallback: str = "unknown") -> str:
    kind = str(doc.get("kind") or fallback)
    meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
    ns = str(meta.get("namespace") or "")
    name = str(meta.get("name") or "")
    if ns and name:
        return f"{kind}/{ns}/{name}"
    if name:
        return f"{kind}/{name}"
    return kind


def make_finding(
    rule_id: str,
    resource: str,
    file_path: str,
    line: int,
    evidence: str,
    rules_map: dict[str, RuleMeta] = RULES,
) -> Finding:
    meta = rules_map[rule_id]
    return Finding(
        rule_id=meta.rule_id,
        pillar=meta.pillar,
        severity=meta.severity,
        title=meta.title,
        resource=resource,
        file_path=file_path,
        line=max(1, int(line)),
        evidence=evidence,
        remediation=meta.remediation,
        compliance=list(meta.compliance),
        pack=meta.pack,
        cwe=meta.cwe,
    )


# =============================================================================
# Pillar I Rule Evaluators (CEBF-001 through CEBF-015)
# =============================================================================

_IMDS_CIDRS = {"169.254.169.254/32", "169.254.169.254", "169.254.0.0/16"}
_CONTROL_PLANE_PORTS = {"10250", "10255", "6443", "2379", "2380"}
_PRIV_ESC_SYMS = {
    "commit_creds",
    "sys_setuid",
    "__x64_sys_setuid",
    "sys_setresuid",
    "__x64_sys_setresuid",
    "sys_setgid",
    "prepare_kernel_cred",
    "security_bprm_check",
    "cap_capable",
}
_ESCAPE_SYMS = {
    "unshare",
    "sys_unshare",
    "__x64_sys_unshare",
    "setns",
    "sys_setns",
    "__x64_sys_setns",
    "mount",
    "sys_mount",
    "__x64_sys_mount",
    "bpf",
    "sys_bpf",
    "__x64_sys_bpf",
    "init_module",
    "sys_init_module",
    "__x64_sys_init_module",
    "finit_module",
    "ptrace",
}
_ENFORCE_ACTIONS = {"sigkill", "override", "signal"}
_WILDCARD_HTTP_PATHS = {".*", "/.*", "*", "^/.*$", "^.*$", "/*"}
_CRITICAL_FALCO_KEYWORDS = (
    "escape",
    "shell",
    "shadow",
    "privilege",
    "container",
    "miner",
    "mount",
    "ptrace",
    "setuid",
    "token",
    "root",
    "namespace",
    "kernel",
)


def _is_cilium_policy(doc: dict[str, Any]) -> bool:
    kind = str(doc.get("kind") or "")
    return kind in ("CiliumNetworkPolicy", "CiliumClusterwideNetworkPolicy")


def _is_cilium_config_doc(doc: dict[str, Any]) -> bool:
    if not isinstance(doc, dict):
        return False
    kind = str(doc.get("kind") or "")
    meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
    name = str(meta.get("name") or "").lower()
    if kind == "ConfigMap" and ("cilium" in name or _has_cilium_cm_keys(doc.get("data"))):
        return True
    if kind:
        return False
    # Helm values style dict
    cilium_keys = {
        "encryption",
        "kubeProxyReplacement",
        "hubble",
        "hostFirewall",
        "policyAuditMode",
        "enablePolicy",
        "policyEnforcementMode",
        "bpf",
        "ipam",
        "tunnelProtocol",
        "routingMode",
    }
    return bool(set(doc.keys()) & cilium_keys)


def _has_cilium_cm_keys(data: Any) -> bool:
    if not isinstance(data, dict):
        return False
    markers = {
        "enable-wireguard",
        "enable-ipsec",
        "kube-proxy-replacement",
        "enable-hubble",
        "policy-audit-mode",
        "enable-policy",
        "enable-host-firewall",
        "enable-host-legacy-routing",
    }
    return bool(set(data.keys()) & markers)


def _is_tetragon_policy(doc: dict[str, Any]) -> bool:
    kind = str(doc.get("kind") or "")
    return kind in ("TracingPolicy", "TracingPolicyNamespaced")


def _is_falco_engine_config(doc: dict[str, Any]) -> bool:
    if not isinstance(doc, dict):
        return False
    kind = str(doc.get("kind") or "")
    meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
    name = str(meta.get("name") or "").lower()
    if kind == "ConfigMap" and "falco" in name:
        return True
    if kind:
        return False
    falco_keys = {"engine", "driver", "syscall_event_drops", "falco", "json_output", "rules_files"}
    return bool(set(doc.keys()) & falco_keys)


def _extract_falco_rules(parsed: Any) -> list[dict[str, Any]]:
    """Extract Falco rule entries from a top-level list, wrapper dict, or ConfigMap."""
    rules: list[dict[str, Any]] = []
    if isinstance(parsed, list):
        for item in parsed:
            if isinstance(item, dict) and ("rule" in item or "macro" in item or "list" in item):
                rules.append(item)
    elif isinstance(parsed, dict):
        if "rule" in parsed:
            rules.append(parsed)
        elif isinstance(parsed.get("rules"), list):
            for item in parsed["rules"]:
                if isinstance(item, dict) and "rule" in item:
                    rules.append(item)
        elif str(parsed.get("kind") or "") == "ConfigMap" and isinstance(parsed.get("data"), dict):
            for k, v in parsed["data"].items():
                if isinstance(v, str) and ("rule" in k.lower() or "- rule:" in v):
                    for subdoc in parse_yaml_documents(v):
                        rules.extend(_extract_falco_rules(subdoc.data))
    return rules


def _get_specs(doc: dict[str, Any]) -> list[dict[str, Any]]:
    specs: list[dict[str, Any]] = []
    if isinstance(doc.get("spec"), dict):
        specs.append(doc["spec"])
    if isinstance(doc.get("specs"), list):
        for s in doc["specs"]:
            if isinstance(s, dict):
                specs.append(s)
    return specs


def _is_default_deny_cnp(doc: dict[str, Any]) -> bool:
    if not _is_cilium_policy(doc):
        return False
    for spec in _get_specs(doc):
        es = spec.get("endpointSelector")
        if es == {} or es is None:
            has_empty_ingress = "ingress" in spec and spec["ingress"] == []
            has_empty_egress = "egress" in spec and spec["egress"] == []
            if has_empty_ingress or has_empty_egress:
                return True
            if spec.get("ingressDeny") or spec.get("egressDeny"):
                return True
    return False


def _audit_cilium_policy_doc(doc: dict[str, Any], file_path: str, line: int) -> list[Finding]:
    findings: list[Finding] = []
    res = resource_label(doc, "CiliumNetworkPolicy")
    kind = str(doc.get("kind") or "")

    for spec in _get_specs(doc):
        # CEBF-001: enableDefaultDeny disabled or wildcard world/all entities or empty {} allow-all
        edd = spec.get("enableDefaultDeny")
        if isinstance(edd, dict):
            if as_bool(edd.get("ingress")) is False or as_bool(edd.get("egress")) is False:
                findings.append(
                    make_finding(
                        "CEBF-001",
                        res,
                        file_path,
                        line,
                        f"spec.enableDefaultDeny disables default-deny enforcement: {edd}",
                    )
                )

        ingress_rules = as_list(spec.get("ingress"))
        egress_rules = as_list(spec.get("egress"))
        is_node_policy = "nodeSelector" in spec
        ep_sel = spec.get("endpointSelector")
        is_broad_selector = ep_sel == {} or (is_node_policy and spec.get("nodeSelector") == {})

        # Collect whether the policy has any toFQDNs allowlist (used for CEBF-003)
        policy_has_fqdns = any(
            isinstance(r, dict) and bool(r.get("toFQDNs")) for r in egress_rules
        )

        for rule in ingress_rules:
            if not isinstance(rule, dict):
                continue
            if rule == {}:
                if is_node_policy:
                    findings.append(
                        make_finding(
                            "CEBF-015",
                            res,
                            file_path,
                            line,
                            "Node-level CiliumClusterwideNetworkPolicy has empty {} allow-all ingress rule.",
                        )
                    )
                else:
                    findings.append(
                        make_finding(
                            "CEBF-001",
                            res,
                            file_path,
                            line,
                            "Empty {} ingress rule allows unrestricted traffic from all sources.",
                        )
                    )
                continue

            from_entities = [str(e).lower() for e in as_list(rule.get("fromEntities"))]
            if is_node_policy:
                if any(e in ("all", "world") for e in from_entities) and not rule.get("toPorts"):
                    findings.append(
                        make_finding(
                            "CEBF-015",
                            res,
                            file_path,
                            line,
                            f"Node-level CCNP allows unrestricted host ingress fromEntities={from_entities}.",
                        )
                    )
                from_cidrs = [str(c) for c in as_list(rule.get("fromCIDR"))]
                if any(c in ("0.0.0.0/0", "::/0") for c in from_cidrs) and not rule.get("toPorts"):
                    findings.append(
                        make_finding(
                            "CEBF-015",
                            res,
                            file_path,
                            line,
                            f"Node-level CCNP allows unrestricted host ingress fromCIDR={from_cidrs} without port scoping.",
                        )
                    )
            else:
                if any(e in ("all", "world") for e in from_entities):
                    findings.append(
                        make_finding(
                            "CEBF-001",
                            res,
                            file_path,
                            line,
                            f"Wildcard ingress fromEntities={from_entities} violates zero-trust microsegmentation.",
                        )
                    )

            # CEBF-004: L7 HTTP rules on ingress
            findings.extend(_check_http_l7_rules(rule, res, file_path, line))

        for rule in egress_rules:
            if not isinstance(rule, dict):
                continue
            if rule == {}:
                findings.append(
                    make_finding(
                        "CEBF-001",
                        res,
                        file_path,
                        line,
                        "Empty {} egress rule allows unrestricted outbound traffic.",
                    )
                )
                continue

            to_entities = [str(e).lower() for e in as_list(rule.get("toEntities"))]
            if any(e in ("world", "all") for e in to_entities):
                findings.append(
                    make_finding(
                        "CEBF-001",
                        res,
                        file_path,
                        line,
                        f"Wildcard egress toEntities={to_entities} permits unrestricted external egress.",
                    )
                )

            # CEBF-002: Broad CIDR egress 0.0.0.0/0 or ::/0 without toFQDNs or except
            has_fqdn = bool(rule.get("toFQDNs"))
            to_cidrs = [str(c).strip() for c in as_list(rule.get("toCIDR"))]
            for cidr in to_cidrs:
                if cidr in ("0.0.0.0/0", "::/0") and not has_fqdn:
                    findings.append(
                        make_finding(
                            "CEBF-002",
                            res,
                            file_path,
                            line,
                            f"Unrestricted egress toCIDR='{cidr}' without toFQDNs allowlist or except exclusions.",
                        )
                    )
                if cidr in _IMDS_CIDRS:
                    findings.append(
                        make_finding(
                            "CEBF-010",
                            res,
                            file_path,
                            line,
                            f"Egress rule explicitly allows cloud IMDS CIDR '{cidr}'.",
                        )
                    )

            for cset in as_list(rule.get("toCIDRSet")):
                if not isinstance(cset, dict):
                    continue
                cidr = str(cset.get("cidr") or "").strip()
                excepts = [str(x).strip() for x in as_list(cset.get("except"))]
                if cidr in ("0.0.0.0/0", "::/0") and not excepts and not has_fqdn:
                    findings.append(
                        make_finding(
                            "CEBF-002",
                            res,
                            file_path,
                            line,
                            f"toCIDRSet cidr='{cidr}' missing explicit 'except' exclusions and toFQDNs allowlist.",
                        )
                    )
                if cidr in _IMDS_CIDRS and not any(ex in _IMDS_CIDRS for ex in excepts):
                    findings.append(
                        make_finding(
                            "CEBF-010",
                            res,
                            file_path,
                            line,
                            f"toCIDRSet permits cloud IMDS access via cidr='{cidr}'.",
                        )
                    )

            # CEBF-010: Unrestricted kube-apiserver / host / remote-node or Kubelet/API ports
            to_ports_list = as_list(rule.get("toPorts"))
            if any(e in ("kube-apiserver", "host", "remote-node") for e in to_entities) and not to_ports_list:
                findings.append(
                    make_finding(
                        "CEBF-010",
                        res,
                        file_path,
                        line,
                        f"Egress allows unrestricted access to sensitive entity {to_entities} without port scoping.",
                    )
                )

            if is_broad_selector or kind == "CiliumClusterwideNetworkPolicy":
                for tp in to_ports_list:
                    if not isinstance(tp, dict):
                        continue
                    for pentry in as_list(tp.get("ports")):
                        if isinstance(pentry, dict) and str(pentry.get("port") or "") in _CONTROL_PLANE_PORTS:
                            if is_broad_selector:
                                findings.append(
                                    make_finding(
                                        "CEBF-010",
                                        res,
                                        file_path,
                                        line,
                                        f"Broad selector permits egress to control-plane/Kubelet port {pentry.get('port')}.",
                                    )
                                )

            # CEBF-003: L7 DNS visibility check on port 53
            for tp in to_ports_list:
                if not isinstance(tp, dict):
                    continue
                ports = as_list(tp.get("ports"))
                has_dns_port = any(
                    isinstance(p, dict) and str(p.get("port") or "") == "53"
                    for p in ports
                )
                if has_dns_port:
                    l7_rules = tp.get("rules") if isinstance(tp.get("rules"), dict) else {}
                    dns_rules = as_list(l7_rules.get("dns"))
                    if not dns_rules:
                        findings.append(
                            make_finding(
                                "CEBF-003",
                                res,
                                file_path,
                                line,
                                "Port 53 egress rule lacks L7 rules.dns visibility, enabling blind DNS tunneling.",
                            )
                        )
                    else:
                        only_wildcard_dns = all(
                            isinstance(d, dict) and str(d.get("matchPattern") or "").strip() == "*"
                            and not d.get("matchName")
                            for d in dns_rules
                        )
                        if only_wildcard_dns and not policy_has_fqdns:
                            findings.append(
                                make_finding(
                                    "CEBF-003",
                                    res,
                                    file_path,
                                    line,
                                    "Port 53 rules.dns uses wildcard matchPattern='*' without accompanying toFQDNs allowlist.",
                                )
                            )

            # CEBF-004: L7 HTTP rules on egress
            findings.extend(_check_http_l7_rules(rule, res, file_path, line))

    return findings


def _check_http_l7_rules(rule: dict[str, Any], res: str, file_path: str, line: int) -> list[Finding]:
    findings: list[Finding] = []
    for tp in as_list(rule.get("toPorts")):
        if not isinstance(tp, dict):
            continue
        l7 = tp.get("rules")
        if not isinstance(l7, dict):
            continue
        http_rules = l7.get("http")
        if http_rules is None:
            continue
        for h in as_list(http_rules):
            if not isinstance(h, dict):
                continue
            path_val = str(h.get("path") or "").strip()
            method_val = str(h.get("method") or "").strip()
            if h == {}:
                findings.append(
                    make_finding(
                        "CEBF-004",
                        res,
                        file_path,
                        line,
                        "Empty L7 HTTP rule {} permits arbitrary HTTP methods and paths.",
                    )
                )
            elif path_val in _WILDCARD_HTTP_PATHS:
                findings.append(
                    make_finding(
                        "CEBF-004",
                        res,
                        file_path,
                        line,
                        f"Overly permissive L7 HTTP path='{path_val}' bypasses least-privilege API microsegmentation.",
                    )
                )
            elif not method_val or method_val in (".*", "*"):
                findings.append(
                    make_finding(
                        "CEBF-004",
                        res,
                        file_path,
                        line,
                        f"L7 HTTP rule for path='{path_val or '(any)'}' has unconstrained method='{method_val or 'ANY'}'.",
                    )
                )
    return findings


def _audit_cilium_config_doc(doc: dict[str, Any], file_path: str, line: int) -> list[Finding]:
    findings: list[Finding] = []
    kind = str(doc.get("kind") or "")
    res = resource_label(doc, "CiliumConfig")

    if kind == "ConfigMap":
        data = doc.get("data") if isinstance(doc.get("data"), dict) else {}
        # CEBF-005: Encryption in cilium-config ConfigMap
        wg = as_bool(data.get("enable-wireguard"))
        ipsec = as_bool(data.get("enable-ipsec"))
        enc_node = as_bool(data.get("encrypt-node"))
        if ("enable-wireguard" in data or "enable-ipsec" in data or "encrypt-node" in data):
            if not (wg is True or ipsec is True):
                findings.append(
                    make_finding(
                        "CEBF-005",
                        res,
                        file_path,
                        line,
                        f"cilium-config disables transparent encryption (enable-wireguard={wg}, enable-ipsec={ipsec}).",
                    )
                )
            elif enc_node is False:
                findings.append(
                    make_finding(
                        "CEBF-005",
                        res,
                        file_path,
                        line,
                        "cilium-config sets encrypt-node=false, leaving node-to-node traffic unencrypted.",
                    )
                )

        # CEBF-006: kube-proxy replacement & BPF host routing
        if "kube-proxy-replacement" in data:
            kpr = str(data.get("kube-proxy-replacement")).strip().lower()
            if kpr in ("false", "disabled", "partial", "probe", "none"):
                findings.append(
                    make_finding(
                        "CEBF-006",
                        res,
                        file_path,
                        line,
                        f"kube-proxy-replacement='{kpr}' leaves legacy iptables datapath vectors exposed.",
                    )
                )
        if as_bool(data.get("enable-host-legacy-routing")) is True:
            findings.append(
                make_finding(
                    "CEBF-006",
                    res,
                    file_path,
                    line,
                    "enable-host-legacy-routing='true' disables eBPF host-routing.",
                )
            )
        if as_bool(data.get("enable-bpf-masquerade")) is False:
            findings.append(
                make_finding(
                    "CEBF-006",
                    res,
                    file_path,
                    line,
                    "enable-bpf-masquerade='false' falls back to iptables masquerading.",
                )
            )

        # CEBF-007: Hubble in ConfigMap
        if as_bool(data.get("enable-hubble")) is False:
            findings.append(
                make_finding(
                    "CEBF-007",
                    res,
                    file_path,
                    line,
                    "enable-hubble='false' blinds kernel-level L3-L7 network flow observability.",
                )
            )
        if as_bool(data.get("hubble-disable-tls")) is True:
            findings.append(
                make_finding(
                    "CEBF-007",
                    res,
                    file_path,
                    line,
                    "hubble-disable-tls='true' exposes Hubble flow telemetry over unencrypted channels.",
                )
            )

        # CEBF-014: Policy audit mode / enable-policy=never
        if as_bool(data.get("policy-audit-mode")) is True:
            findings.append(
                make_finding(
                    "CEBF-014",
                    res,
                    file_path,
                    line,
                    "policy-audit-mode='true' logs violations without dropping unauthorized packets.",
                )
            )
        if str(data.get("enable-policy") or "").strip().lower() == "never":
            findings.append(
                make_finding(
                    "CEBF-014",
                    res,
                    file_path,
                    line,
                    "enable-policy='never' completely disables Cilium network policy enforcement.",
                )
            )

        # CEBF-015: Host firewall
        if as_bool(data.get("enable-host-firewall")) is False:
            findings.append(
                make_finding(
                    "CEBF-015",
                    res,
                    file_path,
                    line,
                    "enable-host-firewall='false' leaves node host-network interfaces unprotected.",
                )
            )
        return findings

    # Helm values style dictionary
    # CEBF-005
    if "encryption" in doc and isinstance(doc["encryption"], dict):
        enc = doc["encryption"]
        enabled = as_bool(enc.get("enabled"))
        enc_type = str(enc.get("type") or "").strip().lower()
        node_enc = as_bool(enc.get("nodeEncryption"))
        if enabled is False:
            findings.append(
                make_finding(
                    "CEBF-005",
                    res,
                    file_path,
                    line,
                    "Cilium Helm values set encryption.enabled=false.",
                )
            )
        elif enabled is True and enc_type not in ("wireguard", "ipsec"):
            findings.append(
                make_finding(
                    "CEBF-005",
                    res,
                    file_path,
                    line,
                    f"Cilium encryption.type='{enc_type or 'unset'}' is not wireguard or ipsec.",
                )
            )
        elif enabled is True and node_enc is False:
            findings.append(
                make_finding(
                    "CEBF-005",
                    res,
                    file_path,
                    line,
                    "Cilium encryption.nodeEncryption=false leaves node-to-node traffic plaintext.",
                )
            )

    # CEBF-006
    if "kubeProxyReplacement" in doc:
        kpr = doc["kubeProxyReplacement"]
        kpr_s = str(kpr).strip().lower()
        if kpr is False or kpr_s in ("false", "disabled", "partial", "probe", "none"):
            findings.append(
                make_finding(
                    "CEBF-006",
                    res,
                    file_path,
                    line,
                    f"kubeProxyReplacement={kpr!r} leaves legacy iptables service routing active.",
                )
            )
    if isinstance(doc.get("bpf"), dict):
        bpf = doc["bpf"]
        if as_bool(bpf.get("hostLegacyRouting")) is True:
            findings.append(
                make_finding(
                    "CEBF-006",
                    res,
                    file_path,
                    line,
                    "bpf.hostLegacyRouting=true disables native eBPF host routing.",
                )
            )
        if as_bool(bpf.get("masquerade")) is False:
            findings.append(
                make_finding(
                    "CEBF-006",
                    res,
                    file_path,
                    line,
                    "bpf.masquerade=false disables eBPF masquerading.",
                )
            )

    # CEBF-007
    if isinstance(doc.get("hubble"), dict):
        hub = doc["hubble"]
        if as_bool(hub.get("enabled")) is False:
            findings.append(
                make_finding(
                    "CEBF-007",
                    res,
                    file_path,
                    line,
                    "hubble.enabled=false disables eBPF L3-L7 network flow observability.",
                )
            )
        else:
            tls = hub.get("tls") if isinstance(hub.get("tls"), dict) else {}
            relay = hub.get("relay") if isinstance(hub.get("relay"), dict) else {}
            if as_bool(tls.get("enabled")) is False:
                findings.append(
                    make_finding(
                        "CEBF-007",
                        res,
                        file_path,
                        line,
                        "hubble.tls.enabled=false exposes Hubble Relay flows without TLS encryption.",
                    )
                )
            elif as_bool(relay.get("enabled")) is True and isinstance(relay.get("tls"), dict):
                if as_bool(relay["tls"].get("enabled")) is False:
                    findings.append(
                        make_finding(
                            "CEBF-007",
                            res,
                            file_path,
                            line,
                            "hubble.relay.tls.enabled=false exposes Hubble Relay without TLS.",
                        )
                    )
            export = hub.get("export") if isinstance(hub.get("export"), dict) else {}
            if isinstance(export.get("static"), dict) and as_bool(export["static"].get("enabled")) is False:
                findings.append(
                    make_finding(
                        "CEBF-007",
                        res,
                        file_path,
                        line,
                        "hubble.export.static.enabled=false disables persistent flow audit export.",
                    )
                )

    # CEBF-014
    if as_bool(doc.get("policyAuditMode")) is True:
        findings.append(
            make_finding(
                "CEBF-014",
                res,
                file_path,
                line,
                "policyAuditMode=true leaves Cilium in audit-only non-enforcing mode.",
            )
        )
    pol_mode = str(doc.get("enablePolicy") or doc.get("policyEnforcementMode") or "").strip().lower()
    if pol_mode == "never":
        findings.append(
            make_finding(
                "CEBF-014",
                res,
                file_path,
                line,
                f"Policy enforcement mode set to '{pol_mode}', disabling network policy drops.",
            )
        )

    # CEBF-015
    if isinstance(doc.get("hostFirewall"), dict):
        if as_bool(doc["hostFirewall"].get("enabled")) is False:
            findings.append(
                make_finding(
                    "CEBF-015",
                    res,
                    file_path,
                    line,
                    "hostFirewall.enabled=false disables Cilium node-level host firewall.",
                )
            )

    return findings


def _hook_has_enforcement(hook: dict[str, Any]) -> bool:
    for sel in as_list(hook.get("selectors")):
        if not isinstance(sel, dict):
            continue
        for act in as_list(sel.get("matchActions")):
            if isinstance(act, dict):
                a = str(act.get("action") or "").strip().lower()
                if a in _ENFORCE_ACTIONS:
                    return True
    return False


def _audit_tetragon_doc(doc: dict[str, Any], file_path: str, line: int) -> list[Finding]:
    findings: list[Finding] = []
    res = resource_label(doc, "TracingPolicy")
    spec = doc.get("spec") if isinstance(doc.get("spec"), dict) else {}
    meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
    name_low = str(meta.get("name") or "").lower()

    hooks: list[dict[str, Any]] = []
    for field_name in ("kprobes", "tracepoints", "lsmHooks", "uprobes"):
        for h in as_list(spec.get(field_name)):
            if isinstance(h, dict):
                hooks.append(h)

    covered_escape_bases: set[str] = set()
    priv_hooks_found = 0

    for h in hooks:
        call_name = str(h.get("call") or h.get("hook") or h.get("event") or "").strip().lower()
        enforced = _hook_has_enforcement(h)

        if any(sym in call_name for sym in _PRIV_ESC_SYMS):
            priv_hooks_found += 1
            if not enforced:
                findings.append(
                    make_finding(
                        "CEBF-008",
                        res,
                        file_path,
                        line,
                        f"Tetragon hook '{call_name}' lacks Sigkill/Override enforcement action.",
                    )
                )

        if any(sym in call_name for sym in _ESCAPE_SYMS):
            for base in ("unshare", "setns", "mount", "bpf", "init_module"):
                if base in call_name:
                    covered_escape_bases.add(base)
            if not enforced:
                findings.append(
                    make_finding(
                        "CEBF-009",
                        res,
                        file_path,
                        line,
                        f"Tetragon container-escape hook '{call_name}' runs observe-only without Sigkill/Override.",
                    )
                )

    # Policy explicitly named for privilege escalation but has no priv-esc hooks
    if not priv_hooks_found and any(k in name_low for k in ("priv", "cred", "escalat")):
        findings.append(
            make_finding(
                "CEBF-008",
                res,
                file_path,
                line,
                f"Privilege-escalation TracingPolicy '{res}' defines no commit_creds/setuid/bprm_check hooks.",
            )
        )

    # Policy explicitly named for container escape / namespace / syscall defense missing escape syscalls
    if any(k in name_low for k in ("escape", "namespace", "syscall", "breakout")):
        required = {"unshare", "setns", "mount", "bpf", "init_module"}
        missing = sorted(required - covered_escape_bases)
        if missing:
            findings.append(
                make_finding(
                    "CEBF-009",
                    res,
                    file_path,
                    line,
                    f"Container-escape TracingPolicy '{res}' ignores escape syscalls: {', '.join(missing)}.",
                )
            )
    elif not hooks:
        findings.append(
            make_finding(
                "CEBF-009",
                res,
                file_path,
                line,
                f"Tetragon TracingPolicy '{res}' defines zero kernel hooks.",
            )
        )

    return findings


def _audit_falco_rules(rules: list[dict[str, Any]], file_path: str, line: int) -> list[Finding]:
    findings: list[Finding] = []
    rule_entries = [r for r in rules if "rule" in r]
    if not rule_entries:
        return findings

    has_shell = False
    has_sensitive_file = False
    has_miner = False

    for r in rule_entries:
        rname = str(r.get("rule") or "unnamed-falco-rule")
        rname_low = rname.lower()
        cond = str(r.get("condition") or "").lower()
        prio = str(r.get("priority") or "").strip().upper()
        enabled = as_bool(r.get("enabled"), default=True)
        override = r.get("override") if isinstance(r.get("override"), dict) else {}
        ov_enabled = as_bool(override.get("enabled"))
        ov_prio = str(override.get("priority") or "").strip().upper()

        # CEBF-012: Suppressed or downgraded rules
        if enabled is False:
            findings.append(
                make_finding(
                    "CEBF-012",
                    f"FalcoRule/{rname}",
                    file_path,
                    line,
                    f"Falco rule '{rname}' is explicitly disabled (enabled: false).",
                )
            )
        elif ov_enabled is False:
            findings.append(
                make_finding(
                    "CEBF-012",
                    f"FalcoRule/{rname}",
                    file_path,
                    line,
                    f"Falco rule '{rname}' is suppressed via override.enabled=false.",
                )
            )

        effective_prio = ov_prio or prio
        is_critical_rule = any(kw in rname_low or kw in cond for kw in _CRITICAL_FALCO_KEYWORDS)
        if is_critical_rule and effective_prio in ("DEBUG", "INFO", "INFORMATIONAL"):
            findings.append(
                make_finding(
                    "CEBF-012",
                    f"FalcoRule/{rname}",
                    file_path,
                    line,
                    f"Critical Falco rule '{rname}' downgraded to priority='{effective_prio}'.",
                )
            )

        # Count active high-severity detections for CEBF-011
        is_active = (enabled is not False) and (ov_enabled is not False)
        is_strong_cond = bool(cond.strip()) and cond.strip() not in ("false", "never", "0")
        is_alert_prio = effective_prio not in ("DEBUG", "INFO", "INFORMATIONAL", "")

        if is_active and is_strong_cond and is_alert_prio:
            combined = f"{rname_low} {cond}"
            if any(k in combined for k in ("shell", "bash", "sh_procs", "terminal", "/bin/sh", "interactive")):
                has_shell = True
            if any(k in combined for k in ("/etc/shadow", "serviceaccount", "sensitive_files", "secrets", "kubeconfig", "shadow")):
                has_sensitive_file = True
            if any(k in combined for k in ("miner", "xmrig", "stratum", "crypto", "monero", "mining")):
                has_miner = True

    missing_classes: list[str] = []
    if not has_shell:
        missing_classes.append("interactive shell spawn")
    if not has_sensitive_file:
        missing_classes.append("sensitive file/SA token read")
    if not has_miner:
        missing_classes.append("crypto-miner execution")

    if missing_classes:
        findings.append(
            make_finding(
                "CEBF-011",
                f"FalcoRuleSet/{Path(file_path).name}",
                file_path,
                line,
                f"Falco rule set missing active high-severity coverage for: {', '.join(missing_classes)}.",
            )
        )

    return findings


def _audit_falco_engine_doc(doc: dict[str, Any], file_path: str, line: int) -> list[Finding]:
    findings: list[Finding] = []
    res = resource_label(doc, "FalcoEngineConfig")
    cfg = doc

    if str(doc.get("kind") or "") == "ConfigMap" and isinstance(doc.get("data"), dict):
        embedded = doc["data"].get("falco.yaml")
        if isinstance(embedded, str):
            subdocs = parse_yaml_documents(embedded, file_path=file_path)
            if subdocs and isinstance(subdocs[0].data, dict):
                cfg = subdocs[0].data

    if isinstance(cfg.get("falco"), dict) and "engine" not in cfg and "driver" not in cfg:
        cfg = cfg["falco"]

    engine = cfg.get("engine") if isinstance(cfg.get("engine"), dict) else {}
    driver = cfg.get("driver") if isinstance(cfg.get("driver"), dict) else {}
    kind = str(engine.get("kind") or driver.get("kind") or "").strip().lower()

    if kind and kind != "modern_ebpf":
        findings.append(
            make_finding(
                "CEBF-013",
                res,
                file_path,
                line,
                f"Falco driver/engine uses '{kind}' instead of modern CO-RE eBPF ('modern_ebpf').",
            )
        )

    if "syscall_event_drops" in cfg and isinstance(cfg["syscall_event_drops"], dict):
        drops = cfg["syscall_event_drops"]
        actions = [str(a).strip().lower() for a in as_list(drops.get("actions"))]
        if not actions or "alert" not in actions or actions == ["ignore"]:
            findings.append(
                make_finding(
                    "CEBF-013",
                    res,
                    file_path,
                    line,
                    f"Falco syscall_event_drops.actions={actions} lacks 'alert' notification on telemetry drops.",
                )
            )
    elif kind == "modern_ebpf" and "syscall_event_drops" not in cfg and len(cfg.keys()) >= 3:
        findings.append(
            make_finding(
                "CEBF-013",
                res,
                file_path,
                line,
                "Falco engine config omits syscall_event_drops alerting configuration.",
            )
        )

    return findings


def audit_documents(docs: list[ParsedDocument]) -> list[Finding]:
    """Run all 15 Pillar I rules (CEBF-001..CEBF-015) over parsed documents."""
    findings: list[Finding] = []
    namespaces_seen: list[tuple[str, str, int]] = []
    default_deny_namespaces: set[str] = set()
    has_clusterwide_default_deny = False

    # Aggregate Falco rules across documents per file
    falco_rules_by_file: dict[str, tuple[int, list[dict[str, Any]]]] = {}

    for pdoc in docs:
        data = pdoc.data
        fp = pdoc.file_path
        ln = pdoc.start_line

        # Falco rules can be top-level list or dict
        frules = _extract_falco_rules(data)
        if frules:
            if fp not in falco_rules_by_file:
                falco_rules_by_file[fp] = (ln, [])
            falco_rules_by_file[fp][1].extend(frules)

        if not isinstance(data, dict):
            continue

        kind = str(data.get("kind") or "")
        meta = data.get("metadata") if isinstance(data.get("metadata"), dict) else {}

        if kind == "Namespace":
            ns_name = str(meta.get("name") or "")
            labels = meta.get("labels") if isinstance(meta.get("labels"), dict) else {}
            # Only enforce Cilium default-deny check on namespaces explicitly opting into Cilium
            # or non-system workload namespaces when Cilium policies are also present in the scan
            if ns_name and ns_name not in ("kube-system", "kube-public", "kube-node-lease", "istio-system"):
                if labels.get("cilium.io/policy-enforced") == "false" or labels.get("security.cilium.io/managed") == "true":
                    namespaces_seen.append((ns_name, fp, ln))

        if _is_cilium_policy(data):
            if _is_default_deny_cnp(data):
                if kind == "CiliumClusterwideNetworkPolicy":
                    has_clusterwide_default_deny = True
                else:
                    default_deny_namespaces.add(str(meta.get("namespace") or "default"))
            findings.extend(_audit_cilium_policy_doc(data, fp, ln))
            continue

        if _is_tetragon_policy(data):
            findings.extend(_audit_tetragon_doc(data, fp, ln))
            continue

        if _is_cilium_config_doc(data):
            findings.extend(_audit_cilium_config_doc(data, fp, ln))

        if _is_falco_engine_config(data):
            findings.extend(_audit_falco_engine_doc(data, fp, ln))

    # Cross-doc check: Cilium-managed Namespace missing default-deny CNP
    if not has_clusterwide_default_deny:
        for ns_name, fp, ln in namespaces_seen:
            if ns_name not in default_deny_namespaces:
                findings.append(
                    make_finding(
                        "CEBF-001",
                        f"Namespace/{ns_name}",
                        fp,
                        ln,
                        f"Namespace '{ns_name}' has no default-deny CiliumNetworkPolicy (endpointSelector: {{}}, ingress/egress: []).",
                    )
                )

    for fp, (ln, rlist) in falco_rules_by_file.items():
        findings.extend(_audit_falco_rules(rlist, fp, ln))

    return findings


def audit_target(target: Path) -> list[Finding]:
    """Scan a file or directory and return all Pillar I (CEBF-001..CEBF-015) findings."""
    all_docs: list[ParsedDocument] = []
    for path in collect_manifest_files(target):
        all_docs.extend(parse_manifest_file(path))
    return audit_documents(all_docs)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Pillar I: Cilium eBPF, Tetragon & Falco Runtime Security Auditor (CEBF-001..CEBF-015)"
    )
    parser.add_argument("--target", required=True, help="File or directory of Cilium/Tetragon/Falco manifests")
    parser.add_argument("--json", dest="json_out", help="Write JSON report to path (or '-' for stdout)")
    parser.add_argument("--fail-on", default="HIGH", choices=list(SEVERITY_ORDER.keys()))
    args = parser.parse_args(argv)

    target = Path(args.target)
    if not target.exists():
        print(f"[ERROR] Target path does not exist: {target}", file=sys.stderr)
        return 2

    findings = audit_target(target)
    threshold = SEVERITY_ORDER[args.fail_on]
    breaches = [f for f in findings if SEVERITY_ORDER.get(f.severity, 0) >= threshold]

    payload = {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "pillar": PILLAR_NAME,
        "pack": PRODUCT_PACK,
        "target": str(target),
        "total_rules": len(RULES),
        "findings_count": len(findings),
        "gate_status": "BLOCKED" if breaches else "PASSED",
        "fail_on": args.fail_on,
        "findings": [asdict(f) for f in findings],
    }

    rendered = json.dumps(payload, indent=2)
    if args.json_out and args.json_out != "-":
        Path(args.json_out).write_text(rendered, encoding="utf-8")
    else:
        print(rendered)

    return 2 if breaches else 0


if __name__ == "__main__":
    raise SystemExit(main())
