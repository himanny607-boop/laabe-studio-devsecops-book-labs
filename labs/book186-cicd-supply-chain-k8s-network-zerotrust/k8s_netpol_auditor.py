#!/usr/bin/env python3
"""
k8s_netpol_auditor.py — Zero-Dependency Kubernetes NetworkPolicy, Calico & Cilium L7 Auditor
Part of Book186_EN: CI/CD Supply Chain & Kubernetes Network Zero-Trust
Ecosystem Alignment: LS-105 (KubernetesNetworkPolicyGuard Pro) / tool_215

Implements 20 deterministic defensive audit rules (KNET-001 through KNET-020)
covering Kubernetes NetworkPolicy, Calico GlobalNetworkPolicy/NetworkPolicy,
CiliumNetworkPolicy/CiliumClusterwideNetworkPolicy, workload pod specs, Services,
and CNI configuration manifests using strictly Python 3.11+ standard library.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any


SEVERITY_PENALTY: dict[str, int] = {
    "CRITICAL": 18,
    "HIGH": 12,
    "MEDIUM": 7,
    "LOW": 3,
}

CONTROL_PLANE_PORTS: set[int] = {2379, 2380, 6443, 10250, 10255}
IMDS_CIDR = "169.254.169.254/32"
IMDS_IP = "169.254.169.254"

RULE_CATALOG: dict[str, dict[str, str]] = {
    "KNET-001": {
        "title": "Workload Namespace Missing Default-Deny Ingress NetworkPolicy",
        "severity": "HIGH",
        "category": "Namespace Default-Deny Baselines",
        "remediation": "Deploy a baseline NetworkPolicy with `podSelector: {}` and `policyTypes: [Ingress]` (no ingress rules) in every workload namespace.",
    },
    "KNET-002": {
        "title": "Workload Namespace Missing Default-Deny Egress NetworkPolicy",
        "severity": "HIGH",
        "category": "Namespace Default-Deny Baselines",
        "remediation": "Deploy a baseline NetworkPolicy with `podSelector: {}` and `policyTypes: [Egress]` (no egress rules) in every workload namespace.",
    },
    "KNET-003": {
        "title": "NetworkPolicy Omits Explicit policyTypes Declaration",
        "severity": "MEDIUM",
        "category": "Namespace Default-Deny Baselines",
        "remediation": "Always explicitly list `policyTypes: [Ingress]` and/or `[Egress]` so policy enforcement intent is unambiguous.",
    },
    "KNET-004": {
        "title": "Overly Permissive Wildcard Ingress or Egress Rule Neutralizes Isolation",
        "severity": "CRITICAL",
        "category": "Namespace Default-Deny Baselines",
        "remediation": "Replace empty `{}` matchers in `ingress`, `egress`, `from`, or `to` with explicit podSelector, namespaceSelector, or CIDR allowlists.",
    },
    "KNET-005": {
        "title": "Allow Rule Omits Explicit Port Restrictions",
        "severity": "MEDIUM",
        "category": "Namespace Default-Deny Baselines",
        "remediation": "Constrain every allow rule with explicit `ports:` (port number + protocol TCP/UDP) rather than allowing all 65,535 ports.",
    },
    "KNET-006": {
        "title": "Cloud Metadata Service (IMDS 169.254.169.254/32) Egress Not Blocked",
        "severity": "CRITICAL",
        "category": "IMDS & Cloud Metadata Egress Blocking",
        "remediation": "Exclude `169.254.169.254/32` via `ipBlock.except` and deploy a cluster-wide Calico/Cilium Deny rule targeting `169.254.169.254/32`.",
    },
    "KNET-007": {
        "title": "Unrestricted Internet Egress (0.0.0.0/0 or ::/0) Without Narrow Port/CIDR Scope",
        "severity": "HIGH",
        "category": "IMDS & Cloud Metadata Egress Blocking",
        "remediation": "Replace `0.0.0.0/0` egress with specific CIDR allowlists, private NAT egress gateways, or Cilium `toFQDNs` policies.",
    },
    "KNET-008": {
        "title": "DNS Port 53 Egress Not Scoped to kube-system CoreDNS",
        "severity": "MEDIUM",
        "category": "IMDS & Cloud Metadata Egress Blocking",
        "remediation": "Restrict UDP/TCP port 53 egress exclusively to `namespaceSelector: { kubernetes.io/metadata.name: kube-system }` and `podSelector: { k8s-app: kube-dns }`.",
    },
    "KNET-009": {
        "title": "Cross-Namespace Rule Uses Empty namespaceSelector: {} (Allows All Namespaces)",
        "severity": "HIGH",
        "category": "IMDS & Cloud Metadata Egress Blocking",
        "remediation": "Scope `namespaceSelector.matchLabels` to explicit trusted namespace labels such as `kubernetes.io/metadata.name`.",
    },
    "KNET-010": {
        "title": "Cross-Namespace Policy Permits Access From default Namespace or Unlabeled Scope",
        "severity": "MEDIUM",
        "category": "IMDS & Cloud Metadata Egress Blocking",
        "remediation": "Avoid placing workloads in or granting cross-namespace ingress from the `default` namespace; use dedicated labeled namespaces.",
    },
    "KNET-011": {
        "title": "Cilium L7 HTTP/gRPC Enforcement Missing or Wildcarded",
        "severity": "MEDIUM",
        "category": "Calico GlobalNetworkPolicy & Cilium L7",
        "remediation": "Add Cilium L7 `rules.http` allowlists specifying exact HTTP methods and URI path prefixes instead of unrestricted L4 or `.*` wildcards.",
    },
    "KNET-012": {
        "title": "External Egress Missing Cilium toFQDNs Allowlist or Uses Wildcard matchPattern",
        "severity": "HIGH",
        "category": "Calico GlobalNetworkPolicy & Cilium L7",
        "remediation": "Use explicit `toFQDNs` `matchName` or tightly scoped subdomains instead of wildcard `*` patterns or open CIDRs.",
    },
    "KNET-013": {
        "title": "Calico NetworkPolicy / GlobalNetworkPolicy Missing Explicit order Field",
        "severity": "MEDIUM",
        "category": "Calico GlobalNetworkPolicy & Cilium L7",
        "remediation": "Set deterministic numeric `spec.order` values on all Calico policies to guarantee evaluation precedence.",
    },
    "KNET-014": {
        "title": "Calico GlobalNetworkPolicy Missing Tier Governance or Uses Broad selector: all() Allow",
        "severity": "HIGH",
        "category": "Calico GlobalNetworkPolicy & Cilium L7",
        "remediation": "Assign Calico GlobalNetworkPolicies to explicit governance tiers (e.g., `security`, `platform`) and avoid `selector: all()` with `Allow`.",
    },
    "KNET-015": {
        "title": "Cilium toFQDNs Policy Missing DNS L7 Visibility Rule (rules.dns)",
        "severity": "MEDIUM",
        "category": "Calico GlobalNetworkPolicy & Cilium L7",
        "remediation": "Include `rules: { dns: [{ matchPattern: ... }] }` on port 53 egress so Cilium intercepts DNS responses to populate FQDN IP caches.",
    },
    "KNET-016": {
        "title": "Policy Exposes Sensitive Kubernetes Control-Plane Ports or Unbounded Calico Pass",
        "severity": "HIGH",
        "category": "Calico GlobalNetworkPolicy & Cilium L7",
        "remediation": "Block workload egress to control-plane ports (6443, 2379, 2380, 10250) and ensure Calico tiers end with an explicit Deny.",
    },
    "KNET-017": {
        "title": "Workload Enables hostNetwork, hostPID, or hostIPC (Bypasses Pod NetworkPolicy)",
        "severity": "CRITICAL",
        "category": "eBPF WireGuard Encryption & Host Isolation",
        "remediation": "Set `hostNetwork: false`, `hostPID: false`, and `hostIPC: false` on workload pods so CNI network policies cannot be bypassed.",
    },
    "KNET-018": {
        "title": "Service Exposes NodePort or externalIPs Bypassing Ingress Controls",
        "severity": "HIGH",
        "category": "eBPF WireGuard Encryption & Host Isolation",
        "remediation": "Use `type: ClusterIP` behind a hardened Ingress/Gateway controller instead of `NodePort` or `externalIPs`.",
    },
    "KNET-019": {
        "title": "Cluster CNI Configuration Lacks Transparent WireGuard/IPsec Pod Encryption",
        "severity": "HIGH",
        "category": "eBPF WireGuard Encryption & Host Isolation",
        "remediation": "Enable transparent pod-to-pod encryption (`encryption.enabled: true`, `encryption.type: wireguard` in Cilium or `wireguardEnabled: true` in Calico).",
    },
    "KNET-020": {
        "title": "Cluster CNI Configuration Lacks Hubble or Flow-Audit Drop Observability",
        "severity": "LOW",
        "category": "eBPF WireGuard Encryption & Host Isolation",
        "remediation": "Enable Cilium Hubble (`hubble.enabled: true` with drop/dns/http metrics) or Calico flow logs for continuous policy verification.",
    },
}


@dataclass(frozen=True)
class KNetFinding:
    rule_id: str
    pillar: str
    severity: str
    title: str
    message: str
    file_path: str
    line: int
    remediation: str
    category: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class KNetAuditReport:
    target: str
    documents_scanned: int
    namespaces_evaluated: list[str]
    score: int
    grade: str
    findings: list[KNetFinding] = field(default_factory=list)
    rule_counts: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "pillar": "K8S_NETPOL",
            "tool_id": "LS-105 / tool_215",
            "target": self.target,
            "documents_scanned": self.documents_scanned,
            "namespaces_evaluated": self.namespaces_evaluated,
            "score": self.score,
            "grade": self.grade,
            "total_findings": len(self.findings),
            "rule_counts": dict(sorted(self.rule_counts.items())),
            "findings": [f.to_dict() for f in self.findings],
        }


def compute_score_and_grade(findings: list[KNetFinding]) -> tuple[int, str]:
    seen_counts: dict[str, int] = {}
    total_penalty = 0
    for f in findings:
        count = seen_counts.get(f.rule_id, 0) + 1
        seen_counts[f.rule_id] = count
        base = SEVERITY_PENALTY.get(f.severity, 5)
        if count == 1:
            total_penalty += base
        elif count <= 3:
            total_penalty += max(1, base // 3)
    score = max(0, 100 - min(100, total_penalty))
    if score >= 90:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 70:
        grade = "C"
    elif score >= 60:
        grade = "D"
    else:
        grade = "F"
    return score, grade


def _make_finding(rule_id: str, file_path: str, line: int, message: str) -> KNetFinding:
    meta = RULE_CATALOG[rule_id]
    return KNetFinding(
        rule_id=rule_id,
        pillar="K8S_NETPOL",
        severity=meta["severity"],
        title=meta["title"],
        message=message,
        file_path=file_path,
        line=max(1, line),
        remediation=meta["remediation"],
        category=meta["category"],
    )


# ---------------------------------------------------------------------------
# Zero-Dependency YAML / JSON Multi-Document Parser (Stdlib Only)
# ---------------------------------------------------------------------------

def _strip_yaml_comment(line: str) -> str:
    in_s = False
    in_d = False
    for i, ch in enumerate(line):
        if ch == "'" and not in_d:
            in_s = not in_s
        elif ch == '"' and not in_s:
            in_d = not in_d
        elif ch == "#" and not in_s and not in_d:
            if i == 0 or line[i - 1].isspace():
                return line[:i]
    return line


def _split_flow_items(inner: str) -> list[str]:
    items: list[str] = []
    buf: list[str] = []
    depth = 0
    in_s = False
    in_d = False
    for ch in inner:
        if ch == "'" and not in_d:
            in_s = not in_s
        elif ch == '"' and not in_s:
            in_d = not in_d
        elif not in_s and not in_d:
            if ch in "[{":
                depth += 1
            elif ch in "]}":
                depth -= 1
            elif ch == "," and depth == 0:
                items.append("".join(buf).strip())
                buf = []
                continue
        buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        items.append(tail)
    return items


def _parse_scalar(raw: str) -> Any:
    val = raw.strip()
    if not val or val in {"null", "Null", "NULL", "~"}:
        return None
    if val in {"true", "True", "TRUE"}:
        return True
    if val in {"false", "False", "FALSE"}:
        return False
    if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
        return val[1:-1]
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(x) for x in _split_flow_items(inner)]
    if val.startswith("{") and val.endswith("}"):
        inner = val[1:-1].strip()
        if not inner:
            return {}
        out: dict[str, Any] = {}
        for item in _split_flow_items(inner):
            if ":" in item:
                k, v = item.split(":", 1)
                out[str(_parse_scalar(k.strip()))] = _parse_scalar(v.strip())
        return out
    if re.fullmatch(r"-?\d+", val):
        return int(val)
    if re.fullmatch(r"-?\d+\.\d+", val):
        return float(val)
    return val


def _split_kv(text: str) -> tuple[str, str] | None:
    """Split a YAML key: value line respecting quotes."""
    in_s = False
    in_d = False
    for i, ch in enumerate(text):
        if ch == "'" and not in_d:
            in_s = not in_s
        elif ch == '"' and not in_s:
            in_d = not in_d
        elif ch == ":" and not in_s and not in_d:
            if i + 1 == len(text) or text[i + 1].isspace():
                return text[:i].strip(), text[i + 1 :].strip()
    return None


def _parse_yaml_block(lines: list[tuple[int, int, str]], start: int, base_indent: int) -> tuple[Any, int]:
    """Recursive indentation parser for Kubernetes/Calico/Cilium YAML manifests."""
    if start >= len(lines):
        return None, start
    _, indent, text = lines[start]
    if text.startswith("- ") or text == "-":
        return _parse_yaml_list(lines, start, indent)
    return _parse_yaml_dict(lines, start, indent)


def _parse_yaml_list(lines: list[tuple[int, int, str]], start: int, list_indent: int) -> tuple[list[Any], int]:
    result: list[Any] = []
    i = start
    n = len(lines)
    while i < n:
        _, indent, text = lines[i]
        if indent < list_indent:
            break
        if indent > list_indent:
            break
        if not (text.startswith("- ") or text == "-"):
            break

        rest = text[2:].strip() if text.startswith("- ") else ""
        if not rest:
            i += 1
            if i < n and lines[i][1] > list_indent:
                val, i = _parse_yaml_block(lines, i, lines[i][1])
                result.append(val)
            else:
                result.append({})
            continue

        # Check if inline mapping on list item line: `- key: val`
        kv = _split_kv(rest)
        if kv is not None and not (rest.startswith("{") and rest.endswith("}")) and not (rest.startswith("[") and rest.endswith("]")):
            item_indent = list_indent + 2
            key = str(_parse_scalar(kv[0]))
            val_raw = kv[1]
            item_dict: dict[str, Any] = {}
            i += 1
            if val_raw == "" or val_raw in {"|", ">", "|-", ">-"}:
                if val_raw in {"|", ">", "|-", ">-"}:
                    block_lines: list[str] = []
                    while i < n and lines[i][1] > item_indent:
                        block_lines.append(lines[i][2])
                        i += 1
                    item_dict[key] = "\n".join(block_lines)
                elif i < n and lines[i][1] > item_indent:
                    sub_val, i = _parse_yaml_block(lines, i, lines[i][1])
                    item_dict[key] = sub_val
                else:
                    item_dict[key] = None
            else:
                item_dict[key] = _parse_scalar(val_raw)

            # Consume additional sibling keys belonging to this list item dict
            if i < n and lines[i][1] == item_indent and not lines[i][2].startswith("-"):
                extra_dict, i = _parse_yaml_dict(lines, i, item_indent)
                item_dict.update(extra_dict)
            result.append(item_dict)
        else:
            result.append(_parse_scalar(rest))
            i += 1
    return result, i


def _parse_yaml_dict(lines: list[tuple[int, int, str]], start: int, dict_indent: int) -> tuple[dict[str, Any], int]:
    result: dict[str, Any] = {}
    i = start
    n = len(lines)
    while i < n:
        _, indent, text = lines[i]
        if indent < dict_indent:
            break
        if indent > dict_indent:
            i += 1
            continue
        if text.startswith("- ") or text == "-":
            break

        kv = _split_kv(text)
        if kv is None:
            i += 1
            continue
        key = str(_parse_scalar(kv[0]))
        val_raw = kv[1]
        i += 1

        if val_raw in {"|", ">", "|-", ">-"}:
            block_lines: list[str] = []
            while i < n and lines[i][1] > dict_indent:
                block_lines.append(lines[i][2])
                i += 1
            result[key] = "\n".join(block_lines)
        elif val_raw == "":
            if i < n and (lines[i][1] > dict_indent or (lines[i][1] == dict_indent and (lines[i][2].startswith("- ") or lines[i][2] == "-"))):
                sub_val, i = _parse_yaml_block(lines, i, lines[i][1])
                result[key] = sub_val
            else:
                result[key] = None
        else:
            result[key] = _parse_scalar(val_raw)
    return result, i


def parse_yaml_documents(text: str) -> list[tuple[int, dict[str, Any]]]:
    """Parse JSON or multi-document YAML text into a list of (start_line, doc_dict)."""
    stripped = text.strip()
    if not stripped:
        return []
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            loaded = json.loads(stripped)
            if isinstance(loaded, dict):
                return [(1, loaded)]
            if isinstance(loaded, list):
                return [(1, d) for d in loaded if isinstance(d, dict)]
        except json.JSONDecodeError:
            pass

    raw_lines = text.splitlines()
    chunks: list[tuple[int, list[tuple[int, int, str]]]] = []
    cur_start = 1
    cur_lines: list[tuple[int, int, str]] = []

    for idx, raw in enumerate(raw_lines, start=1):
        if re.match(r"^---\s*(?:#.*)?$", raw):
            if cur_lines:
                chunks.append((cur_start, cur_lines))
                cur_lines = []
            cur_start = idx + 1
            continue
        if re.match(r"^\.\.\.\s*$", raw):
            if cur_lines:
                chunks.append((cur_start, cur_lines))
                cur_lines = []
            continue
        cleaned = _strip_yaml_comment(raw).rstrip()
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        cur_lines.append((idx, indent, cleaned.strip()))

    if cur_lines:
        chunks.append((cur_start, cur_lines))

    docs: list[tuple[int, dict[str, Any]]] = []
    for start_line, chunk in chunks:
        if not chunk:
            continue
        parsed, _ = _parse_yaml_block(chunk, 0, chunk[0][1])
        if isinstance(parsed, dict):
            docs.append((start_line, parsed))
    return docs


# ---------------------------------------------------------------------------
# Audit Rule Evaluation Helpers
# ---------------------------------------------------------------------------

def _extract_ports(port_entries: Any) -> list[int]:
    ports: list[int] = []
    if not isinstance(port_entries, list):
        return ports
    for entry in port_entries:
        if isinstance(entry, int):
            ports.append(entry)
        elif isinstance(entry, str) and entry.isdigit():
            ports.append(int(entry))
        elif isinstance(entry, dict):
            p = entry.get("port")
            if isinstance(p, int):
                ports.append(p)
            elif isinstance(p, str) and p.isdigit():
                ports.append(int(p))
            for sub in entry.get("ports", []) if isinstance(entry.get("ports"), list) else []:
                if isinstance(sub, dict):
                    sp = sub.get("port")
                    if isinstance(sp, int):
                        ports.append(sp)
                    elif isinstance(sp, str) and sp.isdigit():
                        ports.append(int(sp))
    return ports


def _is_empty_selector(sel: Any) -> bool:
    if sel is None or sel == {}:
        return True
    if isinstance(sel, dict):
        ml = sel.get("matchLabels")
        me = sel.get("matchExpressions")
        return not ml and not me and len(sel) == 0 or (set(sel.keys()) <= {"matchLabels", "matchExpressions"} and not ml and not me)
    return False


def _audit_standard_network_policy(
    doc: dict[str, Any],
    file_path: str,
    line: int,
    ns_state: dict[str, dict[str, Any]],
) -> list[KNetFinding]:
    findings: list[KNetFinding] = []
    meta = doc.get("metadata") or {}
    spec = doc.get("spec") or {}
    ns = str(meta.get("namespace", "default"))
    name = str(meta.get("name", "unnamed-netpol"))
    st = ns_state.setdefault(ns, {"default_deny_ingress": False, "default_deny_egress": False, "imds_blocked": False, "has_l7": False, "has_fqdn": False, "external_egress": False})

    policy_types = spec.get("policyTypes")
    if not policy_types:
        findings.append(
            _make_finding(
                "KNET-003",
                file_path,
                line,
                f"NetworkPolicy `{ns}/{name}` omits `spec.policyTypes`; explicitly set `[Ingress]` and/or `[Egress]`.",
            )
        )
        effective_types = ["Ingress"]
        if "egress" in spec:
            effective_types.append("Egress")
    else:
        effective_types = [str(pt) for pt in policy_types] if isinstance(policy_types, list) else [str(policy_types)]

    pod_sel = spec.get("podSelector")
    selects_all_pods = _is_empty_selector(pod_sel)
    ingress_rules = spec.get("ingress")
    egress_rules = spec.get("egress")

    # Track namespace default-deny baselines
    if selects_all_pods and "Ingress" in effective_types and (ingress_rules is None or ingress_rules == []):
        st["default_deny_ingress"] = True
    if selects_all_pods and "Egress" in effective_types and (egress_rules is None or egress_rules == []):
        st["default_deny_egress"] = True

    # Inspect ingress rules
    if isinstance(ingress_rules, list):
        for r_idx, rule in enumerate(ingress_rules, start=1):
            if not isinstance(rule, dict) or not rule:
                findings.append(
                    _make_finding(
                        "KNET-004",
                        file_path,
                        line,
                        f"NetworkPolicy `{ns}/{name}` ingress rule #{r_idx} is an empty `{{}}` wildcard allowing all inbound traffic.",
                    )
                )
                continue

            from_list = rule.get("from")
            ports = rule.get("ports")
            if not from_list:
                findings.append(
                    _make_finding(
                        "KNET-004",
                        file_path,
                        line,
                        f"NetworkPolicy `{ns}/{name}` ingress rule #{r_idx} omits `from:` peers, permitting all sources.",
                    )
                )
            elif isinstance(from_list, list):
                for peer in from_list:
                    if not isinstance(peer, dict) or not peer:
                        findings.append(
                            _make_finding(
                                "KNET-004",
                                file_path,
                                line,
                                f"NetworkPolicy `{ns}/{name}` ingress rule #{r_idx} contains an empty `from: [{{}}]` wildcard.",
                            )
                        )
                        continue
                    if "namespaceSelector" in peer:
                        ns_sel = peer.get("namespaceSelector")
                        if _is_empty_selector(ns_sel):
                            findings.append(
                                _make_finding(
                                    "KNET-009",
                                    file_path,
                                    line,
                                    f"NetworkPolicy `{ns}/{name}` uses empty `namespaceSelector: {{}}`, allowing ingress from all namespaces.",
                                )
                            )
                        elif isinstance(ns_sel, dict):
                            ml = ns_sel.get("matchLabels") or {}
                            if isinstance(ml, dict) and ml.get("kubernetes.io/metadata.name") == "default":
                                findings.append(
                                    _make_finding(
                                        "KNET-010",
                                        file_path,
                                        line,
                                        f"NetworkPolicy `{ns}/{name}` permits cross-namespace ingress from the `default` namespace.",
                                    )
                                )
            if not ports:
                findings.append(
                    _make_finding(
                        "KNET-005",
                        file_path,
                        line,
                        f"NetworkPolicy `{ns}/{name}` ingress rule #{r_idx} omits explicit `ports:` restriction.",
                    )
                )

    # Inspect egress rules
    if isinstance(egress_rules, list):
        for r_idx, rule in enumerate(egress_rules, start=1):
            if not isinstance(rule, dict) or not rule:
                findings.append(
                    _make_finding(
                        "KNET-004",
                        file_path,
                        line,
                        f"NetworkPolicy `{ns}/{name}` egress rule #{r_idx} is an empty `{{}}` wildcard allowing all outbound traffic.",
                    )
                )
                st["external_egress"] = True
                continue

            to_list = rule.get("to")
            ports = rule.get("ports")
            port_nums = _extract_ports(ports)

            for cp in port_nums:
                if cp in CONTROL_PLANE_PORTS:
                    findings.append(
                        _make_finding(
                            "KNET-016",
                            file_path,
                            line,
                            f"NetworkPolicy `{ns}/{name}` egress rule #{r_idx} permits sensitive control-plane port `{cp}`.",
                        )
                    )

            if not ports:
                findings.append(
                    _make_finding(
                        "KNET-005",
                        file_path,
                        line,
                        f"NetworkPolicy `{ns}/{name}` egress rule #{r_idx} omits explicit `ports:` restriction.",
                    )
                )

            if not to_list:
                findings.append(
                    _make_finding(
                        "KNET-004",
                        file_path,
                        line,
                        f"NetworkPolicy `{ns}/{name}` egress rule #{r_idx} omits `to:` destinations, permitting unrestricted egress.",
                    )
                )
                st["external_egress"] = True
                if 53 in port_nums:
                    findings.append(
                        _make_finding(
                            "KNET-008",
                            file_path,
                            line,
                            f"NetworkPolicy `{ns}/{name}` allows DNS port 53 to any destination instead of scoping to `kube-system` CoreDNS.",
                        )
                    )
                continue

            if isinstance(to_list, list):
                dns_scoped_properly = False
                for peer in to_list:
                    if not isinstance(peer, dict) or not peer:
                        findings.append(
                            _make_finding(
                                "KNET-004",
                                file_path,
                                line,
                                f"NetworkPolicy `{ns}/{name}` egress rule #{r_idx} contains empty `to: [{{}}]` wildcard.",
                            )
                        )
                        st["external_egress"] = True
                        continue

                    # Check namespaceSelector
                    if "namespaceSelector" in peer:
                        ns_sel = peer.get("namespaceSelector")
                        if _is_empty_selector(ns_sel):
                            findings.append(
                                _make_finding(
                                    "KNET-009",
                                    file_path,
                                    line,
                                    f"NetworkPolicy `{ns}/{name}` egress uses empty `namespaceSelector: {{}}`.",
                                )
                            )
                        elif isinstance(ns_sel, dict):
                            ml = ns_sel.get("matchLabels") or {}
                            if isinstance(ml, dict):
                                if ml.get("kubernetes.io/metadata.name") == "kube-system":
                                    pod_s = peer.get("podSelector") or {}
                                    pml = pod_s.get("matchLabels") if isinstance(pod_s, dict) else {}
                                    if isinstance(pml, dict) and pml.get("k8s-app") in {"kube-dns", "coredns"}:
                                        dns_scoped_properly = True
                                elif ml.get("kubernetes.io/metadata.name") == "default":
                                    findings.append(
                                        _make_finding(
                                            "KNET-010",
                                            file_path,
                                            line,
                                            f"NetworkPolicy `{ns}/{name}` egress targets the `default` namespace.",
                                        )
                                    )

                    # Check ipBlock CIDR rules
                    ip_block = peer.get("ipBlock")
                    if isinstance(ip_block, dict):
                        cidr = str(ip_block.get("cidr", ""))
                        exc = ip_block.get("except") or []
                        exc_list = [str(e) for e in exc] if isinstance(exc, list) else [str(exc)]

                        if cidr in {"0.0.0.0/0", "::/0"}:
                            st["external_egress"] = True
                            imds_excluded = any(
                                e in {IMDS_CIDR, "169.254.0.0/16"} for e in exc_list
                            )
                            if imds_excluded:
                                st["imds_blocked"] = True
                            else:
                                findings.append(
                                    _make_finding(
                                        "KNET-006",
                                        file_path,
                                        line,
                                        f"NetworkPolicy `{ns}/{name}` allows `{cidr}` egress without excluding IMDS `{IMDS_CIDR}`.",
                                    )
                                )
                            findings.append(
                                _make_finding(
                                    "KNET-007",
                                    file_path,
                                    line,
                                    f"NetworkPolicy `{ns}/{name}` permits broad internet egress `{cidr}`; narrow to specific CIDRs or FQDN allowlists.",
                                )
                            )
                        elif cidr.startswith("169.254.169.254") or cidr == "169.254.0.0/16":
                            findings.append(
                                _make_finding(
                                    "KNET-006",
                                    file_path,
                                    line,
                                    f"NetworkPolicy `{ns}/{name}` explicitly allows cloud metadata IMDS range `{cidr}`.",
                                )
                            )

                if 53 in port_nums and not dns_scoped_properly:
                    findings.append(
                        _make_finding(
                            "KNET-008",
                            file_path,
                            line,
                            f"NetworkPolicy `{ns}/{name}` permits DNS port 53 without scoping to `kube-system` CoreDNS pods.",
                        )
                    )

    return findings


def _audit_calico_policy(
    doc: dict[str, Any],
    file_path: str,
    line: int,
    ns_state: dict[str, dict[str, Any]],
    cluster_flags: dict[str, Any],
) -> list[KNetFinding]:
    findings: list[KNetFinding] = []
    kind = str(doc.get("kind", ""))
    meta = doc.get("metadata") or {}
    spec = doc.get("spec") or {}
    name = str(meta.get("name", "unnamed-calico"))
    ns = str(meta.get("namespace", "__cluster__"))
    is_global = kind == "GlobalNetworkPolicy"

    # KNET-013: Explicit order field
    if "order" not in spec or spec.get("order") is None:
        findings.append(
            _make_finding(
                "KNET-013",
                file_path,
                line,
                f"Calico {kind} `{name}` omits explicit `spec.order` priority.",
            )
        )

    # KNET-014: GlobalNetworkPolicy tier governance & broad selector: all() Allow
    selector = str(spec.get("selector", ""))
    if is_global and not spec.get("tier"):
        findings.append(
            _make_finding(
                "KNET-014",
                file_path,
                line,
                f"Calico GlobalNetworkPolicy `{name}` omits `spec.tier` governance assignment.",
            )
        )

    has_pass = False
    has_deny = False
    for direction in ("ingress", "egress"):
        rules = spec.get(direction)
        if not isinstance(rules, list):
            continue
        for r_idx, r in enumerate(rules, start=1):
            if not isinstance(r, dict):
                continue
            action = str(r.get("action", "")).lower()
            if action == "pass":
                has_pass = True
            elif action == "deny":
                has_deny = True

            dest = r.get("destination") or {}
            nets = dest.get("nets") if isinstance(dest, dict) else []
            not_nets = dest.get("notNets") if isinstance(dest, dict) else []
            nets_list = [str(x) for x in nets] if isinstance(nets, list) else []
            not_nets_list = [str(x) for x in not_nets] if isinstance(not_nets, list) else []

            if action == "deny" and any(n in {IMDS_CIDR, "169.254.0.0/16"} for n in nets_list):
                cluster_flags["global_imds_denied"] = True

            if action == "allow":
                if is_global and selector.strip() == "all()" and not nets_list and not dest.get("selector"):
                    findings.append(
                        _make_finding(
                            "KNET-014",
                            file_path,
                            line,
                            f"Calico GlobalNetworkPolicy `{name}` uses `selector: all()` with unrestricted `Allow` rule.",
                        )
                    )
                if direction == "egress":
                    if any(n in {"0.0.0.0/0", "::/0"} for n in nets_list):
                        findings.append(
                            _make_finding(
                                "KNET-007",
                                file_path,
                                line,
                                f"Calico {kind} `{name}` permits unrestricted egress `{nets_list}`.",
                            )
                        )
                        if not any(n in {IMDS_CIDR, "169.254.0.0/16"} for n in not_nets_list):
                            findings.append(
                                _make_finding(
                                    "KNET-006",
                                    file_path,
                                    line,
                                    f"Calico {kind} `{name}` allows `0.0.0.0/0` without `notNets: ['169.254.169.254/32']`.",
                                )
                            )
                    if any(n.startswith(IMDS_IP) for n in nets_list):
                        findings.append(
                            _make_finding(
                                "KNET-006",
                                file_path,
                                line,
                                f"Calico {kind} `{name}` explicitly allows IMDS destination `{nets_list}`.",
                            )
                        )
                ports = _extract_ports(dest.get("ports") if isinstance(dest, dict) else [])
                for cp in ports:
                    if cp in CONTROL_PLANE_PORTS:
                        findings.append(
                            _make_finding(
                                "KNET-016",
                                file_path,
                                line,
                                f"Calico {kind} `{name}` allows control-plane port `{cp}`.",
                            )
                        )

    if has_pass and not has_deny:
        findings.append(
            _make_finding(
                "KNET-016",
                file_path,
                line,
                f"Calico {kind} `{name}` uses `action: Pass` without an accompanying terminal `Deny` guardrail.",
            )
        )

    # Track namespace default-deny if Calico NetworkPolicy denies all
    if not is_global and ns != "__cluster__":
        st = ns_state.setdefault(ns, {"default_deny_ingress": False, "default_deny_egress": False, "imds_blocked": False, "has_l7": False, "has_fqdn": False, "external_egress": False})
        types = spec.get("types") or []
        if selector.strip() == "all()":
            if "Ingress" in types and not spec.get("ingress"):
                st["default_deny_ingress"] = True
            if "Egress" in types and not spec.get("egress"):
                st["default_deny_egress"] = True

    return findings


def _audit_cilium_policy(
    doc: dict[str, Any],
    file_path: str,
    line: int,
    ns_state: dict[str, dict[str, Any]],
    cluster_flags: dict[str, Any],
) -> list[KNetFinding]:
    findings: list[KNetFinding] = []
    kind = str(doc.get("kind", ""))
    meta = doc.get("metadata") or {}
    spec = doc.get("spec") or {}
    name = str(meta.get("name", "unnamed-cilium"))
    ns = str(meta.get("namespace", "default")) if kind == "CiliumNetworkPolicy" else "__cluster__"

    st = ns_state.setdefault(
        ns,
        {"default_deny_ingress": False, "default_deny_egress": False, "imds_blocked": False, "has_l7": False, "has_fqdn": False, "external_egress": False},
    )

    egress_deny = spec.get("egressDeny")
    if isinstance(egress_deny, list):
        for r in egress_deny:
            if isinstance(r, dict):
                cidrs = r.get("toCIDR") or []
                if isinstance(cidrs, list) and any(str(c) in {IMDS_CIDR, "169.254.0.0/16"} for c in cidrs):
                    if kind == "CiliumClusterwideNetworkPolicy":
                        cluster_flags["global_imds_denied"] = True
                    else:
                        st["imds_blocked"] = True

    has_fqdn_rule = False
    has_dns_l7_rule = False

    # Inspect ingress for L7 HTTP/gRPC rules
    ingress = spec.get("ingress")
    if isinstance(ingress, list):
        for r in ingress:
            if not isinstance(r, dict):
                continue
            for tp in r.get("toPorts") or []:
                if not isinstance(tp, dict):
                    continue
                rules_block = tp.get("rules") or {}
                if isinstance(rules_block, dict) and "http" in rules_block:
                    st["has_l7"] = True
                    cluster_flags["has_any_l7"] = True
                    http_rules = rules_block.get("http") or []
                    if isinstance(http_rules, list):
                        for hr in http_rules:
                            if isinstance(hr, dict):
                                path = str(hr.get("path", ""))
                                method = str(hr.get("method", ""))
                                if path in {".*", "/.*"} and (not method or method == "*"):
                                    findings.append(
                                        _make_finding(
                                            "KNET-011",
                                            file_path,
                                            line,
                                            f"Cilium {kind} `{name}` L7 HTTP rule uses overly broad wildcard `path: {path}` with unrestricted method.",
                                        )
                                    )

    # Inspect egress for toFQDNs, toCIDR, DNS L7 visibility, control plane ports
    egress = spec.get("egress")
    if isinstance(egress, list):
        for r in egress:
            if not isinstance(r, dict):
                continue
            fqdns = r.get("toFQDNs")
            if isinstance(fqdns, list) and fqdns:
                has_fqdn_rule = True
                st["has_fqdn"] = True
                cluster_flags["has_any_fqdn"] = True
                for fq in fqdns:
                    if isinstance(fq, dict):
                        mp = str(fq.get("matchPattern", ""))
                        if mp in {"*", "*.*", "**"}:
                            findings.append(
                                _make_finding(
                                    "KNET-012",
                                    file_path,
                                    line,
                                    f"Cilium {kind} `{name}` `toFQDNs` uses dangerous wildcard `matchPattern: \"{mp}\"`.",
                                )
                            )

            cidrs = r.get("toCIDR") or []
            if isinstance(cidrs, list):
                for c in cidrs:
                    cs = str(c)
                    if cs in {"0.0.0.0/0", "::/0"}:
                        st["external_egress"] = True
                        findings.append(
                            _make_finding(
                                "KNET-007",
                                file_path,
                                line,
                                f"Cilium {kind} `{name}` allows unrestricted `toCIDR: {cs}`.",
                            )
                        )
                    elif cs.startswith(IMDS_IP):
                        findings.append(
                            _make_finding(
                                "KNET-006",
                                file_path,
                                line,
                                f"Cilium {kind} `{name}` explicitly allows IMDS CIDR `{cs}`.",
                            )
                        )

            for tp in r.get("toPorts") or []:
                if not isinstance(tp, dict):
                    continue
                ports = _extract_ports(tp.get("ports") or [])
                for cp in ports:
                    if cp in CONTROL_PLANE_PORTS:
                        findings.append(
                            _make_finding(
                                "KNET-016",
                                file_path,
                                line,
                                f"Cilium {kind} `{name}` egress permits control-plane port `{cp}`.",
                            )
                        )
                rules_block = tp.get("rules") or {}
                if isinstance(rules_block, dict):
                    if "dns" in rules_block:
                        has_dns_l7_rule = True
                    if "http" in rules_block:
                        st["has_l7"] = True
                        cluster_flags["has_any_l7"] = True

    if has_fqdn_rule and not has_dns_l7_rule:
        findings.append(
            _make_finding(
                "KNET-015",
                file_path,
                line,
                f"Cilium {kind} `{name}` uses `toFQDNs` without a paired port-53 `rules.dns` visibility rule.",
            )
        )

    return findings


def _audit_workload_or_service_or_cni(
    doc: dict[str, Any],
    file_path: str,
    line: int,
    ns_state: dict[str, dict[str, Any]],
    cluster_flags: dict[str, Any],
) -> list[KNetFinding]:
    findings: list[KNetFinding] = []
    kind = str(doc.get("kind", ""))
    meta = doc.get("metadata") or {}
    spec = doc.get("spec") or {}
    ns = str(meta.get("namespace", "default"))
    name = str(meta.get("name", "unnamed"))

    # Workload kinds: Pod, Deployment, DaemonSet, StatefulSet, Job, CronJob
    if kind in {"Pod", "Deployment", "DaemonSet", "StatefulSet", "Job", "CronJob"}:
        ns_state.setdefault(
            ns,
            {"default_deny_ingress": False, "default_deny_egress": False, "imds_blocked": False, "has_l7": False, "has_fqdn": False, "external_egress": False},
        )
        pod_spec = spec
        if kind in {"Deployment", "DaemonSet", "StatefulSet", "Job"}:
            pod_spec = ((spec.get("template") or {}).get("spec")) or {}
        elif kind == "CronJob":
            pod_spec = ((((spec.get("jobTemplate") or {}).get("spec") or {}).get("template") or {}).get("spec")) or {}

        if isinstance(pod_spec, dict):
            bypasses = [k for k in ("hostNetwork", "hostPID", "hostIPC") if pod_spec.get(k) is True]
            if bypasses:
                findings.append(
                    _make_finding(
                        "KNET-017",
                        file_path,
                        line,
                        f"{kind} `{ns}/{name}` enables `{', '.join(bypasses)}`, bypassing pod-level NetworkPolicy isolation.",
                    )
                )

    elif kind == "Service":
        svc_type = str(spec.get("type", "ClusterIP"))
        ext_ips = spec.get("externalIPs") or []
        if svc_type == "NodePort" or ext_ips:
            findings.append(
                _make_finding(
                    "KNET-018",
                    file_path,
                    line,
                    f"Service `{ns}/{name}` exposes `type: {svc_type}` / `externalIPs`, bypassing centralized L7 ingress controls.",
                )
            )

    elif kind in {"CiliumConfig", "CNIConfig", "Installation", "ConfigMap"} or "encryption" in doc or "hubble" in doc or "wireguardEnabled" in doc:
        cluster_flags["cni_config_seen"] = True
        data = doc.get("data") if isinstance(doc.get("data"), dict) else doc
        enc = data.get("encryption") if isinstance(data.get("encryption"), dict) else {}
        wg_enabled = (
            (enc.get("enabled") is True and str(enc.get("type", "")).lower() in {"wireguard", "ipsec"})
            or data.get("wireguardEnabled") is True
            or str(data.get("enable-wireguard", "")).lower() == "true"
            or str(data.get("enable-ipsec", "")).lower() == "true"
        )
        if not wg_enabled:
            findings.append(
                _make_finding(
                    "KNET-019",
                    file_path,
                    line,
                    f"CNI configuration `{name}` does not enable transparent WireGuard or IPsec pod-to-pod encryption.",
                )
            )

        hubble = data.get("hubble") if isinstance(data.get("hubble"), dict) else {}
        flow_enabled = (
            hubble.get("enabled") is True
            or str(data.get("enable-hubble", "")).lower() == "true"
            or data.get("flowLogsEnabled") is True
        )
        if not flow_enabled:
            findings.append(
                _make_finding(
                    "KNET-020",
                    file_path,
                    line,
                    f"CNI configuration `{name}` lacks Hubble or CNI flow-audit drop observability.",
                )
            )

    return findings


def audit_k8s_manifests_text(
    content: str,
    file_path: str = "manifests.yaml",
    check_namespace_baselines: bool = True,
) -> list[KNetFinding]:
    """Audit one multi-document YAML/JSON string containing K8s/Calico/Cilium manifests."""
    docs = parse_yaml_documents(content)
    ns_state: dict[str, dict[str, Any]] = {}
    cluster_flags: dict[str, Any] = {
        "global_imds_denied": False,
        "has_any_l7": False,
        "has_any_fqdn": False,
        "cni_config_seen": False,
    }
    findings: list[KNetFinding] = []

    for start_line, doc in docs:
        findings.extend(_audit_single_doc(doc, file_path, start_line, ns_state, cluster_flags))

    if check_namespace_baselines:
        findings.extend(_finalize_namespace_checks(ns_state, cluster_flags, file_path))

    return findings


def _audit_single_doc(
    doc: dict[str, Any],
    file_path: str,
    line: int,
    ns_state: dict[str, dict[str, Any]],
    cluster_flags: dict[str, Any],
) -> list[KNetFinding]:
    kind = str(doc.get("kind", ""))
    api_version = str(doc.get("apiVersion", ""))

    if kind == "NetworkPolicy" and "projectcalico.org" not in api_version:
        return _audit_standard_network_policy(doc, file_path, line, ns_state)
    if kind == "GlobalNetworkPolicy" or (kind == "NetworkPolicy" and "projectcalico.org" in api_version):
        return _audit_calico_policy(doc, file_path, line, ns_state, cluster_flags)
    if kind in {"CiliumNetworkPolicy", "CiliumClusterwideNetworkPolicy"}:
        return _audit_cilium_policy(doc, file_path, line, ns_state, cluster_flags)
    return _audit_workload_or_service_or_cni(doc, file_path, line, ns_state, cluster_flags)


def _finalize_namespace_checks(
    ns_state: dict[str, dict[str, Any]],
    cluster_flags: dict[str, Any],
    default_file: str,
) -> list[KNetFinding]:
    findings: list[KNetFinding] = []
    workload_namespaces = [ns for ns in sorted(ns_state.keys()) if ns != "__cluster__"]

    for ns in workload_namespaces:
        st = ns_state[ns]
        if not st["default_deny_ingress"]:
            findings.append(
                _make_finding(
                    "KNET-001",
                    default_file,
                    1,
                    f"Namespace `{ns}` lacks a default-deny Ingress NetworkPolicy (`podSelector: {{}}`, `policyTypes: [Ingress]`).",
                )
            )
        if not st["default_deny_egress"]:
            findings.append(
                _make_finding(
                    "KNET-002",
                    default_file,
                    1,
                    f"Namespace `{ns}` lacks a default-deny Egress NetworkPolicy (`podSelector: {{}}`, `policyTypes: [Egress]`).",
                )
            )
        if st["external_egress"] and not st["has_fqdn"] and not cluster_flags["has_any_fqdn"]:
            findings.append(
                _make_finding(
                    "KNET-012",
                    default_file,
                    1,
                    f"Namespace `{ns}` allows external egress without a Cilium `toFQDNs` domain allowlist.",
                )
            )
        if not st["has_l7"] and not cluster_flags["has_any_l7"]:
            findings.append(
                _make_finding(
                    "KNET-011",
                    default_file,
                    1,
                    f"Namespace `{ns}` lacks Cilium L7 HTTP/gRPC enforcement rules for API traffic.",
                )
            )

    if workload_namespaces and not cluster_flags["global_imds_denied"]:
        if all(not ns_state[ns]["imds_blocked"] for ns in workload_namespaces):
            findings.append(
                _make_finding(
                    "KNET-006",
                    default_file,
                    1,
                    "Cluster manifests lack an explicit IMDS (`169.254.169.254/32`) egress block across workload namespaces.",
                )
            )

    return findings


def audit_k8s_path(path: str | Path) -> KNetAuditReport:
    """Audit a single YAML/JSON manifest file or directory tree across KNET-001..KNET-020."""
    target = Path(path)
    if not target.exists():
        raise FileNotFoundError(f"Kubernetes manifest target does not exist: {target}")

    files: list[Path] = []
    if target.is_file():
        files = [target]
    else:
        for p in sorted(target.rglob("*")):
            if p.is_file() and p.suffix.lower() in {".yml", ".yaml", ".json"}:
                files.append(p)

    ns_state: dict[str, dict[str, Any]] = {}
    cluster_flags: dict[str, Any] = {
        "global_imds_denied": False,
        "has_any_l7": False,
        "has_any_fqdn": False,
        "cni_config_seen": False,
    }
    findings: list[KNetFinding] = []
    docs_scanned = 0

    for fp in files:
        text = fp.read_text(encoding="utf-8", errors="replace")
        docs = parse_yaml_documents(text)
        for start_line, doc in docs:
            if not isinstance(doc, dict):
                continue
            if "kind" not in doc and "encryption" not in doc and "hubble" not in doc and "wireguardEnabled" not in doc:
                continue
            docs_scanned += 1
            findings.extend(_audit_single_doc(doc, str(fp), start_line, ns_state, cluster_flags))

    findings.extend(_finalize_namespace_checks(ns_state, cluster_flags, str(target)))

    # Deduplicate identical (rule_id, file_path, line, message) tuples while keeping deterministic order
    deduped: list[KNetFinding] = []
    seen_keys: set[tuple[str, str, int, str]] = set()
    for f in findings:
        key = (f.rule_id, f.file_path, f.line, f.message)
        if key not in seen_keys:
            seen_keys.add(key)
            deduped.append(f)

    score, grade = compute_score_and_grade(deduped)
    counts: dict[str, int] = {}
    for f in deduped:
        counts[f.rule_id] = counts.get(f.rule_id, 0) + 1

    evaluated_ns = [ns for ns in sorted(ns_state.keys()) if ns != "__cluster__"]
    return KNetAuditReport(
        target=str(target),
        documents_scanned=docs_scanned,
        namespaces_evaluated=evaluated_ns,
        score=score,
        grade=grade,
        findings=deduped,
        rule_counts=counts,
    )


if __name__ == "__main__":
    import sys

    if len(sys.argv) < 2:
        print("Usage: python3 k8s_netpol_auditor.py <manifest_or_dir>", file=sys.stderr)
        sys.exit(1)
    report = audit_k8s_path(sys.argv[1])
    print(json.dumps(report.to_dict(), indent=2))
