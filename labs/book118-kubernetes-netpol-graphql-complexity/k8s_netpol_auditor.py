#!/usr/bin/env python3
"""Zero-Dependency Kubernetes NetworkPolicy Security Auditor & Topology Simulator.

Pure Python 3.11+ standard-library implementation featuring:
  1. Multi-document Kubernetes YAML subset parser (block & flow mappings/sequences,
     comments, quoted scalars, booleans, integers, nulls, and line tracking).
  2. 20 deterministic security audit rules (NETPOL-001 through NETPOL-020), including
     AND-vs-OR selector trap detection, CoreDNS egress protection, and Cloud IMDS
     (169.254.169.254/32) / Link-Local exfiltration blocking.
  3. Exact Kubernetes additive-union packet-path simulator (NetworkPolicySimulator)
     supporting pod-to-pod and pod-to-external IP evaluation.
"""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

# ---------------------------------------------------------------------------
# Data Models & Rule Metadata
# ---------------------------------------------------------------------------

SEVERITY_ORDER: Dict[str, int] = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "INFO": 0,
}

SENSITIVE_MANAGEMENT_PORTS: Dict[int, str] = {
    22: "SSH",
    445: "SMB",
    2379: "etcd client API",
    2380: "etcd peer API",
    3389: "RDP",
    6443: "kube-apiserver",
    10250: "kubelet API",
    10255: "kubelet read-only API",
}

IMDS_V4_NET = ipaddress.ip_network("169.254.169.254/32")
LINK_LOCAL_V4_NET = ipaddress.ip_network("169.254.0.0/16")
LINK_LOCAL_V6_NET = ipaddress.ip_network("fe80::/10")
WILDCARD_V4_NET = ipaddress.ip_network("0.0.0.0/0")
WILDCARD_V6_NET = ipaddress.ip_network("::/0")

NETPOL_RULE_CATALOG: Dict[str, Dict[str, str]] = {
    "NETPOL-001": {
        "severity": "CRITICAL",
        "category": "Zero-Trust Baseline",
        "title": "Missing namespace default-deny Ingress NetworkPolicy",
        "remediation": (
            "Deploy a NetworkPolicy in each namespace with podSelector: {} and "
            "policyTypes: [Ingress] (and no ingress allow rules) to enforce fail-closed ingress."
        ),
    },
    "NETPOL-002": {
        "severity": "CRITICAL",
        "category": "Zero-Trust Baseline",
        "title": "Missing namespace default-deny Egress NetworkPolicy",
        "remediation": (
            "Deploy a NetworkPolicy in each namespace with podSelector: {} and "
            "policyTypes: [Egress] (and no egress allow rules) to enforce fail-closed egress."
        ),
    },
    "NETPOL-003": {
        "severity": "CRITICAL",
        "category": "Selector Semantics",
        "title": "AND-vs-OR selector trap in from/to peer list",
        "remediation": (
            "Combine namespaceSelector and podSelector inside a single YAML list item "
            "(AND intersection) instead of two separate '-' items (OR union)."
        ),
    },
    "NETPOL-004": {
        "severity": "HIGH",
        "category": "DNS Reliability",
        "title": "Egress-restricted namespace missing CoreDNS (UDP/TCP 53) allowance",
        "remediation": (
            "Add an explicit Egress rule targeting namespaceSelector kube-system AND "
            "podSelector k8s-app: kube-dns on UDP and TCP port 53 to prevent DNS blackouts."
        ),
    },
    "NETPOL-005": {
        "severity": "HIGH",
        "category": "DNS Security",
        "title": "Overly broad DNS (port 53) egress rule without CoreDNS peer scoping",
        "remediation": (
            "Scope port 53 egress strictly to kube-system AND k8s-app: kube-dns "
            "(or approved internal DNS IPs) to prevent DNS tunneling to rogue resolvers."
        ),
    },
    "NETPOL-006": {
        "severity": "CRITICAL",
        "category": "Cloud Metadata Protection",
        "title": "Egress ipBlock exposes Cloud IMDS endpoint (169.254.169.254/32)",
        "remediation": (
            "Add 169.254.169.254/32 (or 169.254.0.0/16) to ipBlock.except on every "
            "egress CIDR that encompasses link-local cloud metadata addresses."
        ),
    },
    "NETPOL-007": {
        "severity": "HIGH",
        "category": "Cloud Metadata Protection",
        "title": "Wildcard ipBlock omits Link-Local range exclusion (169.254.0.0/16 or fe80::/10)",
        "remediation": (
            "Exclude 169.254.0.0/16 on 0.0.0.0/0 rules and fe80::/10 on ::/0 rules "
            "to block metadata, node-local, and link-local lateral pivots."
        ),
    },
    "NETPOL-008": {
        "severity": "HIGH",
        "category": "CIDR Hygiene",
        "title": "Unrestricted wildcard CIDR (0.0.0.0/0 or ::/0) without except exclusions",
        "remediation": (
            "Restrict CIDR to specific external prefixes or add RFC1918 and link-local "
            "subnets (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16) to except."
        ),
    },
    "NETPOL-009": {
        "severity": "CRITICAL",
        "category": "Wildcard Exposure",
        "title": "Empty peer object {} in from/to allows all cluster and external traffic",
        "remediation": (
            "Replace empty peer {} with explicit podSelector, namespaceSelector, or scoped ipBlock."
        ),
    },
    "NETPOL-010": {
        "severity": "CRITICAL",
        "category": "Wildcard Exposure",
        "title": "Allow rule omits from/to peer restriction (matches all sources/destinations)",
        "remediation": (
            "Specify explicit from (for ingress) or to (for egress) peer selectors on every allow rule."
        ),
    },
    "NETPOL-011": {
        "severity": "HIGH",
        "category": "Policy Completeness",
        "title": "NetworkPolicy omits explicit spec.policyTypes declaration",
        "remediation": (
            "Always declare spec.policyTypes explicitly ([Ingress], [Egress], or [Ingress, Egress]) "
            "to avoid implicit Kubernetes inference surprises."
        ),
    },
    "NETPOL-012": {
        "severity": "MEDIUM",
        "category": "Least Privilege",
        "title": "Allow rule omits explicit ports restriction (all 65,535 ports open)",
        "remediation": (
            "Declare an explicit ports list with protocol and port number for every ingress/egress rule."
        ),
    },
    "NETPOL-013": {
        "severity": "CRITICAL",
        "category": "Control-Plane Protection",
        "title": "Sensitive management or control-plane port exposed in NetworkPolicy",
        "remediation": (
            "Remove SSH (22), etcd (2379/2380), kube-apiserver (6443), kubelet (10250/10255), "
            "SMB (445), or RDP (3389) from workload NetworkPolicies."
        ),
    },
    "NETPOL-014": {
        "severity": "HIGH",
        "category": "Tenant Isolation",
        "title": "Wildcard namespaceSelector: {} without podSelector allows all namespaces",
        "remediation": (
            "Match explicit namespace labels (e.g. kubernetes.io/metadata.name) and combine with podSelector."
        ),
    },
    "NETPOL-015": {
        "severity": "MEDIUM",
        "category": "Namespace Hygiene",
        "title": "NetworkPolicy omits explicit metadata.namespace",
        "remediation": (
            "Always set metadata.namespace explicitly so policies cannot be misapplied to the default namespace."
        ),
    },
    "NETPOL-016": {
        "severity": "MEDIUM",
        "category": "CIDR Validity",
        "title": "Invalid ipBlock CIDR or except range not contained within parent CIDR",
        "remediation": (
            "Ensure ipBlock.cidr is valid IPv4/IPv6 CIDR and every ipBlock.except entry is a strict subnet of cidr."
        ),
    },
    "NETPOL-017": {
        "severity": "HIGH",
        "category": "Coverage Verification",
        "title": "Orphaned NetworkPolicy matches zero deployed pods in namespace",
        "remediation": (
            "Verify spec.podSelector labels against deployed Pod/Deployment labels to eliminate silent typos."
        ),
    },
    "NETPOL-018": {
        "severity": "HIGH",
        "category": "Coverage Verification",
        "title": "Workload pod is unselected by any NetworkPolicy (remains fail-open)",
        "remediation": (
            "Ensure every workload pod is selected by both Ingress and Egress NetworkPolicies."
        ),
    },
    "NETPOL-019": {
        "severity": "CRITICAL",
        "category": "CNI Enforcement Bypass",
        "title": "Workload uses hostNetwork or hostPort bypassing pod NetworkPolicy",
        "remediation": (
            "Disable spec.hostNetwork and remove container hostPort bindings unless strictly required for CNI daemons."
        ),
    },
    "NETPOL-020": {
        "severity": "MEDIUM",
        "category": "Port Hygiene",
        "title": "Excessive endPort span (>100 ports), invalid port range, or omitted protocol",
        "remediation": (
            "Keep endPort spans tight (<=100 ports), ensure endPort >= port, and declare protocol explicitly (TCP/UDP/SCTP)."
        ),
    },
}


class YAMLParseError(ValueError):
    """Raised when Kubernetes YAML input is structurally malformed."""


@dataclass(frozen=True)
class AuditFinding:
    rule_id: str
    severity: str
    message: str
    resource: str
    file_path: str = "<memory>"
    line: int = 1
    remediation: str = ""
    category: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "category": self.category,
            "resource": self.resource,
            "file_path": self.file_path,
            "line": self.line,
            "message": self.message,
            "remediation": self.remediation,
        }


@dataclass(frozen=True)
class NamespaceSpec:
    name: str
    labels: Dict[str, str] = field(default_factory=dict)

    def effective_labels(self) -> Dict[str, str]:
        merged = dict(self.labels)
        merged.setdefault("kubernetes.io/metadata.name", self.name)
        return merged


@dataclass(frozen=True)
class PodSpec:
    name: str
    namespace: str
    labels: Dict[str, str] = field(default_factory=dict)
    ip: str = "10.244.0.10"
    host_network: bool = False
    host_ports: Tuple[int, ...] = ()
    named_ports: Dict[str, Tuple[int, str]] = field(default_factory=dict)
    line: int = 1


@dataclass(frozen=True)
class SimulationResult:
    allowed: bool
    egress_allowed: bool
    ingress_allowed: bool
    egress_isolated: bool
    ingress_isolated: bool
    matched_egress_policies: Tuple[str, ...]
    matched_ingress_policies: Tuple[str, ...]
    reason: str


# ---------------------------------------------------------------------------
# Pure Python 3.11+ Multi-Document Kubernetes YAML Subset Parser
# ---------------------------------------------------------------------------

def _strip_yaml_comment(line: str) -> str:
    """Remove trailing '#' comments outside single or double quotes."""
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
            if idx == 0 or line[idx - 1] in (" ", "\t"):
                return line[:idx].rstrip()
    return line.rstrip()


def _split_flow_top_level(text: str) -> List[str]:
    """Split comma-separated YAML flow items respecting nested brackets and quotes."""
    items: List[str] = []
    current: List[str] = []
    depth = 0
    in_single = False
    in_double = False
    escaped = False
    for ch in text:
        if escaped:
            current.append(ch)
            escaped = False
            continue
        if ch == "\\" and in_double:
            current.append(ch)
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            current.append(ch)
        elif ch == '"' and not in_single:
            in_double = not in_double
            current.append(ch)
        elif not in_single and not in_double:
            if ch in "{[":
                depth += 1
                current.append(ch)
            elif ch in "}]":
                depth -= 1
                if depth < 0:
                    raise YAMLParseError(f"Unbalanced closing bracket '{ch}' in flow collection")
                current.append(ch)
            elif ch == "," and depth == 0:
                piece = "".join(current).strip()
                if piece:
                    items.append(piece)
                current = []
            else:
                current.append(ch)
        else:
            current.append(ch)
    if depth != 0 or in_single or in_double:
        raise YAMLParseError(f"Unterminated flow collection or quote: {text!r}")
    tail = "".join(current).strip()
    if tail:
        items.append(tail)
    return items


def _find_key_colon(text: str) -> int:
    """Find the index of the mapping key separator ':' outside quotes/brackets."""
    in_single = False
    in_double = False
    escaped = False
    depth = 0
    length = len(text)
    for idx, ch in enumerate(text):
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
            if ch in "{[":
                depth += 1
            elif ch in "}]":
                depth -= 1
            elif ch == ":" and depth == 0:
                if idx + 1 == length or text[idx + 1] in (" ", "\t"):
                    return idx
    return -1


def _parse_yaml_scalar(raw: str) -> Any:
    """Parse a YAML scalar or inline flow collection ({...} / [...])."""
    val = raw.strip()
    if not val:
        return None
    if val == "{}":
        return {}
    if val == "[]":
        return []
    if val.startswith("{"):
        if not val.endswith("}"):
            raise YAMLParseError(f"Unterminated flow mapping: {val!r}")
        inner = val[1:-1].strip()
        result: Dict[str, Any] = {}
        if not inner:
            return result
        for entry in _split_flow_top_level(inner):
            colon = _find_key_colon(entry)
            if colon == -1:
                # Allow compact JSON-style {"a":1} where no space follows ':'
                colon = entry.find(":")
            if colon == -1:
                raise YAMLParseError(f"Invalid flow mapping entry: {entry!r}")
            k_raw = entry[:colon].strip()
            v_raw = entry[colon + 1 :].strip()
            key = str(_parse_yaml_scalar(k_raw))
            result[key] = _parse_yaml_scalar(v_raw)
        return result
    if val.startswith("["):
        if not val.endswith("]"):
            raise YAMLParseError(f"Unterminated flow sequence: {val!r}")
        inner = val[1:-1].strip()
        if not inner:
            return []
        return [_parse_yaml_scalar(item) for item in _split_flow_top_level(inner)]
    if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
        try:
            return json.loads(val)
        except json.JSONDecodeError as exc:
            raise YAMLParseError(f"Invalid double-quoted string {val!r}: {exc}") from exc
    if len(val) >= 2 and val[0] == "'" and val[-1] == "'":
        return val[1:-1].replace("''", "'")
    low = val.lower()
    if low in ("null", "~"):
        return None
    if low == "true":
        return True
    if low == "false":
        return False
    if re.fullmatch(r"[+-]?[0-9]+", val):
        return int(val)
    if re.fullmatch(r"[+-]?[0-9]+\.[0-9]+", val):
        return float(val)
    return val


def parse_yaml_documents(text: str) -> List[Tuple[int, Any]]:
    """Parse multi-document Kubernetes YAML into [(start_line, parsed_object), ...].

    Raises YAMLParseError on malformed indentation, tabs, or unbalanced syntax.
    """
    raw_lines = text.splitlines()
    # Split into documents on '---' / '...'
    doc_chunks: List[List[Tuple[int, int, str]]] = []
    current_chunk: List[Tuple[int, int, str]] = []

    for line_no, raw_line in enumerate(raw_lines, start=1):
        if "\t" in raw_line[: len(raw_line) - len(raw_line.lstrip(" \t"))]:
            raise YAMLParseError(f"Line {line_no}: Tabs are forbidden in YAML indentation")
        cleaned = _strip_yaml_comment(raw_line)
        stripped = cleaned.strip()
        if not stripped:
            continue
        if stripped == "---":
            if current_chunk:
                doc_chunks.append(current_chunk)
                current_chunk = []
            continue
        if stripped == "...":
            if current_chunk:
                doc_chunks.append(current_chunk)
                current_chunk = []
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        current_chunk.append((line_no, indent, cleaned.lstrip(" ")))

    if current_chunk:
        doc_chunks.append(current_chunk)

    documents: List[Tuple[int, Any]] = []
    for chunk in doc_chunks:
        start_line = chunk[0][0]
        obj, next_idx = _parse_block(chunk, 0, chunk[0][1])
        if next_idx != len(chunk):
            bad_line = chunk[next_idx][0]
            raise YAMLParseError(f"Line {bad_line}: Unexpected trailing YAML content")
        if obj is not None:
            documents.append((start_line, obj))
    return documents


def _parse_block(
    lines: List[Tuple[int, int, str]],
    idx: int,
    expected_indent: int,
) -> Tuple[Any, int]:
    """Recursive block parser for YAML sequences and mappings."""
    if idx >= len(lines):
        return None, idx
    line_no, indent, content = lines[idx]
    if indent < expected_indent:
        return None, idx
    if content == "-" or content.startswith("- "):
        return _parse_sequence(lines, idx, indent)
    if _find_key_colon(content) != -1:
        return _parse_mapping(lines, idx, indent)
    return _parse_yaml_scalar(content), idx + 1


def _parse_sequence(
    lines: List[Tuple[int, int, str]],
    idx: int,
    seq_indent: int,
) -> Tuple[List[Any], int]:
    items: List[Any] = []
    n = len(lines)
    while idx < n:
        line_no, indent, content = lines[idx]
        if indent < seq_indent:
            break
        if indent > seq_indent:
            raise YAMLParseError(f"Line {line_no}: Unexpected sequence indentation")
        if not (content == "-" or content.startswith("- ")):
            break

        rest = content[1:].lstrip(" ") if len(content) > 1 else ""
        item_col = indent + 2
        idx += 1

        if not rest:
            # Nested value on subsequent indented lines
            if idx < n and lines[idx][1] > seq_indent:
                val, idx = _parse_block(lines, idx, lines[idx][1])
                items.append(val)
            else:
                items.append(None)
            continue

        # Check if inline mapping item: "- key: val"
        colon = _find_key_colon(rest)
        if colon != -1 and not rest.startswith("{") and not rest.startswith("["):
            key_raw = rest[:colon].strip()
            val_raw = rest[colon + 1 :].strip()
            key = str(_parse_yaml_scalar(key_raw))
            item_map: Dict[str, Any] = {}
            if val_raw:
                item_map[key] = _parse_yaml_scalar(val_raw)
            else:
                if idx < n and lines[idx][1] > item_col:
                    val, idx = _parse_block(lines, idx, lines[idx][1])
                    item_map[key] = val
                elif idx < n and lines[idx][1] == item_col and (
                    lines[idx][2] == "-" or lines[idx][2].startswith("- ")
                ):
                    val, idx = _parse_sequence(lines, idx, item_col)
                    item_map[key] = val
                else:
                    item_map[key] = None
            # Parse remaining keys aligned at item_col (or greater than seq_indent)
            if idx < n and lines[idx][1] > seq_indent:
                sibling_indent = lines[idx][1]
                if sibling_indent < item_col:
                    raise YAMLParseError(
                        f"Line {lines[idx][0]}: Misaligned mapping key inside sequence item"
                    )
                extra_map, idx = _parse_mapping(lines, idx, sibling_indent)
                item_map.update(extra_map)
            items.append(item_map)
        elif rest == "-" or rest.startswith("- "):
            # Nested sequence on the same line: "- - a"
            synthetic_lines = [(line_no, item_col, rest)]
            sub_val, _ = _parse_block(synthetic_lines, 0, item_col)
            items.append(sub_val)
        else:
            items.append(_parse_yaml_scalar(rest))
    return items, idx


def _parse_mapping(
    lines: List[Tuple[int, int, str]],
    idx: int,
    map_indent: int,
) -> Tuple[Dict[str, Any], int]:
    mapping: Dict[str, Any] = {}
    n = len(lines)
    while idx < n:
        line_no, indent, content = lines[idx]
        if indent < map_indent:
            break
        if indent > map_indent:
            raise YAMLParseError(f"Line {line_no}: Unexpected mapping indentation")
        if content == "-" or content.startswith("- "):
            break
        colon = _find_key_colon(content)
        if colon == -1:
            raise YAMLParseError(f"Line {line_no}: Expected 'key: value' mapping entry, got {content!r}")
        key_raw = content[:colon].strip()
        val_raw = content[colon + 1 :].strip()
        key = str(_parse_yaml_scalar(key_raw))
        idx += 1

        if val_raw:
            mapping[key] = _parse_yaml_scalar(val_raw)
        else:
            if idx < n and lines[idx][1] > map_indent:
                val, idx = _parse_block(lines, idx, lines[idx][1])
                mapping[key] = val
            elif idx < n and lines[idx][1] == map_indent and (
                lines[idx][2] == "-" or lines[idx][2].startswith("- ")
            ):
                # YAML allows sequence dashes at same indentation as parent key
                val, idx = _parse_sequence(lines, idx, map_indent)
                mapping[key] = val
            else:
                mapping[key] = None
    return mapping, idx


# ---------------------------------------------------------------------------
# Kubernetes Label Selector Matching & Network Helpers
# ---------------------------------------------------------------------------

def matches_label_selector(
    selector: Optional[Dict[str, Any]],
    labels: Dict[str, str],
) -> bool:
    """Evaluate Kubernetes LabelSelector (matchLabels + matchExpressions).

    An empty dict {} matches ALL objects. None means selector not provided.
    """
    if selector is None:
        return False
    if not isinstance(selector, dict):
        return False
    if len(selector) == 0:
        return True

    match_labels = selector.get("matchLabels") or {}
    if isinstance(match_labels, dict):
        for key, expected in match_labels.items():
            if labels.get(str(key)) != str(expected):
                return False

    match_exprs = selector.get("matchExpressions") or []
    if isinstance(match_exprs, list):
        for expr in match_exprs:
            if not isinstance(expr, dict):
                continue
            key = str(expr.get("key", ""))
            operator = str(expr.get("operator", ""))
            values = [str(v) for v in (expr.get("values") or [])]
            present = key in labels
            actual = labels.get(key)
            if operator == "In":
                if not present or actual not in values:
                    return False
            elif operator == "NotIn":
                if present and actual in values:
                    return False
            elif operator == "Exists":
                if not present:
                    return False
            elif operator == "DoesNotExist":
                if present:
                    return False
            else:
                return False
    return True


def effective_policy_types(spec: Dict[str, Any]) -> Set[str]:
    """Compute Kubernetes effective policyTypes (Ingress/Egress)."""
    explicit = spec.get("policyTypes")
    if isinstance(explicit, list) and len(explicit) > 0:
        return {str(pt) for pt in explicit}
    inferred: Set[str] = {"Ingress"}
    if "egress" in spec and spec.get("egress") is not None:
        inferred.add("Egress")
    return inferred


def is_default_deny_ingress(policy: Dict[str, Any]) -> bool:
    spec = policy.get("spec") or {}
    pod_sel = spec.get("podSelector")
    if pod_sel != {}:
        return False
    ptypes = effective_policy_types(spec)
    if "Ingress" not in ptypes:
        return False
    ingress = spec.get("ingress")
    return ingress is None or (isinstance(ingress, list) and len(ingress) == 0)


def is_default_deny_egress(policy: Dict[str, Any]) -> bool:
    spec = policy.get("spec") or {}
    pod_sel = spec.get("podSelector")
    if pod_sel != {}:
        return False
    ptypes = effective_policy_types(spec)
    if "Egress" not in ptypes:
        return False
    egress = spec.get("egress")
    return egress is None or (isinstance(egress, list) and len(egress) == 0)


def _rule_targets_port_53(rule: Dict[str, Any]) -> bool:
    ports = rule.get("ports")
    if not ports:
        return True  # No ports means all ports including 53
    for p in ports:
        if not isinstance(p, dict):
            continue
        port_val = p.get("port")
        end_port = p.get("endPort")
        if port_val in (53, "53", "dns", "dns-tcp", "dns-udp"):
            return True
        if isinstance(port_val, int) and isinstance(end_port, int):
            if port_val <= 53 <= end_port:
                return True
    return False


def _peer_is_scoped_coredns(peer: Dict[str, Any]) -> bool:
    """Return True if a peer explicitly restricts to kube-system AND kube-dns/coredns."""
    ns_sel = peer.get("namespaceSelector")
    pod_sel = peer.get("podSelector")
    if not isinstance(ns_sel, dict) or not isinstance(pod_sel, dict):
        return False
    if not ns_sel or not pod_sel:
        return False
    ns_labels = ns_sel.get("matchLabels") or {}
    pod_labels = pod_sel.get("matchLabels") or {}
    ns_ok = (
        ns_labels.get("kubernetes.io/metadata.name") == "kube-system"
        or ns_labels.get("name") == "kube-system"
        or ns_labels.get("namespace") == "kube-system"
    )
    pod_ok = (
        pod_labels.get("k8s-app") in ("kube-dns", "coredns")
        or pod_labels.get("app.kubernetes.io/name") in ("kube-dns", "coredns")
    )
    return ns_ok and pod_ok


def _rule_allows_coredns(rule: Dict[str, Any]) -> bool:
    """Return True if an egress rule permits port 53 to CoreDNS (or broader)."""
    if not _rule_targets_port_53(rule):
        return False
    peers = rule.get("to")
    if peers is None:
        return True
    if not isinstance(peers, list) or len(peers) == 0:
        return False
    for peer in peers:
        if not isinstance(peer, dict):
            continue
        if peer == {}:
            return True
        if _peer_is_scoped_coredns(peer):
            return True
        # Also allow if namespaceSelector matches kube-system and no podSelector, or ipBlock allows cluster DNS
        ns_sel = peer.get("namespaceSelector")
        if isinstance(ns_sel, dict):
            if ns_sel == {} or matches_label_selector(
                ns_sel, {"kubernetes.io/metadata.name": "kube-system", "name": "kube-system"}
            ):
                pod_sel = peer.get("podSelector")
                if pod_sel is None or pod_sel == {} or matches_label_selector(
                    pod_sel, {"k8s-app": "kube-dns", "app.kubernetes.io/name": "coredns"}
                ):
                    return True
    return False


def _network_is_excluded(
    target: ipaddress.IPv4Network | ipaddress.IPv6Network,
    except_nets: Sequence[ipaddress.IPv4Network | ipaddress.IPv6Network],
) -> bool:
    """Return True if target network is fully covered by at least one except entry."""
    for exc in except_nets:
        if exc.version == target.version and target.subnet_of(exc):  # type: ignore[arg-type]
            return True
    return False


# ---------------------------------------------------------------------------
# Kubernetes NetworkPolicy Auditor (20 Rules: NETPOL-001..NETPOL-020)
# ---------------------------------------------------------------------------

class K8sNetworkPolicyAuditor:
    """Zero-dependency auditor enforcing NETPOL-001 through NETPOL-020."""

    def _emit(
        self,
        findings: List[AuditFinding],
        rule_id: str,
        message: str,
        resource: str,
        file_path: str,
        line: int,
    ) -> None:
        meta = NETPOL_RULE_CATALOG[rule_id]
        findings.append(
            AuditFinding(
                rule_id=rule_id,
                severity=meta["severity"],
                category=meta["category"],
                resource=resource,
                file_path=file_path,
                line=line,
                message=message,
                remediation=meta["remediation"],
            )
        )

    def extract_resources(
        self,
        yaml_text: str,
    ) -> Tuple[List[Tuple[int, Dict[str, Any]]], List[NamespaceSpec], List[PodSpec]]:
        """Parse YAML text into (policies, namespaces, pods)."""
        docs = parse_yaml_documents(yaml_text)
        policies: List[Tuple[int, Dict[str, Any]]] = []
        namespaces: List[NamespaceSpec] = []
        pods: List[PodSpec] = []

        for line_no, doc in docs:
            if not isinstance(doc, dict):
                continue
            kind = str(doc.get("kind", ""))
            meta = doc.get("metadata") or {}
            if not isinstance(meta, dict):
                meta = {}
            name = str(meta.get("name", "<unnamed>"))
            ns = str(meta.get("namespace") or "default")
            labels = {str(k): str(v) for k, v in (meta.get("labels") or {}).items()} if isinstance(meta.get("labels"), dict) else {}

            if kind == "NetworkPolicy":
                policies.append((line_no, doc))
            elif kind == "Namespace":
                namespaces.append(NamespaceSpec(name=name, labels=labels))
            elif kind == "Pod":
                spec = doc.get("spec") or {}
                pods.append(self._pod_from_spec(name, ns, labels, spec, line_no))
            elif kind in ("Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job"):
                spec = doc.get("spec") or {}
                tpl = spec.get("template") or {}
                tpl_meta = tpl.get("metadata") or {}
                tpl_labels = (
                    {str(k): str(v) for k, v in (tpl_meta.get("labels") or {}).items()}
                    if isinstance(tpl_meta.get("labels"), dict)
                    else labels
                )
                tpl_spec = tpl.get("spec") or {}
                pods.append(self._pod_from_spec(name, ns, tpl_labels, tpl_spec, line_no))

        return policies, namespaces, pods

    @staticmethod
    def _pod_from_spec(
        name: str,
        ns: str,
        labels: Dict[str, str],
        spec: Dict[str, Any],
        line_no: int,
    ) -> PodSpec:
        host_net = bool(spec.get("hostNetwork", False))
        host_ports: List[int] = []
        named_ports: Dict[str, Tuple[int, str]] = {}
        containers = list(spec.get("containers") or []) + list(spec.get("initContainers") or [])
        for container in containers:
            if not isinstance(container, dict):
                continue
            for p in container.get("ports") or []:
                if not isinstance(p, dict):
                    continue
                if p.get("hostPort"):
                    try:
                        host_ports.append(int(p["hostPort"]))
                    except (TypeError, ValueError):
                        pass
                pname = p.get("name")
                cport = p.get("containerPort")
                proto = str(p.get("protocol") or "TCP").upper()
                if pname and isinstance(cport, int):
                    named_ports[str(pname)] = (cport, proto)
        pod_ip = str(spec.get("podIP") or "10.244.0.10")
        return PodSpec(
            name=name,
            namespace=ns,
            labels=labels,
            ip=pod_ip,
            host_network=host_net,
            host_ports=tuple(host_ports),
            named_ports=named_ports,
            line=line_no,
        )

    def audit_yaml(self, yaml_text: str, file_path: str = "<memory>") -> List[AuditFinding]:
        """Run all 20 NETPOL rules on a Kubernetes YAML manifest string."""
        policies, namespaces, pods = self.extract_resources(yaml_text)
        findings: List[AuditFinding] = []

        # Collect namespaces referenced by policies, Namespace objects, or pods
        all_namespaces: Set[str] = set()
        for ns_obj in namespaces:
            all_namespaces.add(ns_obj.name)
        for pod in pods:
            all_namespaces.add(pod.namespace)

        policies_by_ns: Dict[str, List[Tuple[int, Dict[str, Any]]]] = {}
        for line_no, pol in policies:
            meta = pol.get("metadata") or {}
            raw_ns = meta.get("namespace")
            ns = str(raw_ns) if raw_ns else "default"
            all_namespaces.add(ns)
            policies_by_ns.setdefault(ns, []).append((line_no, pol))

        # Per-policy checks (NETPOL-003, 005..016, 020)
        for line_no, pol in policies:
            self._audit_single_policy(pol, line_no, file_path, findings)

        # Namespace-level baseline checks (NETPOL-001, 002, 004)
        for ns in sorted(all_namespaces):
            ns_policies = policies_by_ns.get(ns, [])
            has_dd_in = any(is_default_deny_ingress(p) for _, p in ns_policies)
            has_dd_eg = any(is_default_deny_egress(p) for _, p in ns_policies)
            first_line = ns_policies[0][0] if ns_policies else 1

            if not has_dd_in:
                self._emit(
                    findings,
                    "NETPOL-001",
                    f"Namespace '{ns}' has no default-deny Ingress NetworkPolicy (podSelector: {{}}, policyTypes: [Ingress]).",
                    f"Namespace/{ns}",
                    file_path,
                    first_line,
                )
            if not has_dd_eg:
                self._emit(
                    findings,
                    "NETPOL-002",
                    f"Namespace '{ns}' has no default-deny Egress NetworkPolicy (podSelector: {{}}, policyTypes: [Egress]).",
                    f"Namespace/{ns}",
                    file_path,
                    first_line,
                )

            # NETPOL-004: If namespace restricts egress (has default-deny egress or any egress policy),
            # verify at least one egress rule permits CoreDNS UDP/TCP 53.
            restricts_egress = any("Egress" in effective_policy_types(p.get("spec") or {}) for _, p in ns_policies)
            if restricts_egress:
                has_dns_allow = False
                for _, p in ns_policies:
                    spec = p.get("spec") or {}
                    for erule in spec.get("egress") or []:
                        if isinstance(erule, dict) and _rule_allows_coredns(erule):
                            has_dns_allow = True
                            break
                    if has_dns_allow:
                        break
                if not has_dns_allow:
                    self._emit(
                        findings,
                        "NETPOL-004",
                        f"Namespace '{ns}' restricts Egress but has no CoreDNS (UDP/TCP 53) allow rule; cluster DNS resolution will fail.",
                        f"Namespace/{ns}",
                        file_path,
                        first_line,
                    )

        # Workload-correlated checks (NETPOL-017, 018, 019)
        if pods:
            pods_by_ns: Dict[str, List[PodSpec]] = {}
            for pod in pods:
                pods_by_ns.setdefault(pod.namespace, []).append(pod)
                # NETPOL-019: hostNetwork / hostPort bypass
                if pod.host_network or pod.host_ports:
                    reasons = []
                    if pod.host_network:
                        reasons.append("hostNetwork: true")
                    if pod.host_ports:
                        reasons.append(f"hostPorts={list(pod.host_ports)}")
                    self._emit(
                        findings,
                        "NETPOL-019",
                        f"Workload '{pod.namespace}/{pod.name}' configures {', '.join(reasons)}, bypassing pod-level CNI NetworkPolicy enforcement.",
                        f"Pod/{pod.namespace}/{pod.name}",
                        file_path,
                        pod.line,
                    )

            # NETPOL-017: Orphaned non-default-deny policies matching zero pods
            for ns, ns_policies in policies_by_ns.items():
                ns_pods = pods_by_ns.get(ns, [])
                if not ns_pods:
                    continue
                for line_no, pol in ns_policies:
                    spec = pol.get("spec") or {}
                    pod_sel = spec.get("podSelector")
                    if pod_sel == {}:
                        continue  # Namespace-wide policy selects all pods
                    meta = pol.get("metadata") or {}
                    pname = str(meta.get("name", "<unnamed>"))
                    matched = [p for p in ns_pods if matches_label_selector(pod_sel, p.labels)]
                    if not matched:
                        self._emit(
                            findings,
                            "NETPOL-017",
                            f"NetworkPolicy '{ns}/{pname}' podSelector matches 0 deployed pods in namespace '{ns}' (possible label typo).",
                            f"NetworkPolicy/{ns}/{pname}",
                            file_path,
                            line_no,
                        )

            # NETPOL-018: Unprotected pods (unselected for Ingress or Egress)
            for pod in pods:
                ns_policies = policies_by_ns.get(pod.namespace, [])
                in_covered = False
                eg_covered = False
                for _, pol in ns_policies:
                    spec = pol.get("spec") or {}
                    if matches_label_selector(spec.get("podSelector"), pod.labels):
                        ptypes = effective_policy_types(spec)
                        if "Ingress" in ptypes:
                            in_covered = True
                        if "Egress" in ptypes:
                            eg_covered = True
                missing = []
                if not in_covered:
                    missing.append("Ingress")
                if not eg_covered:
                    missing.append("Egress")
                if missing:
                    self._emit(
                        findings,
                        "NETPOL-018",
                        f"Workload '{pod.namespace}/{pod.name}' is not selected by any NetworkPolicy for {' & '.join(missing)} (remains fail-open).",
                        f"Pod/{pod.namespace}/{pod.name}",
                        file_path,
                        pod.line,
                    )

        return findings

    def _audit_single_policy(
        self,
        pol: Dict[str, Any],
        line_no: int,
        file_path: str,
        findings: List[AuditFinding],
    ) -> None:
        meta = pol.get("metadata") or {}
        name = str(meta.get("name", "<unnamed>"))
        raw_ns = meta.get("namespace")
        ns = str(raw_ns) if raw_ns else "default"
        resource = f"NetworkPolicy/{ns}/{name}"
        spec = pol.get("spec") or {}

        # NETPOL-015: Missing explicit metadata.namespace
        if not raw_ns:
            self._emit(
                findings,
                "NETPOL-015",
                f"NetworkPolicy '{name}' does not declare metadata.namespace; deployment target depends on ambient kubectl context.",
                resource,
                file_path,
                line_no,
            )

        # NETPOL-011: Missing explicit spec.policyTypes
        explicit_ptypes = spec.get("policyTypes")
        if not isinstance(explicit_ptypes, list) or len(explicit_ptypes) == 0:
            self._emit(
                findings,
                "NETPOL-011",
                f"NetworkPolicy '{ns}/{name}' omits spec.policyTypes; Kubernetes will infer policy types implicitly.",
                resource,
                file_path,
                line_no,
            )

        for direction, rule_key, peer_key in (
            ("Ingress", "ingress", "from"),
            ("Egress", "egress", "to"),
        ):
            rules = spec.get(rule_key)
            if not isinstance(rules, list):
                continue
            for idx, rule in enumerate(rules):
                if not isinstance(rule, dict):
                    continue
                self._audit_rule(
                    rule=rule,
                    direction=direction,
                    peer_key=peer_key,
                    rule_idx=idx,
                    resource=resource,
                    file_path=file_path,
                    line_no=line_no,
                    findings=findings,
                )

    def _audit_rule(
        self,
        rule: Dict[str, Any],
        direction: str,
        peer_key: str,
        rule_idx: int,
        resource: str,
        file_path: str,
        line_no: int,
        findings: List[AuditFinding],
    ) -> None:
        peers = rule.get(peer_key)
        ports = rule.get("ports")

        # NETPOL-010: Omitted from/to peer key in an allow rule
        if peer_key not in rule or peers is None:
            self._emit(
                findings,
                "NETPOL-010",
                f"{direction} rule #{rule_idx} omits '{peer_key}', permitting traffic to/from ALL cluster and external endpoints.",
                resource,
                file_path,
                line_no,
            )
        elif isinstance(peers, list):
            # NETPOL-003: AND vs OR selector trap detection
            has_ns_only = False
            has_pod_only = False
            for p_idx, peer in enumerate(peers):
                if not isinstance(peer, dict):
                    continue
                if len(peer) == 0:
                    # NETPOL-009: Empty peer object {}
                    self._emit(
                        findings,
                        "NETPOL-009",
                        f"{direction} rule #{rule_idx} peer #{p_idx} is an empty object {{}}, matching ALL sources/destinations.",
                        resource,
                        file_path,
                        line_no,
                    )
                    continue

                has_ns = "namespaceSelector" in peer
                has_pod = "podSelector" in peer
                if has_ns and not has_pod:
                    has_ns_only = True
                    # NETPOL-014: Wildcard namespaceSelector: {} without podSelector
                    if peer.get("namespaceSelector") == {}:
                        self._emit(
                            findings,
                            "NETPOL-014",
                            f"{direction} rule #{rule_idx} peer #{p_idx} uses wildcard namespaceSelector: {{}} without podSelector, opening all namespaces.",
                            resource,
                            file_path,
                            line_no,
                        )
                elif has_pod and not has_ns:
                    has_pod_only = True

                # ipBlock checks (NETPOL-006, 007, 008, 016)
                if "ipBlock" in peer and isinstance(peer["ipBlock"], dict):
                    self._audit_ip_block(
                        ip_block=peer["ipBlock"],
                        direction=direction,
                        rule_idx=rule_idx,
                        p_idx=p_idx,
                        resource=resource,
                        file_path=file_path,
                        line_no=line_no,
                        findings=findings,
                    )

            if has_ns_only and has_pod_only:
                self._emit(
                    findings,
                    "NETPOL-003",
                    (
                        f"{direction} rule #{rule_idx} splits namespaceSelector and podSelector into separate "
                        f"'{peer_key}' list items (OR union instead of AND intersection), exposing all pods in the target namespace."
                    ),
                    resource,
                    file_path,
                    line_no,
                )

        # NETPOL-005: Overly broad DNS (port 53) egress rule
        if direction == "Egress" and isinstance(ports, list) and any(
            isinstance(p, dict) and (
                p.get("port") in (53, "53", "dns", "dns-udp", "dns-tcp")
                or (isinstance(p.get("port"), int) and isinstance(p.get("endPort"), int) and p["port"] <= 53 <= p["endPort"])
            )
            for p in ports
        ):
            scoped_all = isinstance(peers, list) and len(peers) > 0 and all(
                isinstance(peer, dict) and (
                    _peer_is_scoped_coredns(peer)
                    or (
                        "ipBlock" in peer
                        and isinstance(peer["ipBlock"], dict)
                        and str(peer["ipBlock"].get("cidr", "")).endswith("/32")
                    )
                )
                for peer in peers
            )
            if not scoped_all:
                self._emit(
                    findings,
                    "NETPOL-005",
                    f"Egress rule #{rule_idx} allows port 53 (DNS) without strictly scoping peers to kube-system AND k8s-app: kube-dns (or /32 DNS resolver).",
                    resource,
                    file_path,
                    line_no,
                )

        # Port checks (NETPOL-012, 013, 020)
        if not isinstance(ports, list) or len(ports) == 0:
            self._emit(
                findings,
                "NETPOL-012",
                f"{direction} rule #{rule_idx} omits 'ports', exposing all 65,535 TCP/UDP/SCTP ports.",
                resource,
                file_path,
                line_no,
            )
        else:
            for p_idx, p in enumerate(ports):
                if not isinstance(p, dict):
                    continue
                port_val = p.get("port")
                end_port = p.get("endPort")
                proto = p.get("protocol")

                # NETPOL-020: Missing protocol or excessive/invalid endPort
                if not proto:
                    self._emit(
                        findings,
                        "NETPOL-020",
                        f"{direction} rule #{rule_idx} port #{p_idx} omits explicit 'protocol' (relies on implicit TCP default).",
                        resource,
                        file_path,
                        line_no,
                    )
                if end_port is not None:
                    if not isinstance(port_val, int) or not isinstance(end_port, int):
                        self._emit(
                            findings,
                            "NETPOL-020",
                            f"{direction} rule #{rule_idx} port #{p_idx} uses endPort without numeric start/end ports.",
                            resource,
                            file_path,
                            line_no,
                        )
                    elif end_port < port_val or (end_port - port_val) > 100:
                        self._emit(
                            findings,
                            "NETPOL-020",
                            f"{direction} rule #{rule_idx} port #{p_idx} has invalid or excessive port range {port_val}-{end_port} (>100 ports).",
                            resource,
                            file_path,
                            line_no,
                        )

                # NETPOL-013: Sensitive management ports exposed
                if isinstance(port_val, int):
                    range_end = end_port if isinstance(end_port, int) and end_port >= port_val else port_val
                    for sensitive_port, svc_name in SENSITIVE_MANAGEMENT_PORTS.items():
                        if port_val <= sensitive_port <= range_end:
                            self._emit(
                                findings,
                                "NETPOL-013",
                                f"{direction} rule #{rule_idx} exposes sensitive port {sensitive_port} ({svc_name}).",
                                resource,
                                file_path,
                                line_no,
                            )

    def _audit_ip_block(
        self,
        ip_block: Dict[str, Any],
        direction: str,
        rule_idx: int,
        p_idx: int,
        resource: str,
        file_path: str,
        line_no: int,
        findings: List[AuditFinding],
    ) -> None:
        cidr_str = str(ip_block.get("cidr", ""))
        raw_excepts = ip_block.get("except") or []
        try:
            parent_net = ipaddress.ip_network(cidr_str, strict=False)
        except ValueError:
            self._emit(
                findings,
                "NETPOL-016",
                f"{direction} rule #{rule_idx} peer #{p_idx} contains invalid ipBlock CIDR '{cidr_str}'.",
                resource,
                file_path,
                line_no,
            )
            return

        except_nets: List[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        if isinstance(raw_excepts, list):
            for exc_str in raw_excepts:
                try:
                    exc_net = ipaddress.ip_network(str(exc_str), strict=False)
                except ValueError:
                    self._emit(
                        findings,
                        "NETPOL-016",
                        f"{direction} rule #{rule_idx} peer #{p_idx} contains invalid except CIDR '{exc_str}'.",
                        resource,
                        file_path,
                        line_no,
                    )
                    continue
                if exc_net.version != parent_net.version or not exc_net.subnet_of(parent_net):  # type: ignore[arg-type]
                    self._emit(
                        findings,
                        "NETPOL-016",
                        f"{direction} rule #{rule_idx} peer #{p_idx} except CIDR '{exc_str}' is not a subnet of '{cidr_str}'.",
                        resource,
                        file_path,
                        line_no,
                    )
                else:
                    except_nets.append(exc_net)

        # NETPOL-008: Wildcard CIDR without any except exclusions
        is_wildcard = parent_net == WILDCARD_V4_NET or parent_net == WILDCARD_V6_NET
        if is_wildcard and len(except_nets) == 0:
            self._emit(
                findings,
                "NETPOL-008",
                f"{direction} rule #{rule_idx} peer #{p_idx} permits wildcard CIDR '{cidr_str}' with no 'except' exclusions.",
                resource,
                file_path,
                line_no,
            )

        if direction == "Egress":
            # NETPOL-006: Cloud IMDS 169.254.169.254/32 exposure
            if parent_net.version == 4 and IMDS_V4_NET.subnet_of(parent_net):
                if not _network_is_excluded(IMDS_V4_NET, except_nets):
                    self._emit(
                        findings,
                        "NETPOL-006",
                        f"Egress rule #{rule_idx} peer #{p_idx} ipBlock '{cidr_str}' permits Cloud IMDS 169.254.169.254/32 without 'except' exclusion.",
                        resource,
                        file_path,
                        line_no,
                    )
            # NETPOL-007: Link-Local exclusion check on wildcard CIDRs
            if parent_net == WILDCARD_V4_NET and not _network_is_excluded(LINK_LOCAL_V4_NET, except_nets):
                self._emit(
                    findings,
                    "NETPOL-007",
                    f"Egress rule #{rule_idx} peer #{p_idx} wildcard '{cidr_str}' fails to exclude Link-Local 169.254.0.0/16.",
                    resource,
                    file_path,
                    line_no,
                )
            elif parent_net == WILDCARD_V6_NET and not _network_is_excluded(LINK_LOCAL_V6_NET, except_nets):
                self._emit(
                    findings,
                    "NETPOL-007",
                    f"Egress rule #{rule_idx} peer #{p_idx} wildcard '{cidr_str}' fails to exclude IPv6 Link-Local fe80::/10.",
                    resource,
                    file_path,
                    line_no,
                )


# ---------------------------------------------------------------------------
# Pure Python Zero-Trust Topology Connectivity Simulator
# ---------------------------------------------------------------------------

class NetworkPolicySimulator:
    """Exact Kubernetes NetworkPolicy additive-union packet-path simulator."""

    def __init__(
        self,
        namespaces: Sequence[NamespaceSpec],
        pods: Sequence[PodSpec],
        policies: Sequence[Dict[str, Any]],
    ) -> None:
        self.namespaces: Dict[str, NamespaceSpec] = {ns.name: ns for ns in namespaces}
        self.pods: Dict[Tuple[str, str], PodSpec] = {(p.namespace, p.name): p for p in pods}
        self.policies: List[Dict[str, Any]] = list(policies)

        for p in pods:
            self.namespaces.setdefault(p.namespace, NamespaceSpec(name=p.namespace))

    @classmethod
    def from_yaml(cls, yaml_text: str) -> "NetworkPolicySimulator":
        auditor = K8sNetworkPolicyAuditor()
        raw_policies, namespaces, pods = auditor.extract_resources(yaml_text)
        return cls(
            namespaces=namespaces,
            pods=pods,
            policies=[pol for _, pol in raw_policies],
        )

    def _ns_labels(self, ns_name: str) -> Dict[str, str]:
        ns = self.namespaces.get(ns_name)
        if ns is None:
            return {"kubernetes.io/metadata.name": ns_name}
        return ns.effective_labels()

    @staticmethod
    def _port_matches(
        ports: Optional[List[Dict[str, Any]]],
        port: int,
        protocol: str,
        target_pod: Optional[PodSpec] = None,
    ) -> bool:
        if not ports:
            return True  # Empty/omitted ports list matches all ports
        proto_up = protocol.upper()
        for entry in ports:
            if not isinstance(entry, dict):
                continue
            e_proto = str(entry.get("protocol") or "TCP").upper()
            if e_proto != proto_up:
                continue
            p_val = entry.get("port")
            if p_val is None:
                return True
            if isinstance(p_val, int):
                end_port = entry.get("endPort")
                if isinstance(end_port, int) and end_port >= p_val:
                    if p_val <= port <= end_port:
                        return True
                elif p_val == port:
                    return True
            elif isinstance(p_val, str) and target_pod is not None:
                named = target_pod.named_ports.get(p_val)
                if named is not None and named == (port, proto_up):
                    return True
        return False

    def _peer_matches_pod(
        self,
        peer: Dict[str, Any],
        policy_ns: str,
        remote_pod: PodSpec,
    ) -> bool:
        if not isinstance(peer, dict):
            return False
        if len(peer) == 0:
            return True  # Empty peer matches everything

        has_pod_sel = "podSelector" in peer
        has_ns_sel = "namespaceSelector" in peer
        has_ip_block = "ipBlock" in peer

        if has_ip_block and not has_pod_sel and not has_ns_sel:
            return self._ip_block_matches(peer["ipBlock"], remote_pod.ip)

        # In Kubernetes, podSelector + namespaceSelector in the SAME peer item is logical AND.
        # If only podSelector is present, namespace defaults to policy_ns!
        if has_ns_sel:
            ns_ok = matches_label_selector(peer["namespaceSelector"], self._ns_labels(remote_pod.namespace))
        else:
            ns_ok = remote_pod.namespace == policy_ns

        if has_pod_sel:
            pod_ok = matches_label_selector(peer["podSelector"], remote_pod.labels)
        else:
            pod_ok = True

        return ns_ok and pod_ok

    @staticmethod
    def _ip_block_matches(ip_block: Any, ip_str: str) -> bool:
        if not isinstance(ip_block, dict):
            return False
        try:
            addr = ipaddress.ip_address(ip_str)
            cidr = ipaddress.ip_network(str(ip_block.get("cidr", "")), strict=False)
        except ValueError:
            return False
        if addr.version != cidr.version or addr not in cidr:
            return False
        for exc in ip_block.get("except") or []:
            try:
                exc_net = ipaddress.ip_network(str(exc), strict=False)
            except ValueError:
                continue
            if addr.version == exc_net.version and addr in exc_net:
                return False
        return True

    def _evaluate_direction_pod(
        self,
        subject_pod: PodSpec,
        remote_pod: PodSpec,
        port: int,
        protocol: str,
        direction: str,
    ) -> Tuple[bool, bool, List[str]]:
        """Evaluate Ingress or Egress for subject_pod communicating with remote_pod.

        Returns (allowed, isolated, matched_policy_names).
        """
        rule_key = "ingress" if direction == "Ingress" else "egress"
        peer_key = "from" if direction == "Ingress" else "to"
        target_for_named = subject_pod if direction == "Ingress" else remote_pod

        selecting: List[Dict[str, Any]] = []
        for pol in self.policies:
            meta = pol.get("metadata") or {}
            pol_ns = str(meta.get("namespace") or "default")
            if pol_ns != subject_pod.namespace:
                continue
            spec = pol.get("spec") or {}
            if direction not in effective_policy_types(spec):
                continue
            if matches_label_selector(spec.get("podSelector"), subject_pod.labels):
                selecting.append(pol)

        if not selecting:
            # Kubernetes default: unselected pod is non-isolated -> ALLOW ALL
            return True, False, []

        matched_names: List[str] = []
        for pol in selecting:
            meta = pol.get("metadata") or {}
            pname = f"{meta.get('namespace', 'default')}/{meta.get('name', '<unnamed>')}"
            pol_ns = str(meta.get("namespace") or "default")
            spec = pol.get("spec") or {}
            for rule in spec.get(rule_key) or []:
                if not isinstance(rule, dict):
                    continue
                if not self._port_matches(rule.get("ports"), port, protocol, target_for_named):
                    continue
                peers = rule.get(peer_key)
                if peers is None:
                    matched_names.append(pname)
                    break
                if isinstance(peers, list) and any(
                    self._peer_matches_pod(peer, pol_ns, remote_pod) for peer in peers
                ):
                    matched_names.append(pname)
                    break

        return len(matched_names) > 0, True, matched_names

    def simulate_pod_to_pod(
        self,
        src: Tuple[str, str],
        dst: Tuple[str, str],
        port: int,
        protocol: str = "TCP",
    ) -> SimulationResult:
        """Simulate traffic from src=(ns, name) to dst=(ns, name) on port/protocol."""
        if src not in self.pods:
            raise KeyError(f"Source pod not found: {src}")
        if dst not in self.pods:
            raise KeyError(f"Destination pod not found: {dst}")
        src_pod = self.pods[src]
        dst_pod = self.pods[dst]

        eg_ok, eg_iso, eg_pols = self._evaluate_direction_pod(src_pod, dst_pod, port, protocol, "Egress")
        in_ok, in_iso, in_pols = self._evaluate_direction_pod(dst_pod, src_pod, port, protocol, "Ingress")
        allowed = eg_ok and in_ok

        if allowed:
            eg_desc = f"matched {eg_pols}" if eg_iso else "non-isolated (fail-open)"
            in_desc = f"matched {in_pols}" if in_iso else "non-isolated (fail-open)"
            reason = f"ALLOW: Egress({eg_desc}) AND Ingress({in_desc})"
        else:
            reasons = []
            if not eg_ok:
                reasons.append(f"Egress DENIED at {src_pod.namespace}/{src_pod.name}")
            if not in_ok:
                reasons.append(f"Ingress DENIED at {dst_pod.namespace}/{dst_pod.name}")
            reason = "DENY: " + "; ".join(reasons)

        return SimulationResult(
            allowed=allowed,
            egress_allowed=eg_ok,
            ingress_allowed=in_ok,
            egress_isolated=eg_iso,
            ingress_isolated=in_iso,
            matched_egress_policies=tuple(eg_pols),
            matched_ingress_policies=tuple(in_pols),
            reason=reason,
        )

    def simulate_pod_to_ip(
        self,
        src: Tuple[str, str],
        dst_ip: str,
        port: int,
        protocol: str = "TCP",
    ) -> SimulationResult:
        """Simulate egress traffic from src=(ns, name) to an external/metadata IP."""
        if src not in self.pods:
            raise KeyError(f"Source pod not found: {src}")
        src_pod = self.pods[src]

        selecting: List[Dict[str, Any]] = []
        for pol in self.policies:
            meta = pol.get("metadata") or {}
            pol_ns = str(meta.get("namespace") or "default")
            if pol_ns != src_pod.namespace:
                continue
            spec = pol.get("spec") or {}
            if "Egress" not in effective_policy_types(spec):
                continue
            if matches_label_selector(spec.get("podSelector"), src_pod.labels):
                selecting.append(pol)

        if not selecting:
            return SimulationResult(
                allowed=True,
                egress_allowed=True,
                ingress_allowed=True,
                egress_isolated=False,
                ingress_isolated=False,
                matched_egress_policies=(),
                matched_ingress_policies=(),
                reason=f"ALLOW: {src_pod.namespace}/{src_pod.name} has no selecting Egress policy (fail-open)",
            )

        matched_names: List[str] = []
        for pol in selecting:
            meta = pol.get("metadata") or {}
            pname = f"{meta.get('namespace', 'default')}/{meta.get('name', '<unnamed>')}"
            spec = pol.get("spec") or {}
            for rule in spec.get("egress") or []:
                if not isinstance(rule, dict):
                    continue
                if not self._port_matches(rule.get("ports"), port, protocol):
                    continue
                peers = rule.get("to")
                if peers is None:
                    matched_names.append(pname)
                    break
                if isinstance(peers, list):
                    for peer in peers:
                        if not isinstance(peer, dict):
                            continue
                        if len(peer) == 0:
                            matched_names.append(pname)
                            break
                        if "ipBlock" in peer and self._ip_block_matches(peer["ipBlock"], dst_ip):
                            matched_names.append(pname)
                            break
                    if pname in matched_names:
                        break

        allowed = len(matched_names) > 0
        reason = (
            f"ALLOW: Egress to {dst_ip}:{port}/{protocol} matched {matched_names}"
            if allowed
            else f"DENY: No selecting Egress policy permits {src_pod.namespace}/{src_pod.name} -> {dst_ip}:{port}/{protocol}"
        )
        return SimulationResult(
            allowed=allowed,
            egress_allowed=allowed,
            ingress_allowed=True,
            egress_isolated=True,
            ingress_isolated=False,
            matched_egress_policies=tuple(matched_names),
            matched_ingress_policies=(),
            reason=reason,
        )
