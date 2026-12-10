#!/usr/bin/env python3
"""
Book150 Zero-Dependency SPIFFE/SPIRE & Istio/Envoy Service Mesh Auditor (150th Edition)
Aligned with LS-78 & tool_143 — SPIFFE/SPIRE & Zero-Trust Service Mesh Security.

Pure Python 3.11+ standard library only. No third-party packages.
Run with: PYTHONDONTWRITEBYTECODE=1 python3 -B spiffe_mesh_auditor.py <path> [--json]
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import pathlib
import re
import sys
from typing import Any


SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}

RULE_CATALOG: dict[str, dict[str, Any]] = {
    "MESH-001": {
        "title": "Invalid, Placeholder, or Non-FQDN SPIFFE Trust Domain",
        "severity": "HIGH",
        "cwe": "CWE-290",
        "security_severity": "7.8",
        "remediation": "Configure a dedicated, lowercase RFC-compliant FQDN trust_domain (e.g., prod.acme.internal), never example.org/localhost/cluster.local.",
    },
    "MESH-002": {
        "title": "Excessive SPIRE SVID or CA TTL Exceeding Short-Lived Identity Bounds",
        "severity": "HIGH",
        "cwe": "CWE-613",
        "security_severity": "7.7",
        "remediation": "Cap default_x509_svid_ttl <= 24h (prefer 1h-4h), default_jwt_svid_ttl <= 1h, and ca_ttl <= 720h (30d).",
    },
    "MESH-003": {
        "title": "Weak or Missing SPIRE Node/Workload Attestor or Disabled Kubelet Verification",
        "severity": "CRITICAL",
        "cwe": "CWE-287",
        "security_severity": "9.4",
        "remediation": "Use platform-backed NodeAttestor (k8s_psat/aws_iid/gcp_iit), declare WorkloadAttestor 'k8s', and keep skip_kubelet_verification = false.",
    },
    "MESH-004": {
        "title": "Overly Broad SPIRE Registration Entry Selectors",
        "severity": "HIGH",
        "cwe": "CWE-285",
        "security_severity": "8.4",
        "remediation": "Bind workload registration entries to narrow multi-attribute selectors (k8s:ns + k8s:sa + k8s:pod-label or k8s:container-image), never wildcards or bare uid:0.",
    },
    "MESH-005": {
        "title": "SPIRE Registration Entry Grants Admin or Downstream Authority to App Workload",
        "severity": "CRITICAL",
        "cwe": "CWE-269",
        "security_severity": "9.3",
        "remediation": "Set admin = false and downstream = false on all application workload SPIFFE entries.",
    },
    "MESH-006": {
        "title": "Insecure SPIRE Cryptographic Key Type, Insecure Bootstrap, or SQLite in Prod",
        "severity": "HIGH",
        "cwe": "CWE-327",
        "security_severity": "8.1",
        "remediation": "Use ca_key_type = 'ec-p256' or 'ec-p384' (or rsa-4096), set insecure_bootstrap = false, and back production SPIRE with HA PostgreSQL/MySQL.",
    },
    "MESH-007": {
        "title": "SPIFFE Federation Endpoint Missing Secure Profile or Bounded Refresh Hint",
        "severity": "MEDIUM",
        "cwe": "CWE-295",
        "security_severity": "6.3",
        "remediation": "Configure federation bundle_endpoint with https_spiffe/https_web profile and bounded bundle refresh interval.",
    },
    "MESH-008": {
        "title": "SPIRE Workload API Socket Mounted via Insecure HostPath Instead of SPIFFE CSI",
        "severity": "HIGH",
        "cwe": "CWE-732",
        "security_severity": "8.0",
        "remediation": "Deliver the SPIRE Agent Workload API socket via the read-only spiffe-csi-driver (csi.spiffe.io), not writable hostPath volumes.",
    },
    "MESH-009": {
        "title": "Istio PeerAuthentication Not Enforcing STRICT Mutual TLS",
        "severity": "CRITICAL",
        "cwe": "CWE-319",
        "security_severity": "9.5",
        "remediation": "Set spec.mtls.mode: STRICT on mesh-wide and namespace PeerAuthentication resources to prohibit cleartext fallback.",
    },
    "MESH-010": {
        "title": "Istio PeerAuthentication Port-Level mTLS Downgrade",
        "severity": "HIGH",
        "cwe": "CWE-757",
        "security_severity": "8.3",
        "remediation": "Remove PERMISSIVE or DISABLE overrides inside spec.portLevelMtls so all service ports require STRICT mTLS.",
    },
    "MESH-011": {
        "title": "Istio AuthorizationPolicy Grants Wildcard Principals or Unbounded ALLOW",
        "severity": "CRITICAL",
        "cwe": "CWE-285",
        "security_severity": "9.2",
        "remediation": "Enumerate explicit SPIFFE principals (e.g., cluster.local/ns/frontend/sa/web) in ALLOW rules instead of '*' or empty source blocks.",
    },
    "MESH-012": {
        "title": "Istio AuthorizationPolicy Allows Wildcard HTTP Methods or Paths",
        "severity": "HIGH",
        "cwe": "CWE-284",
        "security_severity": "8.0",
        "remediation": "Restrict AuthorizationPolicy operation.methods (e.g., ['GET', 'POST']) and explicit path prefixes instead of '*' or '/*'.",
    },
    "MESH-013": {
        "title": "Istio ALLOW AuthorizationPolicy Missing Workload Selector",
        "severity": "HIGH",
        "cwe": "CWE-732",
        "security_severity": "7.6",
        "remediation": "Attach an explicit spec.selector.matchLabels to every ALLOW AuthorizationPolicy so permissions do not bleed across the entire namespace.",
    },
    "MESH-014": {
        "title": "Istio DestinationRule Disables mTLS or Downgrades to Cleartext/One-Way TLS",
        "severity": "CRITICAL",
        "cwe": "CWE-319",
        "security_severity": "9.1",
        "remediation": "Set trafficPolicy.tls.mode: ISTIO_MUTUAL (or MUTUAL with pinned CA and SAN verification) on DestinationRule resources.",
    },
    "MESH-015": {
        "title": "Istio DestinationRule Skips Certificate Verification or Omits SAN Pinning",
        "severity": "HIGH",
        "cwe": "CWE-295",
        "security_severity": "8.5",
        "remediation": "Remove insecureSkipVerify: true and specify caCertificates + subjectAltNames for MUTUAL TLS upstreams.",
    },
    "MESH-016": {
        "title": "Uncontrolled Mesh Egress (outboundTrafficPolicy.mode: ALLOW_ANY)",
        "severity": "HIGH",
        "cwe": "CWE-284",
        "security_severity": "8.2",
        "remediation": "Set outboundTrafficPolicy.mode: REGISTRY_ONLY in MeshConfig and Sidecar resources to block unauthorized egress.",
    },
    "MESH-017": {
        "title": "Permissive ServiceEntry Wildcard Host or Unbounded External Resolution",
        "severity": "HIGH",
        "cwe": "CWE-918",
        "security_severity": "8.1",
        "remediation": "Enumerate exact external FQDNs in ServiceEntry.spec.hosts and avoid wildcard hosts ('*', '*.com') or MESH_EXTERNAL resolution: NONE.",
    },
    "MESH-018": {
        "title": "Istio Sidecar Egress Hosts Allow Cross-Namespace Wildcard Discovery (*/*)",
        "severity": "MEDIUM",
        "cwe": "CWE-200",
        "security_severity": "6.4",
        "remediation": "Restrict Sidecar spec.egress.hosts to './*' and explicit 'istio-system/*' or required target namespaces instead of '*/*'.",
    },
    "MESH-019": {
        "title": "Istio RequestAuthentication Uses Insecure HTTP JWKS or Unbounded Audiences",
        "severity": "HIGH",
        "cwe": "CWE-347",
        "security_severity": "8.4",
        "remediation": "Serve jwksUri over HTTPS only, declare explicit audiences, and avoid forwardOriginalToken: true to untrusted workloads.",
    },
    "MESH-020": {
        "title": "Unscoped Global EnvoyFilter or Dangerous Lua/RBAC Bypass Patch",
        "severity": "HIGH",
        "cwe": "CWE-693",
        "security_severity": "8.2",
        "remediation": "Scope every EnvoyFilter with workloadSelector and prohibit inline Lua filters or RBAC bypass patches.",
    },
}


@dataclasses.dataclass(frozen=True)
class MeshFinding:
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


def _make_finding(rule_id: str, file_path: str, line: int, message: str, evidence: str = "") -> MeshFinding:
    meta = RULE_CATALOG[rule_id]
    return MeshFinding(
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


def parse_duration_seconds(raw: str | int | float) -> int | None:
    if isinstance(raw, (int, float)):
        return int(raw)
    text = str(raw).strip().strip('"').strip("'")
    if not text:
        return None
    if re.fullmatch(r"\d+", text):
        return int(text)
    total = 0
    matched = False
    for num_str, unit in re.findall(r"(\d+)\s*(s|m|h|d|w)", text.lower()):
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
    return total if matched else None


def _is_valid_trust_domain(td: str) -> tuple[bool, str]:
    cleaned = td.strip().strip('"').strip("'")
    if not cleaned:
        return False, "empty trust_domain"
    if cleaned.startswith("spiffe://"):
        return False, "trust_domain must not include 'spiffe://' scheme prefix"
    if cleaned.lower() in {"example.org", "example.com", "localhost", "test.local", "cluster.local"}:
        return False, f"placeholder or unscoped default trust_domain '{cleaned}'"
    if any(ch.isupper() for ch in cleaned):
        return False, f"trust_domain '{cleaned}' contains uppercase characters"
    if not re.fullmatch(r"[a-z0-9][a-z0-9.-]*\.[a-z]{2,}", cleaned):
        return False, f"trust_domain '{cleaned}' is not a valid lowercase FQDN"
    return True, ""


def audit_spire_config(content: str, file_path: str = "spire.conf") -> list[MeshFinding]:
    """Audit SPIRE Server/Agent HCL/conf and JSON registration entries (MESH-001..008)."""
    findings: list[MeshFinding] = []
    lines = content.splitlines()

    # Check JSON registration entries array or single entry
    stripped = content.strip()
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            data = json.loads(content)
            entries: list[dict[str, Any]] = []
            if isinstance(data, dict):
                if isinstance(data.get("entries"), list):
                    entries = [e for e in data["entries"] if isinstance(e, dict)]
                elif "spiffe_id" in data or "selectors" in data:
                    entries = [data]
            elif isinstance(data, list):
                entries = [e for e in data if isinstance(e, dict) and ("spiffe_id" in e or "selectors" in e)]
            for idx_e, entry in enumerate(entries, start=1):
                spiffe_id = str(entry.get("spiffe_id", ""))
                # Check trust domain inside spiffe_id
                m_td = re.match(r"^spiffe://([^/]+)/", spiffe_id)
                if m_td:
                    ok, reason = _is_valid_trust_domain(m_td.group(1))
                    if not ok:
                        findings.append(
                            _make_finding("MESH-001", file_path, idx_e, f"Registration entry '{spiffe_id}' has invalid trust domain: {reason}.", evidence=spiffe_id)
                        )
                # MESH-002: SVID TTL on entry
                for ttl_key in ("x509_svid_ttl", "svid_ttl", "ttl"):
                    if ttl_key in entry:
                        secs = parse_duration_seconds(entry[ttl_key])
                        if secs is not None and secs > 86400:
                            findings.append(
                                _make_finding("MESH-002", file_path, idx_e, f"Entry '{spiffe_id}' {ttl_key}={entry[ttl_key]} exceeds 24h limit.", evidence=f"{ttl_key}={entry[ttl_key]}")
                            )
                if "jwt_svid_ttl" in entry:
                    secs = parse_duration_seconds(entry["jwt_svid_ttl"])
                    if secs is not None and secs > 3600:
                        findings.append(
                            _make_finding("MESH-002", file_path, idx_e, f"Entry '{spiffe_id}' jwt_svid_ttl={entry['jwt_svid_ttl']} exceeds 1h limit.", evidence=f"jwt_svid_ttl={entry['jwt_svid_ttl']}")
                        )
                # MESH-004: Overly broad selectors
                selectors = entry.get("selectors", [])
                if isinstance(selectors, list):
                    sel_strs = [str(s) for s in selectors]
                    if not sel_strs:
                        findings.append(
                            _make_finding("MESH-004", file_path, idx_e, f"Entry '{spiffe_id}' has zero workload selectors.", evidence="selectors=[]")
                        )
                    else:
                        if any("*" in s or s.strip() in {"unix:uid:0", "k8s:ns:default"} for s in sel_strs):
                            findings.append(
                                _make_finding("MESH-004", file_path, idx_e, f"Entry '{spiffe_id}' uses overly broad/wildcard selector: {sel_strs}.", evidence=str(sel_strs))
                            )
                        elif len(sel_strs) == 1 and re.match(r"^k8s:ns:[^:]+$", sel_strs[0]):
                            findings.append(
                                _make_finding("MESH-004", file_path, idx_e, f"Entry '{spiffe_id}' relies solely on namespace selector '{sel_strs[0]}' without ServiceAccount/pod-label binding.", evidence=sel_strs[0])
                            )
                # MESH-005: admin or downstream on app workload
                if entry.get("admin") is True or entry.get("downstream") is True:
                    if "/spire/" not in spiffe_id and "/control-plane/" not in spiffe_id:
                        findings.append(
                            _make_finding("MESH-005", file_path, idx_e, f"Workload entry '{spiffe_id}' sets admin={entry.get('admin')} / downstream={entry.get('downstream')}.", evidence=spiffe_id)
                        )
            if entries:
                return findings
        except json.JSONDecodeError:
            pass

    # HCL / conf style SPIRE Server & Agent analysis
    is_spire_server = bool(re.search(r"^\s*server\s*\{", content, re.MULTILINE))
    is_spire_agent = bool(re.search(r"^\s*agent\s*\{", content, re.MULTILINE))

    for idx, line in enumerate(lines, start=1):
        stripped_line = line.strip()
        if not stripped_line or stripped_line.startswith("#"):
            continue

        # MESH-001: trust_domain
        m_td = re.search(r'\btrust_domain\s*=\s*"([^"]*)"', line)
        if m_td:
            ok, reason = _is_valid_trust_domain(m_td.group(1))
            if not ok:
                findings.append(
                    _make_finding("MESH-001", file_path, idx, f"Invalid SPIFFE trust_domain: {reason}.", evidence=stripped_line)
                )

        # MESH-002: TTLs
        m_x509 = re.search(r'\b(?:default_x509_svid_ttl|default_svid_ttl)\s*=\s*"?([0-9a-zA-Z]+)"?', line)
        if m_x509:
            secs = parse_duration_seconds(m_x509.group(1))
            if secs is not None and secs > 86400:
                findings.append(
                    _make_finding("MESH-002", file_path, idx, f"SPIRE X.509 SVID TTL '{m_x509.group(1)}' exceeds 24h maximum.", evidence=stripped_line)
                )
        m_jwt = re.search(r'\bdefault_jwt_svid_ttl\s*=\s*"?([0-9a-zA-Z]+)"?', line)
        if m_jwt:
            secs = parse_duration_seconds(m_jwt.group(1))
            if secs is not None and secs > 3600:
                findings.append(
                    _make_finding("MESH-002", file_path, idx, f"SPIRE JWT SVID TTL '{m_jwt.group(1)}' exceeds 1h maximum.", evidence=stripped_line)
                )
        m_ca = re.search(r'\bca_ttl\s*=\s*"?([0-9a-zA-Z]+)"?', line)
        if m_ca:
            secs = parse_duration_seconds(m_ca.group(1))
            if secs is not None and secs > 720 * 3600:
                findings.append(
                    _make_finding("MESH-002", file_path, idx, f"SPIRE CA TTL '{m_ca.group(1)}' exceeds 720h (30d) maximum.", evidence=stripped_line)
                )

        # MESH-003: skip_kubelet_verification
        if re.search(r"\bskip_kubelet_verification\s*=\s*true\b", line, re.IGNORECASE):
            findings.append(
                _make_finding("MESH-003", file_path, idx, "SPIRE WorkloadAttestor disables kubelet TLS verification (skip_kubelet_verification = true).", evidence=stripped_line)
            )

        # MESH-006: weak CA key type, sqlite3, insecure_bootstrap
        m_key = re.search(r'\bca_key_type\s*=\s*"([^"]+)"', line)
        if m_key and m_key.group(1).lower() in {"rsa-2048", "rsa-1024"}:
            findings.append(
                _make_finding("MESH-006", file_path, idx, f"SPIRE Server uses legacy CA key type '{m_key.group(1)}'; upgrade to ec-p256/ec-p384 or rsa-4096.", evidence=stripped_line)
            )
        if re.search(r'\bdatabase_type\s*=\s*"sqlite3"', line, re.IGNORECASE):
            findings.append(
                _make_finding("MESH-006", file_path, idx, "SPIRE Server uses non-HA local sqlite3 datastore; use PostgreSQL/MySQL with TLS for production.", evidence=stripped_line)
            )
        if re.search(r"\binsecure_bootstrap\s*=\s*true\b", line, re.IGNORECASE):
            findings.append(
                _make_finding("MESH-006", file_path, idx, "SPIRE Agent enables insecure_bootstrap = true, bypassing initial trust bundle verification.", evidence=stripped_line)
            )

        # MESH-007: Federation bundle_endpoint insecure profile
        if re.search(r"\bbundle_endpoint\b", line) and re.search(r"http://", line, re.IGNORECASE):
            findings.append(
                _make_finding("MESH-007", file_path, idx, "SPIFFE federation bundle endpoint uses cleartext HTTP.", evidence=stripped_line)
            )

    # Structural MESH-003 checks for Server / Agent configs
    if is_spire_server:
        node_attestors = re.findall(r'NodeAttestor\s+"([^"]+)"', content)
        if not node_attestors:
            findings.append(
                _make_finding("MESH-003", file_path, 1, "SPIRE Server configuration declares no NodeAttestor plugin.", evidence="missing NodeAttestor")
            )
        elif set(node_attestors) == {"join_token"}:
            findings.append(
                _make_finding("MESH-003", file_path, 1, "SPIRE Server relies solely on static 'join_token' NodeAttestor without platform attestation (k8s_psat/aws_iid).", evidence='NodeAttestor "join_token"')
            )

    if is_spire_agent:
        if not re.search(r'WorkloadAttestor\s+"[^"]+"', content):
            findings.append(
                _make_finding("MESH-003", file_path, 1, "SPIRE Agent configuration omits WorkloadAttestor plugin.", evidence="missing WorkloadAttestor")
            )

    # MESH-007: federation block without https_spiffe / https_web
    if re.search(r"\bfederates_with\b|\bbundle_endpoint\s*\{", content):
        if not re.search(r"\b(https_spiffe|https_web)\b", content):
            findings.append(
                _make_finding("MESH-007", file_path, 1, "SPIFFE federation bundle_endpoint lacks an authenticated https_spiffe or https_web profile.", evidence="missing https_spiffe/https_web profile")
            )

    return findings


def _split_yaml_docs(content: str) -> list[tuple[int, str]]:
    docs: list[tuple[int, str]] = []
    cur: list[str] = []
    start = 1
    for idx, line in enumerate(content.splitlines(), start=1):
        if re.match(r"^\s*---\s*$", line):
            if cur and any(l.strip() and not l.strip().startswith("#") for l in cur):
                docs.append((start, "\n".join(cur)))
            cur = []
            start = idx + 1
        else:
            cur.append(line)
    if cur and any(l.strip() and not l.strip().startswith("#") for l in cur):
        docs.append((start, "\n".join(cur)))
    return docs


def audit_istio_mesh_yaml(content: str, file_path: str = "mesh.yaml") -> list[MeshFinding]:
    """Audit Istio/Envoy Service Mesh YAML manifests and SPIFFE socket mounts (MESH-008..020)."""
    findings: list[MeshFinding] = []
    for doc_start, doc in _split_yaml_docs(content):
        kind_m = re.search(r"^\s*kind\s*:\s*([A-Za-z0-9_-]+)", doc, re.MULTILINE)
        kind = kind_m.group(1) if kind_m else ""

        # MESH-008: Insecure SPIRE socket hostPath mount in Pod/Deployment manifests
        if kind in {"Pod", "Deployment", "StatefulSet", "DaemonSet"}:
            m_sock = re.search(r"hostPath\s*:\s*\n(?:\s+#.*\n)*\s*path\s*:\s*['\"]?([^\s'\"]*(?:spire|spiffe)[^\s'\"]*)", doc, re.IGNORECASE)
            if m_sock and "csi.spiffe.io" not in doc:
                ln = doc_start + doc[: m_sock.start()].count("\n")
                findings.append(
                    _make_finding(
                        "MESH-008",
                        file_path,
                        ln,
                        f"Workload mounts SPIRE Workload API socket via hostPath '{m_sock.group(1)}' instead of csi.spiffe.io driver.",
                        evidence=f"hostPath: {m_sock.group(1)}",
                    )
                )

        # MESH-009 & MESH-010: PeerAuthentication
        if kind == "PeerAuthentication":
            m_mtls = re.search(r"mtls\s*:\s*\n(?:\s+#.*\n)*\s*mode\s*:\s*([A-Z_]+)", doc)
            if not m_mtls:
                findings.append(
                    _make_finding("MESH-009", file_path, doc_start, "PeerAuthentication omits spec.mtls.mode (must be STRICT).", evidence="missing mtls.mode")
                )
            elif m_mtls.group(1) != "STRICT":
                ln = doc_start + doc[: m_mtls.start()].count("\n")
                findings.append(
                    _make_finding(
                        "MESH-009",
                        file_path,
                        ln,
                        f"PeerAuthentication sets mtls.mode: {m_mtls.group(1)} instead of STRICT.",
                        evidence=f"mtls.mode: {m_mtls.group(1)}",
                    )
                )
            # MESH-010: portLevelMtls downgrades
            m_pl = re.search(r"portLevelMtls\s*:\s*\n([\s\S]+)", doc)
            if m_pl:
                pl_text = m_pl.group(1)
                for m_bad_port in re.finditer(r"mode\s*:\s*(PERMISSIVE|DISABLE|UNSET)\b", pl_text):
                    ln = doc_start + doc[: m_pl.start() + m_bad_port.start()].count("\n")
                    findings.append(
                        _make_finding(
                            "MESH-010",
                            file_path,
                            ln,
                            f"PeerAuthentication portLevelMtls downgrades port to {m_bad_port.group(1)}.",
                            evidence=f"portLevelMtls mode: {m_bad_port.group(1)}",
                        )
                    )

        # MESH-011, 012, 013: AuthorizationPolicy
        if kind == "AuthorizationPolicy":
            action_m = re.search(r"^\s*action\s*:\s*([A-Z]+)", doc, re.MULTILINE)
            action = action_m.group(1) if action_m else "ALLOW"
            has_rules = bool(re.search(r"^\s*rules\s*:", doc, re.MULTILINE))
            is_empty_spec = bool(re.search(r"^\s*spec\s*:\s*\{\s*\}\s*$", doc, re.MULTILINE)) or not has_rules

            if action == "ALLOW" and not is_empty_spec:
                # MESH-013: Missing selector on ALLOW policy
                if not re.search(r"^\s*selector\s*:", doc, re.MULTILINE):
                    findings.append(
                        _make_finding(
                            "MESH-013",
                            file_path,
                            doc_start,
                            "ALLOW AuthorizationPolicy omits spec.selector, applying permissions across all workloads in namespace.",
                            evidence="missing selector on ALLOW policy",
                        )
                    )

                # MESH-011: Wildcard principals/namespaces or empty rule `{}`
                if re.search(r"^\s*rules\s*:\s*\n\s*-\s*\{\s*\}\s*$", doc, re.MULTILINE):
                    findings.append(
                        _make_finding(
                            "MESH-011",
                            file_path,
                            doc_start,
                            "ALLOW AuthorizationPolicy contains empty rule '- {}', permitting all traffic unconditionally.",
                            evidence="rules: [{}]",
                        )
                    )
                for m_pr in re.finditer(r"""(?:principals|namespaces|requestPrincipals)\s*:\s*(?:\[\s*['"]\*['"]\s*\]|\n\s*-\s*['"]\*['"])""", doc):
                    ln = doc_start + doc[: m_pr.start()].count("\n")
                    findings.append(
                        _make_finding(
                            "MESH-011",
                            file_path,
                            ln,
                            "ALLOW AuthorizationPolicy grants wildcard identity ('*') in principals/namespaces.",
                            evidence=m_pr.group(0).strip().replace("\n", " "),
                        )
                    )
                if has_rules and not re.search(r"^\s*(?:-\s+)?from\s*:", doc, re.MULTILINE):
                    findings.append(
                        _make_finding(
                            "MESH-011",
                            file_path,
                            doc_start,
                            "ALLOW AuthorizationPolicy omits 'from' source identity constraint, allowing any caller.",
                            evidence="missing 'from:' block in ALLOW policy",
                        )
                    )

                # MESH-012: Wildcard methods or paths
                for m_op in re.finditer(r"""(?:methods|paths)\s*:\s*(?:\[\s*['"]/?\*['"]\s*\]|\n\s*-\s*['"]/?\*['"])""", doc):
                    ln = doc_start + doc[: m_op.start()].count("\n")
                    findings.append(
                        _make_finding(
                            "MESH-012",
                            file_path,
                            ln,
                            "ALLOW AuthorizationPolicy permits wildcard HTTP method or path ('*' or '/*').",
                            evidence=m_op.group(0).strip().replace("\n", " "),
                        )
                    )

        # MESH-014 & MESH-015: DestinationRule
        if kind == "DestinationRule":
            m_tls = re.search(r"tls\s*:\s*\n(?:\s+#.*\n)*\s*mode\s*:\s*([A-Z_]+)", doc)
            if m_tls:
                mode = m_tls.group(1)
                ln = doc_start + doc[: m_tls.start()].count("\n")
                if mode in {"DISABLE", "SIMPLE"}:
                    findings.append(
                        _make_finding(
                            "MESH-014",
                            file_path,
                            ln,
                            f"DestinationRule sets trafficPolicy.tls.mode: {mode}; require ISTIO_MUTUAL or MUTUAL.",
                            evidence=f"tls.mode: {mode}",
                        )
                    )
                if mode == "MUTUAL":
                    if not re.search(r"\bcaCertificates\b", doc) or not re.search(r"\bsubjectAltNames\b", doc):
                        findings.append(
                            _make_finding(
                                "MESH-015",
                                file_path,
                                ln,
                                "DestinationRule MUTUAL TLS mode omits caCertificates or subjectAltNames verification.",
                                evidence="MUTUAL without caCertificates/subjectAltNames",
                            )
                        )
            m_skip = re.search(r"^\s*insecureSkipVerify\s*:\s*true\b", doc, re.MULTILINE | re.IGNORECASE)
            if m_skip:
                ln = doc_start + doc[: m_skip.start()].count("\n")
                findings.append(
                    _make_finding(
                        "MESH-015",
                        file_path,
                        ln,
                        "DestinationRule sets insecureSkipVerify: true, disabling upstream TLS certificate validation.",
                        evidence="insecureSkipVerify: true",
                    )
                )

        # MESH-016: MeshConfig / IstioOperator / Sidecar ALLOW_ANY egress
        m_allow_any = re.search(r"outboundTrafficPolicy\s*:\s*\n(?:\s+#.*\n)*\s*mode\s*:\s*ALLOW_ANY\b", doc)
        if m_allow_any:
            ln = doc_start + doc[: m_allow_any.start()].count("\n")
            findings.append(
                _make_finding(
                    "MESH-016",
                    file_path,
                    ln,
                    "Mesh outboundTrafficPolicy.mode is ALLOW_ANY; enforce REGISTRY_ONLY to prevent unauthorized egress.",
                    evidence="outboundTrafficPolicy.mode: ALLOW_ANY",
                )
            )

        # MESH-017: Permissive ServiceEntry
        if kind == "ServiceEntry":
            for m_host in re.finditer(r"""^\s*-\s*['"]?(\*|\*\.[a-z0-9.-]+)['"]?\s*$""", doc, re.MULTILINE | re.IGNORECASE):
                host_val = m_host.group(1)
                if host_val == "*" or host_val.count(".") <= 1:
                    ln = doc_start + doc[: m_host.start()].count("\n")
                    findings.append(
                        _make_finding(
                            "MESH-017",
                            file_path,
                            ln,
                            f"ServiceEntry permits overly broad wildcard external host '{host_val}'.",
                            evidence=f"host: {host_val}",
                        )
                    )
            if re.search(r"location\s*:\s*MESH_EXTERNAL\b", doc) and re.search(r"resolution\s*:\s*NONE\b", doc):
                findings.append(
                    _make_finding(
                        "MESH-017",
                        file_path,
                        doc_start,
                        "ServiceEntry combines MESH_EXTERNAL with resolution: NONE, permitting arbitrary destination IP bypass.",
                        evidence="location: MESH_EXTERNAL + resolution: NONE",
                    )
                )

        # MESH-018: Sidecar egress hosts '*/*'
        if kind == "Sidecar":
            m_star = re.search(r"""['"]?\*/\*['"]?""", doc)
            if m_star:
                ln = doc_start + doc[: m_star.start()].count("\n")
                findings.append(
                    _make_finding(
                        "MESH-018",
                        file_path,
                        ln,
                        "Sidecar egress hosts include '*/*', exposing services across all namespaces for lateral discovery.",
                        evidence="egress.hosts: '*/*'",
                    )
                )

        # MESH-019: RequestAuthentication
        if kind == "RequestAuthentication":
            m_jwks = re.search(r"""jwksUri\s*:\s*['"]?(http://[^\s'"]+)""", doc)
            if m_jwks:
                ln = doc_start + doc[: m_jwks.start()].count("\n")
                findings.append(
                    _make_finding(
                        "MESH-019",
                        file_path,
                        ln,
                        f"RequestAuthentication fetches JWKS over cleartext HTTP ({m_jwks.group(1)}).",
                        evidence=m_jwks.group(0),
                    )
                )
            if not re.search(r"^\s*audiences\s*:", doc, re.MULTILINE):
                findings.append(
                    _make_finding(
                        "MESH-019",
                        file_path,
                        doc_start,
                        "RequestAuthentication omits jwtRules.audiences restriction, allowing cross-service token replay.",
                        evidence="missing audiences",
                    )
                )
            m_fwd = re.search(r"^\s*forwardOriginalToken\s*:\s*true\b", doc, re.MULTILINE | re.IGNORECASE)
            if m_fwd:
                ln = doc_start + doc[: m_fwd.start()].count("\n")
                findings.append(
                    _make_finding(
                        "MESH-019",
                        file_path,
                        ln,
                        "RequestAuthentication enables forwardOriginalToken: true, risking credential leakage to untrusted upstreams.",
                        evidence="forwardOriginalToken: true",
                    )
                )

        # MESH-020: EnvoyFilter
        if kind == "EnvoyFilter":
            if not re.search(r"^\s*workloadSelector\s*:", doc, re.MULTILINE):
                findings.append(
                    _make_finding(
                        "MESH-020",
                        file_path,
                        doc_start,
                        "EnvoyFilter lacks workloadSelector, applying low-level Envoy proxy patches globally.",
                        evidence="missing workloadSelector",
                    )
                )
            if re.search(r"envoy\.filters\.http\.lua|inlineCode\s*:", doc):
                findings.append(
                    _make_finding(
                        "MESH-020",
                        file_path,
                        doc_start,
                        "EnvoyFilter injects inline Lua filter code into data plane; prefer vetted native filters or signed Wasm.",
                        evidence="envoy.filters.http.lua / inlineCode",
                    )
                )

    return findings


def audit_mesh_content(content: str, file_path: str = "<memory>") -> list[MeshFinding]:
    findings: list[MeshFinding] = []
    lower = file_path.lower()
    if (
        lower.endswith((".conf", ".hcl", ".json"))
        or re.search(r"\b(trust_domain|NodeAttestor|WorkloadAttestor|spiffe_id)\b", content)
    ):
        findings.extend(audit_spire_config(content, file_path))
    if (
        lower.endswith((".yaml", ".yml"))
        or re.search(r"^\s*kind\s*:\s*(PeerAuthentication|AuthorizationPolicy|DestinationRule|ServiceEntry|Sidecar|RequestAuthentication|EnvoyFilter|IstioOperator|Pod|Deployment)\b", content, re.MULTILINE)
        or "outboundTrafficPolicy" in content
    ):
        findings.extend(audit_istio_mesh_yaml(content, file_path))
    return findings


def audit_mesh_path(target: str | pathlib.Path) -> list[MeshFinding]:
    p = pathlib.Path(target)
    findings: list[MeshFinding] = []
    supported = {".yaml", ".yml", ".conf", ".hcl", ".json"}
    if p.is_file():
        return audit_mesh_content(p.read_text(encoding="utf-8", errors="replace"), str(p))
    if p.is_dir():
        for child in sorted(p.rglob("*")):
            if child.is_file() and child.suffix.lower() in supported:
                if "__pycache__" in child.parts or ".git" in child.parts:
                    continue
                findings.extend(audit_mesh_content(child.read_text(encoding="utf-8", errors="replace"), str(child)))
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Book150 Zero-Dependency SPIFFE/SPIRE & Service Mesh Auditor (MESH-001..020)")
    parser.add_argument("target", help="File or directory to audit")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")
    parser.add_argument("--fail-on", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"], default="HIGH")
    args = parser.parse_args(argv)

    target = pathlib.Path(args.target)
    if not target.exists():
        print(f"Error: target not found: {target}", file=sys.stderr)
        return 1

    findings = audit_mesh_path(target)
    if args.as_json:
        print(json.dumps({"tool": "spiffe_mesh_auditor", "count": len(findings), "findings": [f.to_dict() for f in findings]}, indent=2))
    else:
        for f in findings:
            print(f"[{f.severity}] {f.rule_id} {f.file_path}:{f.line} — {f.message}")
        print(f"Total SPIFFE/Mesh findings: {len(findings)}")

    threshold = SEVERITY_ORDER[args.fail_on]
    if any(SEVERITY_ORDER.get(f.severity, 0) >= threshold for f in findings):
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
