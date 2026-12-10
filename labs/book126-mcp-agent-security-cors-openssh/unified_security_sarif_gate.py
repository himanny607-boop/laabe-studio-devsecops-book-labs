#!/usr/bin/env python3
"""
Unified MCP + CORS + OpenSSH Cross-Layer Security & SARIF 2.1.0 CI Gate
Companion Reference Implementation for Book126 / LS-58 / LS-59 / LS-60.

Implements cross-layer correlation rules (BIND-001 .. BIND-003), OASIS SARIF 2.1.0
serialization, and deterministic CI exit codes (0=pass, 1=policy violation, 2=usage/input error).
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from cors_origin_auditor import CorsFinding, audit_cors_policy
from mcp_security_auditor import Finding, audit_mcp_manifest
from openssh_zerotrust_auditor import SshFinding, audit_sshd_config


SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_LEVEL = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
}


@dataclass(frozen=True)
class CrossLayerFinding:
    rule_id: str
    severity: str
    domain: str
    target: str
    message: str
    remediation: str
    cwe: str = "CWE-284"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "domain": self.domain,
            "target": self.target,
            "message": self.message,
            "remediation": self.remediation,
            "cwe": self.cwe,
        }


def run_cross_layer_audit(
    mcp_manifest: Optional[Dict[str, Any]] = None,
    mcp_lockfile: Optional[Dict[str, str]] = None,
    cors_policy: Optional[Dict[str, Any]] = None,
    sshd_config_text: Optional[str] = None,
    ssh_certs: Optional[List[Dict[str, Any]]] = None,
) -> List[Any]:
    """Execute MCP, CORS, OpenSSH auditors and correlate cross-layer attack paths (BIND-001..003)."""
    all_findings: List[Any] = []
    mcp_findings: List[Finding] = []
    cors_findings: List[CorsFinding] = []
    ssh_findings: List[SshFinding] = []

    if mcp_manifest is not None:
        mcp_findings = audit_mcp_manifest(mcp_manifest, lockfile=mcp_lockfile)
        all_findings.extend(mcp_findings)

    if cors_policy is not None:
        cors_findings = audit_cors_policy(cors_policy, target_name=str(cors_policy.get("name", "edge-cors")))
        all_findings.extend(cors_findings)

    if sshd_config_text is not None:
        ssh_findings = audit_sshd_config(sshd_config_text, target_name="sshd_config", sample_certs=ssh_certs)
        all_findings.extend(ssh_findings)

    # BIND-001: Browser-reachable MCP HTTP/SSE endpoint combined with CORS Origin reflection or PNA exposure
    if mcp_manifest is not None and cors_policy is not None:
        t_type = str(mcp_manifest.get("transport", {}).get("type", "")).lower()
        cors_rule_ids = {f.rule_id for f in cors_findings}
        if t_type in ("http", "sse", "streamable-http") and cors_rule_ids.intersection({"CORS-001", "CORS-002", "CORS-004", "CORS-016"}):
            all_findings.append(CrossLayerFinding(
                "BIND-001", "CRITICAL", "cross-layer", "mcp+cors",
                "Networked MCP HTTP/SSE server sits behind a permissive CORS policy (Origin reflection/null/PNA), enabling drive-by browser tool hijacking.",
                "Lock CORS to exact first-party HTTPS origins without credentials wildcard and bind MCP SSE endpoints to OAuth 2.1 + Origin validation.",
                "CWE-942",
            ))

    # BIND-002: OpenSSH TCP port forwarding enabled on a host running loopback-unauthenticated MCP bridge
    if mcp_manifest is not None and sshd_config_text is not None:
        t_url = str(mcp_manifest.get("transport", {}).get("url", ""))
        auth_mode = str(mcp_manifest.get("auth", {}).get("mode", "none")).lower()
        ssh_rule_ids = {f.rule_id for f in ssh_findings}
        is_loopback_mcp = any(h in t_url for h in ("127.0.0.1", "localhost", "[::1]"))
        if is_loopback_mcp and auth_mode in ("", "none") and "SSH-012" in ssh_rule_ids:
            all_findings.append(CrossLayerFinding(
                "BIND-002", "CRITICAL", "cross-layer", "mcp+openssh",
                "OpenSSH AllowTcpForwarding/Tunneling allows remote pivots into an unauthenticated loopback MCP bridge.",
                "Disable SSH TCP forwarding ('AllowTcpForwarding no') and enforce authentication even on loopback MCP transports.",
                "CWE-284",
            ))

    # BIND-003: Tool poisoning / Rug-Pull combined with privileged SSH certificate or broad scopes
    mcp_rule_ids = {f.rule_id for f in mcp_findings}
    ssh_rule_ids = {f.rule_id for f in ssh_findings}
    if mcp_rule_ids.intersection({"MCP-002", "MCP-005"}) and (
        "MCP-011" in mcp_rule_ids or "SSH-020" in ssh_rule_ids or "SSH-001" in ssh_rule_ids
    ):
        all_findings.append(CrossLayerFinding(
            "BIND-003", "CRITICAL", "cross-layer", "mcp+ssh-identity",
            "Active MCP tool-poisoning or Rug-Pull drift coincides with autonomous destructive capability or over-privileged SSH identity.",
            "Quarantine drifting MCP tool descriptors immediately, enforce human approval, and constrain SSH principals to ephemeral <= 4h certs.",
            "CWE-269",
        ))

    return all_findings


def findings_to_sarif(findings: List[Any], tool_version: str = "1.0.0") -> Dict[str, Any]:
    """Serialize findings into a strictly compliant OASIS SARIF 2.1.0 document."""
    rules_map: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []

    for f in findings:
        d = f.to_dict()
        rid = d["rule_id"]
        if rid not in rules_map:
            rules_map[rid] = {
                "id": rid,
                "name": rid.replace("-", "_"),
                "shortDescription": {"text": f"[{d['domain'].upper()}] {rid} ({d['cwe']})"},
                "fullDescription": {"text": d["remediation"]},
                "defaultConfiguration": {"level": SARIF_LEVEL.get(d["severity"], "warning")},
                "properties": {
                    "tags": [d["domain"], d["cwe"], f"severity:{d['severity'].lower()}"],
                    "security-severity": (
                        "9.5" if d["severity"] == "CRITICAL" else
                        "8.0" if d["severity"] == "HIGH" else
                        "5.5" if d["severity"] == "MEDIUM" else "2.5"
                    ),
                },
            }
        results.append({
            "ruleId": rid,
            "level": SARIF_LEVEL.get(d["severity"], "warning"),
            "message": {"text": f"{d['message']} Remediation: {d['remediation']}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": d["target"]},
                    "region": {"startLine": 1},
                }
            }],
            "properties": {
                "domain": d["domain"],
                "severity": d["severity"],
                "cwe": d["cwe"],
            },
        })

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Laabe-MCP-CORS-SSH-Gate",
                    "version": tool_version,
                    "informationUri": "https://laabe-studio.pages.dev/tools/",
                    "rules": list(rules_map.values()),
                }
            },
            "results": results,
        }],
    }


def compute_exit_code(findings: List[Any], fail_on: str = "HIGH") -> int:
    """Return 0 if clean at/above fail_on threshold, 1 if violated."""
    ranks = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
    threshold = ranks.get(fail_on.upper(), 3)
    for f in findings:
        if ranks.get(f.severity.upper(), 0) >= threshold:
            return 1
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Unified MCP + CORS + OpenSSH SARIF 2.1.0 CI Gate")
    parser.add_argument("--mcp", type=Path, help="Path to MCP manifest JSON")
    parser.add_argument("--lockfile", type=Path, help="Path to MCP SHA-256 lockfile JSON")
    parser.add_argument("--cors", type=Path, help="Path to CORS policy JSON")
    parser.add_argument("--sshd", type=Path, help="Path to OpenSSH sshd_config")
    parser.add_argument("--certs", type=Path, help="Path to SSH user certificates metadata JSON")
    parser.add_argument("--sarif-out", type=Path, help="Write OASIS SARIF 2.1.0 JSON report to file")
    parser.add_argument("--fail-on", default="HIGH", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"])
    args = parser.parse_args(argv)

    if not any([args.mcp, args.cors, args.sshd]):
        print("Error: supply at least one of --mcp, --cors, or --sshd", file=sys.stderr)
        return 2

    try:
        mcp_data = json.loads(args.mcp.read_text(encoding="utf-8")) if args.mcp else None
        lock_data = json.loads(args.lockfile.read_text(encoding="utf-8")) if args.lockfile else None
        cors_data = json.loads(args.cors.read_text(encoding="utf-8")) if args.cors else None
        sshd_text = args.sshd.read_text(encoding="utf-8") if args.sshd else None
        certs_data = json.loads(args.certs.read_text(encoding="utf-8")) if args.certs else None
    except Exception as exc:
        print(f"Input load error: {exc}", file=sys.stderr)
        return 2

    findings = run_cross_layer_audit(
        mcp_manifest=mcp_data,
        mcp_lockfile=lock_data,
        cors_policy=cors_data,
        sshd_config_text=sshd_text,
        ssh_certs=certs_data,
    )
    sarif = findings_to_sarif(findings)
    if args.sarif_out:
        args.sarif_out.write_text(json.dumps(sarif, indent=2), encoding="utf-8")
    else:
        print(json.dumps(sarif, indent=2))
    return compute_exit_code(findings, fail_on=args.fail_on)


if __name__ == "__main__":
    raise SystemExit(main())
