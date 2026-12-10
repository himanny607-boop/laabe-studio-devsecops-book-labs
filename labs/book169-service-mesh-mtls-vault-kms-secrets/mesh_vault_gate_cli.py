#!/usr/bin/env python3
"""Unified Service Mesh mTLS + Vault/KMS Static Audit & OASIS SARIF 2.1.0 CI/CD Gate.

Zero-dependency Python 3.11+ CLI combining:
  - 20 Service Mesh mTLS / SPIFFE / Cert-Manager rules (SMMTLS-001..020)
  - 20 HashiCorp Vault / Multi-Cloud KMS / ESO rules (VKMS-001..020)
  - 5 Cross-Layer Attack Chain Correlation rules (SMVK-X01..X05)
Total: 45 deterministic rules with OASIS SARIF 2.1.0 & Markdown reporting.

Part of Book169_EN: Service Mesh mTLS & Vault/KMS Secrets Architecture.
Ecosystem alignment: LS-91, LS-92, tool_181, and tool_182.
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys
from typing import Iterable, Sequence

from service_mesh_mtls_auditor import (
    AuditFinding,
    AuditRule,
    MESH_RULES,
    SEVERITY_ORDER,
    SEVERITY_TO_SARIF_LEVEL,
    SEVERITY_TO_SCORE,
    audit_mesh_content,
    audit_mesh_file,
    sort_findings,
)
from vault_kms_secrets_auditor import (
    VAULT_KMS_RULES,
    audit_vault_kms_content,
    audit_vault_kms_file,
)

TOOL_NAME = "ServiceMeshVaultGateCLI"
TOOL_VERSION = "1.0.0"
TOOL_URI = "https://github.com/book169-en/service-mesh-mtls-vault-kms-gate"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

SUPPORTED_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".yaml",
        ".yml",
        ".hcl",
        ".tf",
        ".tfvars",
        ".json",
        ".conf",
        ".toml",
        ".cfg",
        ".ini",
        ".env",
    }
)

IGNORED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        "__pycache__",
        ".venv",
        "venv",
        "node_modules",
        ".terraform",
    }
)

CROSS_LAYER_RULES: dict[str, AuditRule] = {
    "SMVK-X01": AuditRule(
        rule_id="SMVK-X01",
        title="Cross-Layer Chain: Unauthenticated Mesh Lateral Movement to Permissive Vault Auth",
        severity="CRITICAL",
        category="cross-layer-chain",
        description=(
            "Mesh mTLS bypass or downgrade co-occurs with permissive Vault workload auth "
            "(wildcard K8s auth, weak AppRole, unpinned JWT, or static SecretStore token), "
            "allowing lateral movement directly into dynamic secret issuance."
        ),
        remediation="Enforce PeerAuthentication STRICT across all namespaces and pin Vault auth bindings.",
        references=("LS-91", "LS-92", "tool_181", "tool_182"),
    ),
    "SMVK-X02": AuditRule(
        rule_id="SMVK-X02",
        title="Cross-Layer Chain: Unrestricted Mesh Egress Coupled with Plaintext Secret Exposure",
        severity="CRITICAL",
        category="cross-layer-chain",
        description=(
            "Unbounded mesh outbound policy (ALLOW_ANY / wildcard ServiceEntry) co-occurs "
            "with hardcoded credentials, plaintext ExternalSecrets, or unencrypted etcd secrets, "
            "creating a direct data exfiltration path."
        ),
        remediation="Enforce REGISTRY_ONLY with Egress Gateway origination and eliminate static/plaintext secrets.",
        references=("LS-91", "LS-92"),
    ),
    "SMVK-X03": AuditRule(
        rule_id="SMVK-X03",
        title="Cross-Layer Chain: Compromised Cryptographic Root-of-Trust (PKI + Cloud KMS)",
        severity="CRITICAL",
        category="cross-layer-chain",
        description=(
            "Weak mesh PKI or SPIFFE trust configuration co-occurs with weak KMS or Vault "
            "Transit key governance (wildcard KMS principal, exportable Transit keys, or no rotation)."
        ),
        remediation="Harden SPIRE/Cert-Manager PKI and enforce HSM-backed KMS with strict key policies.",
        references=("LS-91", "LS-92"),
    ),
    "SMVK-X04": AuditRule(
        rule_id="SMVK-X04",
        title="Cross-Layer Chain: Wildcard Mesh L7 Authz to Vault Root/Sudo Privilege Escalation",
        severity="CRITICAL",
        category="cross-layer-chain",
        description=(
            "Wildcard Istio AuthorizationPolicy co-occurs with Vault wildcard path, sudo "
            "capability, or root policy/token exposure, collapsing defense-in-depth."
        ),
        remediation="Deploy default-deny AuthorizationPolicy and eliminate wildcard/sudo/root Vault policies.",
        references=("LS-91", "LS-92"),
    ),
    "SMVK-X05": AuditRule(
        rule_id="SMVK-X05",
        title="Cross-Layer Chain: Downgraded Transport Cryptography & Unprotected Secret Transit",
        severity="HIGH",
        category="cross-layer-chain",
        description=(
            "Weak proxy/gateway TLS or verification bypass co-occurs with Vault TLS disabled, "
            "excessive lease TTLs, or hardcoded KMS auto-unseal credentials."
        ),
        remediation="Mandate TLS 1.3 AEAD end-to-end across gateways, proxies, and Vault listeners.",
        references=("LS-91", "LS-92"),
    ),
}

CROSS_LAYER_SPEC: dict[str, tuple[frozenset[str], frozenset[str]]] = {
    "SMVK-X01": (
        frozenset({"SMMTLS-001", "SMMTLS-002", "SMMTLS-015", "SMMTLS-016", "SMMTLS-020"}),
        frozenset({"VKMS-004", "VKMS-005", "VKMS-006", "VKMS-017"}),
    ),
    "SMVK-X02": (
        frozenset({"SMMTLS-011", "SMMTLS-012"}),
        frozenset({"VKMS-018", "VKMS-019", "VKMS-020"}),
    ),
    "SMVK-X03": (
        frozenset({"SMMTLS-008", "SMMTLS-009", "SMMTLS-010", "SMMTLS-017", "SMMTLS-018", "SMMTLS-019"}),
        frozenset({"VKMS-008", "VKMS-011", "VKMS-012", "VKMS-014", "VKMS-015"}),
    ),
    "SMVK-X04": (
        frozenset({"SMMTLS-004", "SMMTLS-005"}),
        frozenset({"VKMS-001", "VKMS-002", "VKMS-003"}),
    ),
    "SMVK-X05": (
        frozenset({"SMMTLS-003", "SMMTLS-006", "SMMTLS-007", "SMMTLS-013", "SMMTLS-014"}),
        frozenset({"VKMS-007", "VKMS-009", "VKMS-010", "VKMS-013", "VKMS-016"}),
    ),
}

ALL_RULES: dict[str, AuditRule] = {
    **MESH_RULES,
    **VAULT_KMS_RULES,
    **CROSS_LAYER_RULES,
}


def correlate_cross_layer_findings(findings: Sequence[AuditFinding]) -> list[AuditFinding]:
    """Derive deterministic cross-layer attack chain findings (SMVK-X01..X05)."""
    by_rule: dict[str, list[AuditFinding]] = {}
    for f in findings:
        by_rule.setdefault(f.rule_id, []).append(f)

    correlated: list[AuditFinding] = []
    for chain_id, (mesh_triggers, vault_triggers) in CROSS_LAYER_SPEC.items():
        matched_mesh = sorted(r for r in mesh_triggers if r in by_rule)
        matched_vault = sorted(r for r in vault_triggers if r in by_rule)
        if matched_mesh and matched_vault:
            rule = CROSS_LAYER_RULES[chain_id]
            anchor = by_rule[matched_mesh[0]][0]
            mesh_str = ", ".join(matched_mesh)
            vault_str = ", ".join(matched_vault)
            correlated.append(
                AuditFinding(
                    rule_id=rule.rule_id,
                    title=rule.title,
                    severity=rule.severity,
                    category=rule.category,
                    file_path=anchor.file_path,
                    line=anchor.line,
                    message=(
                        f"Cross-layer attack chain triggered: Mesh [{mesh_str}] "
                        f"combined with Vault/KMS [{vault_str}]."
                    ),
                    evidence=f"mesh=({mesh_str}) + vault_kms=({vault_str})",
                    remediation=rule.remediation,
                )
            )
    return sort_findings(correlated)


def discover_audit_files(targets: Sequence[Path]) -> list[Path]:
    """Recursively collect supported IaC and configuration files."""
    discovered: list[Path] = []
    seen: set[Path] = set()
    for target in targets:
        if target.is_file():
            resolved = target.resolve()
            if resolved not in seen:
                seen.add(resolved)
                discovered.append(target)
        elif target.is_dir():
            for p in sorted(target.rglob("*")):
                if any(part in IGNORED_DIRS for part in p.parts):
                    continue
                if p.is_file() and (
                    p.suffix.lower() in SUPPORTED_EXTENSIONS
                    or p.name.lower() in {"vault.hcl", "server.conf", "agent.conf"}
                ):
                    resolved = p.resolve()
                    if resolved not in seen:
                        seen.add(resolved)
                        discovered.append(p)
    return discovered


def audit_bundle_texts(named_contents: Iterable[tuple[str, str]]) -> list[AuditFinding]:
    """Run all 45 rules (20 mesh + 20 vault/kms + 5 cross-layer) on in-memory text pairs."""
    base_findings: list[AuditFinding] = []
    for name, text in named_contents:
        base_findings.extend(audit_mesh_content(text, file_path=name))
        base_findings.extend(audit_vault_kms_content(text, file_path=name))
    chains = correlate_cross_layer_findings(base_findings)
    return sort_findings([*base_findings, *chains])


def audit_targets(
    targets: Sequence[Path],
    *,
    enable_mesh: bool = True,
    enable_vault: bool = True,
    enable_correlate: bool = True,
) -> tuple[list[Path], list[AuditFinding]]:
    """Run deterministic audit across files/directories."""
    files = discover_audit_files(targets)
    base_findings: list[AuditFinding] = []
    for fpath in files:
        if enable_mesh:
            base_findings.extend(audit_mesh_file(fpath))
        if enable_vault:
            base_findings.extend(audit_vault_kms_file(fpath))
    chains = correlate_cross_layer_findings(base_findings) if (enable_correlate and enable_mesh and enable_vault) else []
    return files, sort_findings([*base_findings, *chains])


def _fingerprint(finding: AuditFinding) -> str:
    payload = f"{finding.rule_id}|{finding.file_path}|{finding.line}|{finding.evidence}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:32]


def build_sarif_report(findings: Sequence[AuditFinding]) -> dict[str, object]:
    """Construct a standards-compliant OASIS SARIF 2.1.0 document."""
    rule_ids_present = sorted({f.rule_id for f in findings})
    driver_rules: list[dict[str, object]] = []
    for rid in rule_ids_present:
        rule = ALL_RULES[rid]
        driver_rules.append(
            {
                "id": rule.rule_id,
                "name": rule.rule_id.replace("-", "_"),
                "shortDescription": {"text": rule.title},
                "fullDescription": {"text": rule.description},
                "help": {
                    "text": f"{rule.description} Remediation: {rule.remediation}",
                    "markdown": f"**{rule.title}**\n\n{rule.description}\n\n**Remediation:** {rule.remediation}",
                },
                "defaultConfiguration": {
                    "level": SEVERITY_TO_SARIF_LEVEL.get(rule.severity, "warning")
                },
                "properties": {
                    "category": rule.category,
                    "severity": rule.severity,
                    "security-severity": SEVERITY_TO_SCORE.get(rule.severity, "5.0"),
                    "tags": ["security", "service-mesh", "vault-kms", rule.category, *rule.references],
                },
            }
        )

    sarif_results: list[dict[str, object]] = []
    for f in findings:
        sarif_results.append(
            {
                "ruleId": f.rule_id,
                "level": SEVERITY_TO_SARIF_LEVEL.get(f.severity, "warning"),
                "message": {"text": f"{f.message} Remediation: {f.remediation}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file_path.replace("\\", "/")},
                            "region": {"startLine": max(1, f.line)},
                        }
                    }
                ],
                "partialFingerprints": {"primaryLocationLineHash": _fingerprint(f)},
                "properties": {
                    "severity": f.severity,
                    "category": f.category,
                    "evidence": f.evidence,
                },
            }
        )

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "informationUri": TOOL_URI,
                        "rules": driver_rules,
                    }
                },
                "results": sarif_results,
            }
        ],
    }


def build_markdown_report(findings: Sequence[AuditFinding], files_scanned: int = 0) -> str:
    """Render an executive Markdown security audit report."""
    counts = Counter(f.severity for f in findings)
    chains = [f for f in findings if f.rule_id.startswith("SMVK-")]
    lines: list[str] = [
        "# Service Mesh mTLS & Vault/KMS Security Audit Report",
        "",
        f"- **Files Scanned**: {files_scanned}",
        f"- **Total Findings**: {len(findings)}",
        f"- **Cross-Layer Chains**: {len(chains)}",
        "",
        "## Severity Breakdown",
        "",
        "| Severity | Count |",
        "| --- | ---: |",
        f"| CRITICAL | {counts.get('CRITICAL', 0)} |",
        f"| HIGH | {counts.get('HIGH', 0)} |",
        f"| MEDIUM | {counts.get('MEDIUM', 0)} |",
        f"| LOW | {counts.get('LOW', 0)} |",
        "",
    ]

    if chains:
        lines.extend(["## Cross-Layer Attack Chains", ""])
        for ch in chains:
            lines.append(f"- **{ch.rule_id} ({ch.severity})**: {ch.message}")
        lines.append("")

    if findings:
        lines.extend(
            [
                "## Detailed Findings",
                "",
                "| Rule ID | Severity | Location | Message | Remediation |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for f in findings:
            loc = f"`{f.file_path}:{f.line}`"
            msg = f.message.replace("|", "\\|")
            rem = f.remediation.replace("|", "\\|")
            lines.append(f"| `{f.rule_id}` | **{f.severity}** | {loc} | {msg} | {rem} |")
    else:
        lines.append("All 45 Service Mesh mTLS and Vault/KMS security controls passed with zero findings.")

    return "\n".join(lines) + "\n"


def should_fail_gate(findings: Sequence[AuditFinding], fail_on: str) -> bool:
    """Evaluate strict CI/CD release gate threshold."""
    norm = fail_on.upper()
    if norm == "NONE":
        return False
    threshold = SEVERITY_ORDER.get(norm, 3)
    return any(SEVERITY_ORDER.get(f.severity, 0) >= threshold for f in findings)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mesh_vault_gate_cli.py",
        description="Zero-dependency 45-rule Service Mesh mTLS & Vault/KMS Static Audit CLI.",
    )
    parser.add_argument(
        "targets",
        nargs="*",
        help="Files or directories to scan recursively.",
    )
    parser.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low", "none"],
        default="high",
        help="Minimum severity that causes exit code 1 (default: high).",
    )
    parser.add_argument(
        "--format",
        choices=["summary", "json", "sarif", "markdown"],
        default="summary",
        help="Primary stdout output format (default: summary).",
    )
    parser.add_argument("--sarif-out", type=Path, default=None, help="Write OASIS SARIF 2.1.0 JSON to file.")
    parser.add_argument("--md-out", type=Path, default=None, help="Write Markdown report to file.")
    parser.add_argument("--json-out", type=Path, default=None, help="Write JSON findings list to file.")
    parser.add_argument("--no-mesh", action="store_true", help="Disable SMMTLS-001..020 rules.")
    parser.add_argument("--no-vault", action="store_true", help="Disable VKMS-001..020 rules.")
    parser.add_argument("--no-correlate", action="store_true", help="Disable SMVK-X01..X05 cross-layer chains.")
    parser.add_argument("--list-rules", action="store_true", help="Print all 45 registered rules and exit 0.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.list_rules:
        for rid in sorted(ALL_RULES):
            r = ALL_RULES[rid]
            print(f"{r.rule_id} [{r.severity}] ({r.category}): {r.title}")
        return 0

    if not args.targets:
        print("Error: at least one target file or directory is required.", file=sys.stderr)
        return 2

    target_paths = [Path(t) for t in args.targets]
    missing = [str(p) for p in target_paths if not p.exists()]
    if missing:
        print(f"Error: target path(s) not found: {', '.join(missing)}", file=sys.stderr)
        return 2

    files, findings = audit_targets(
        target_paths,
        enable_mesh=not args.no_mesh,
        enable_vault=not args.no_vault,
        enable_correlate=not args.no_correlate,
    )

    sarif_doc = build_sarif_report(findings)
    md_doc = build_markdown_report(findings, files_scanned=len(files))

    if args.sarif_out:
        args.sarif_out.parent.mkdir(parents=True, exist_ok=True)
        args.sarif_out.write_text(json.dumps(sarif_doc, indent=2) + "\n", encoding="utf-8")
    if args.md_out:
        args.md_out.parent.mkdir(parents=True, exist_ok=True)
        args.md_out.write_text(md_doc, encoding="utf-8")
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(
            json.dumps([f.to_dict() for f in findings], indent=2) + "\n",
            encoding="utf-8",
        )

    if args.format == "sarif":
        print(json.dumps(sarif_doc, indent=2))
    elif args.format == "json":
        print(json.dumps([f.to_dict() for f in findings], indent=2))
    elif args.format == "markdown":
        print(md_doc, end="")
    else:
        counts = Counter(f.severity for f in findings)
        print(
            f"Scanned {len(files)} file(s) | Findings: {len(findings)} "
            f"(CRITICAL={counts['CRITICAL']}, HIGH={counts['HIGH']}, "
            f"MEDIUM={counts['MEDIUM']}, LOW={counts['LOW']})"
        )
        for f in findings:
            print(f"[{f.severity}] {f.rule_id} {f.file_path}:{f.line} - {f.message}")

    return 1 if should_fail_gate(findings, args.fail_on) else 0


if __name__ == "__main__":
    raise SystemExit(main())
