#!/usr/bin/env python3
"""
Pillar IV: Unified Three-Pillar PQC Audit Engine, HNDL Kill-Chain Correlator,
CycloneDX 1.6 CBOM Synthesizer & Fail-Closed OASIS SARIF 2.1.0 CI/CD Gate
=============================================================================
Zero-dependency Python 3.11+ production gate accompanying Book217_EN:
"Post-Quantum Cryptography, CBOM & TLS 1.3 Migration Engineering".

Integrates:
  - Pillar I   (`pqc_cbom_inventory_auditor.py`):   15 rules (CBOM-001..CBOM-015)
  - Pillar II  (`tls13_hybrid_pqc_auditor.py`):     15 rules (TLSQ-001..TLSQ-015)
  - Pillar III (`hndl_risk_and_nist_pqc_auditor.py`): 15 rules (HNDL-001..HNDL-015)
  - Pillar IV  (Cross-Plane HNDL Correlator):        6 chains (PQC-KC01..PQC-KC06)
  Total: 51 OASIS SARIF 2.1.0 Rule IDs mapped to 6 enterprise compliance frameworks.

Ecosystem alignment:
  - LS-128 ($129): Post-Quantum Cryptography, CycloneDX CBOM & Hybrid TLS 1.3 Migration Guard Pro
  - LS-115 ($799): 900th Empire 300-Seat Enterprise Complete DevSecOps Master Suite
  - tool_278:      AutoFactory Zero-Dependency Post-Quantum CBOM & Hybrid TLS 1.3 Compliance Gate

Execution contract: PYTHONDONTWRITEBYTECODE=1 python3 -B (PYC_COUNT = 0)
Fail-Closed CLI contract:
  - Exit 0: PASSED (zero findings >= --fail-on AND zero active PQC-KC01..06 kill-chains)
  - Exit 2: BLOCKED (threshold breach, active kill-chain, or invalid/missing --target)
"""

from __future__ import annotations

import argparse
import datetime
import json
import sys
import uuid
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from hndl_risk_and_nist_pqc_auditor import (
    HNDL_RULE_CATALOG,
    audit_hndl_target,
    calculate_mosca_risk,
)
from pqc_cbom_inventory_auditor import (
    CBOM_RULE_CATALOG,
    SEVERITY_ORDER,
    STANDARD_PQC_OIDS,
    AuditFinding,
    audit_cbom_target,
)
from tls13_hybrid_pqc_auditor import (
    TLSQ_RULE_CATALOG,
    audit_tls_target,
)

__version__ = "1.0.0"

SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"

COMPLIANCE_FRAMEWORKS: Tuple[str, ...] = (
    "NIST_FIPS_203_204_205",
    "NSA_CNSA_2_0",
    "CYCLONEDX_1_6_CBOM",
    "NIST_SP_800_52_TLS13",
    "ISO_27001_2022_A8_24",
    "EU_DORA_NIS2_BSI",
)

KILL_CHAIN_CATALOG: Dict[str, Dict[str, Any]] = {
    "PQC-KC01": {
        "title": "Active HNDL Passive Collection Kill-Chain (Long-Lived Secrets + Classical TLS + Vulnerable Inventory)",
        "severity": "CRITICAL",
        "cwe": "CWE-327",
        "frameworks": ["NIST_FIPS_203_204_205", "NSA_CNSA_2_0", "CYCLONEDX_1_6_CBOM", "NIST_SP_800_52_TLS13"],
        "clauses": (
            frozenset({"CBOM-001", "CBOM-002", "CBOM-012"}),
            frozenset({"TLSQ-001", "TLSQ-002"}),
            frozenset({"HNDL-001", "HNDL-002"}),
        ),
        "remediation": "Enable X25519MLKEM768 (0x11EC) on TLS 1.3 edge immediately, annotate HNDL retention tiers in CycloneDX 1.6 CBOM, and prioritize Mosca-breached workloads.",
    },
    "PQC-KC02": {
        "title": "Silent Hybrid TLS Downgrade & Middlebox Stripping Kill-Chain",
        "severity": "CRITICAL",
        "cwe": "CWE-757",
        "frameworks": ["NIST_SP_800_52_TLS13", "NIST_FIPS_203_204_205", "EU_DORA_NIS2_BSI"],
        "clauses": (
            frozenset({"TLSQ-003", "TLSQ-005", "TLSQ-011"}),
            frozenset({"TLSQ-015", "TLSQ-006"}),
            frozenset({"CBOM-008", "HNDL-014"}),
        ),
        "remediation": "Promote standardized X25519MLKEM768 first in server group preference, remove draft Kyber codepoints, enable $ssl_curve telemetry, and enforce HSTS + RFC 8879 compression.",
    },
    "PQC-KC03": {
        "title": "Backend Plaintext / Unverified Upstream & Session Ticket Replay Decryption Chain",
        "severity": "CRITICAL",
        "cwe": "CWE-295",
        "frameworks": ["ISO_27001_2022_A8_24", "NIST_SP_800_52_TLS13", "NSA_CNSA_2_0"],
        "clauses": (
            frozenset({"TLSQ-012", "TLSQ-013", "TLSQ-009"}),
            frozenset({"CBOM-004", "CBOM-010", "CBOM-014"}),
            frozenset({"HNDL-009", "HNDL-013"}),
        ),
        "remediation": "Enforce verified mTLS to upstream backends, rotate STEK keys <=24h, upgrade DEKs to AES-256-GCM wrapped in HSM/KMS, and enable hybrid mesh/VPN transit.",
    },
    "PQC-KC04": {
        "title": "Supply-Chain & Root-of-Trust Quantum Forgery Kill-Chain (Classical PKI + Code Signing + CNSA 2.0 Breach)",
        "severity": "CRITICAL",
        "cwe": "CWE-347",
        "frameworks": ["NSA_CNSA_2_0", "NIST_FIPS_203_204_205", "EU_DORA_NIS2_BSI"],
        "clauses": (
            frozenset({"TLSQ-007", "TLSQ-010"}),
            frozenset({"HNDL-004", "HNDL-005", "HNDL-011"}),
            frozenset({"CBOM-001", "CBOM-009", "HNDL-006"}),
        ),
        "remediation": "Transition software/firmware signing to ML-DSA-87 / SLH-DSA / LMS, shorten leaf cert lifetimes, enable OCSP stapling, and lock CNSA 2.0 PKI milestones.",
    },
    "PQC-KC05": {
        "title": "KMS/HSM Hardware Bottleneck & Broken-Entropy Key-Generation Compromise",
        "severity": "HIGH",
        "cwe": "CWE-338",
        "frameworks": ["NIST_FIPS_203_204_205", "ISO_27001_2022_A8_24", "NSA_CNSA_2_0"],
        "clauses": (
            frozenset({"CBOM-010", "CBOM-014", "CBOM-015"}),
            frozenset({"HNDL-007", "HNDL-008"}),
            frozenset({"HNDL-003", "CBOM-006"}),
        ),
        "remediation": "Upgrade HSM/KMS firmware to FIPS 140-3 Level 3 with validated 256-bit SP 800-90A/B/C DRBG and native ML-KEM-768/1024 support.",
    },
    "PQC-KC06": {
        "title": "Shadow Cryptography Blindness & Unmonitored Admin/Token Lateral Exposure",
        "severity": "HIGH",
        "cwe": "CWE-1059",
        "frameworks": ["CYCLONEDX_1_6_CBOM", "EU_DORA_NIS2_BSI", "ISO_27001_2022_A8_24"],
        "clauses": (
            frozenset({"CBOM-006", "CBOM-007", "CBOM-013"}),
            frozenset({"HNDL-010", "HNDL-012"}),
            frozenset({"HNDL-015", "TLSQ-014"}),
        ),
        "remediation": "Automate CycloneDX 1.6 CBOM generation in CI/CD with complete OID/dependency lineage, upgrade OpenSSL/Go runtimes, and enable SSH mlkem768x25519-sha256.",
    },
}


@dataclass(frozen=True)
class KillChainMatch:
    chain_id: str
    severity: str
    title: str
    matched_rules: Tuple[str, ...]
    cwe: str
    frameworks: Tuple[str, ...]
    remediation: str

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["matched_rules"] = list(self.matched_rules)
        d["frameworks"] = list(self.frameworks)
        return d


def correlate_hndl_kill_chains(findings: Sequence[AuditFinding]) -> List[KillChainMatch]:
    """Evaluate all 6 cross-plane boolean kill-chain correlators (PQC-KC01..PQC-KC06)."""
    present_ids: Set[str] = {f.rule_id for f in findings}
    matches: List[KillChainMatch] = []

    for chain_id in sorted(KILL_CHAIN_CATALOG.keys()):
        spec = KILL_CHAIN_CATALOG[chain_id]
        clauses: Tuple[frozenset[str], ...] = spec["clauses"]
        matched_per_clause: List[str] = []
        all_satisfied = True
        for clause in clauses:
            hit = sorted(present_ids.intersection(clause))
            if not hit:
                all_satisfied = False
                break
            matched_per_clause.extend(hit)
        if all_satisfied:
            matches.append(
                KillChainMatch(
                    chain_id=chain_id,
                    severity=spec["severity"],
                    title=spec["title"],
                    matched_rules=tuple(sorted(set(matched_per_clause))),
                    cwe=spec["cwe"],
                    frameworks=tuple(spec["frameworks"]),
                    remediation=spec["remediation"],
                )
            )
    return matches


def get_all_rule_definitions() -> Dict[str, Dict[str, Any]]:
    """Return unified 51-rule catalog (45 single-plane + 6 cross-plane kill-chains)."""
    merged: Dict[str, Dict[str, Any]] = {}
    merged.update(CBOM_RULE_CATALOG)
    merged.update(TLSQ_RULE_CATALOG)
    merged.update(HNDL_RULE_CATALOG)
    merged.update(KILL_CHAIN_CATALOG)
    return merged


def _sarif_level(severity: str) -> str:
    sev = severity.upper()
    if sev in ("CRITICAL", "HIGH"):
        return "error"
    if sev == "MEDIUM":
        return "warning"
    return "note"


def build_compliance_summary(
    findings: Sequence[AuditFinding],
    kill_chains: Sequence[KillChainMatch],
) -> Dict[str, Dict[str, Any]]:
    """Aggregate findings and kill-chains across all 6 enterprise compliance frameworks."""
    summary: Dict[str, Dict[str, Any]] = {
        fw: {"finding_count": 0, "kill_chain_count": 0, "status": "PASS", "rule_ids": []}
        for fw in COMPLIANCE_FRAMEWORKS
    }
    for f in findings:
        for fw in f.frameworks:
            if fw in summary:
                summary[fw]["finding_count"] += 1
                if f.rule_id not in summary[fw]["rule_ids"]:
                    summary[fw]["rule_ids"].append(f.rule_id)
                summary[fw]["status"] = "FAIL"
    for kc in kill_chains:
        for fw in kc.frameworks:
            if fw in summary:
                summary[fw]["kill_chain_count"] += 1
                if kc.chain_id not in summary[fw]["rule_ids"]:
                    summary[fw]["rule_ids"].append(kc.chain_id)
                summary[fw]["status"] = "FAIL"
    for fw in summary:
        summary[fw]["rule_ids"].sort()
    return summary


def build_sarif_210_report(
    findings: Sequence[AuditFinding],
    kill_chains: Sequence[KillChainMatch],
    target: str,
) -> Dict[str, Any]:
    """Generate a standards-compliant OASIS SARIF 2.1.0 document with all 51 rule definitions."""
    all_rules = get_all_rule_definitions()
    sarif_rules: List[Dict[str, Any]] = []
    for rule_id in sorted(all_rules.keys()):
        spec = all_rules[rule_id]
        sarif_rules.append(
            {
                "id": rule_id,
                "name": rule_id.replace("-", "_"),
                "shortDescription": {"text": spec["title"]},
                "fullDescription": {"text": f"{spec['title']}. Remediation: {spec['remediation']}"},
                "defaultConfiguration": {"level": _sarif_level(spec["severity"])},
                "properties": {
                    "severity": spec["severity"],
                    "cwe": spec["cwe"],
                    "frameworks": list(spec["frameworks"]),
                    "precision": "high",
                    "tags": ["security", "post-quantum-cryptography", "cbom", "tls-1.3", spec["cwe"]],
                },
            }
        )

    sarif_results: List[Dict[str, Any]] = []
    for f in findings:
        sarif_results.append(
            {
                "ruleId": f.rule_id,
                "level": _sarif_level(f.severity),
                "message": {"text": f"[{f.pillar}] {f.message} | Remediation: {f.remediation}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file_path},
                            "region": {"startLine": max(1, int(f.line))},
                        }
                    }
                ],
                "properties": {
                    "severity": f.severity,
                    "pillar": f.pillar,
                    "resource": f.resource,
                    "cwe": f.cwe,
                    "frameworks": list(f.frameworks),
                },
            }
        )

    for kc in kill_chains:
        sarif_results.append(
            {
                "ruleId": kc.chain_id,
                "level": _sarif_level(kc.severity),
                "message": {
                    "text": f"[CROSS-PLANE KILL-CHAIN] {kc.title} | Triggered by: {', '.join(kc.matched_rules)} | Remediation: {kc.remediation}"
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": str(target)},
                            "region": {"startLine": 1},
                        }
                    }
                ],
                "properties": {
                    "severity": kc.severity,
                    "pillar": "PILLAR_IV_KILL_CHAIN",
                    "matchedRules": list(kc.matched_rules),
                    "cwe": kc.cwe,
                    "frameworks": list(kc.frameworks),
                },
            }
        )

    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "LS-128 Post-Quantum CBOM & Hybrid TLS 1.3 Audit Gate (tool_278)",
                        "version": __version__,
                        "informationUri": "https://quantong.example.invalid/ls-128-pqc-cbom-gate",
                        "rules": sarif_rules,
                    }
                },
                "results": sarif_results,
                "properties": {
                    "ecosystem": "LS-128 ($129) | LS-115 ($799) | tool_278",
                    "totalRulesRegistered": len(sarif_rules),
                    "singlePlaneFindings": len(findings),
                    "killChainMatches": len(kill_chains),
                },
            }
        ],
    }


def synthesize_cyclonedx_16_cbom(
    app_name: str,
    algorithms: Sequence[Dict[str, Any]],
    compliance_profile: str = "NIST-FIPS-203-204-205",
) -> Dict[str, Any]:
    """
    Synthesize a schema-valid CycloneDX 1.6 CBOM JSON document with canonical OIDs,
    algorithmProperties, HNDL retention metadata, and complete dependency lineage.
    """
    app_ref = f"pkg:application/{app_name}@1.0.0"
    components: List[Dict[str, Any]] = []
    depends_on: List[str] = []

    for idx, alg in enumerate(algorithms):
        alg_name = str(alg.get("name", f"ML-KEM-768-{idx}"))
        bom_ref = str(alg.get("bomRef") or f"crypto-{alg_name.lower().replace(' ', '-')}-{idx + 1}")
        oid = str(alg.get("oid") or STANDARD_PQC_OIDS.get(alg_name, "2.16.840.1.101.3.4.4.2"))
        primitive = str(alg.get("primitive", "kem"))
        q_level = int(alg.get("nistQuantumSecurityLevel", 3))
        hndl_cls = str(alg.get("hndlClassification", "confidential-long-term"))
        retention = int(alg.get("dataRetentionYears", 10))

        comp: Dict[str, Any] = {
            "type": "cryptographic-asset",
            "bom-ref": bom_ref,
            "name": alg_name,
            "cryptoProperties": {
                "assetType": "algorithm",
                "oid": oid,
                "algorithmProperties": {
                    "primitive": primitive,
                    "parameterSetIdentifier": str(alg.get("parameterSetIdentifier", "768")),
                    "executionEnvironment": str(alg.get("executionEnvironment", "fips-140-3-module")),
                    "implementationPlatform": str(alg.get("implementationPlatform", "x86_64-avx2-constant-time")),
                    "nistQuantumSecurityLevel": q_level,
                },
            },
            "properties": [
                {"name": "hndlClassification", "value": hndl_cls},
                {"name": "dataRetentionYears", "value": str(retention)},
                {"name": "pqcTransitionTarget", "value": str(alg.get("pqcTransitionTarget", alg_name))},
            ],
        }
        components.append(comp)
        depends_on.append(bom_ref)

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "component": {
                "type": "application",
                "bom-ref": app_ref,
                "name": app_name,
                "version": "1.0.0",
            },
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "unified_pqc_cbom_sarif_gate (LS-128 / tool_278)",
                        "version": __version__,
                    }
                ]
            },
        },
        "properties": [{"name": "complianceProfile", "value": compliance_profile}],
        "components": components,
        "dependencies": [{"ref": app_ref, "dependsOn": depends_on}],
    }


def run_unified_audit(target: Path) -> Dict[str, Any]:
    """Execute all three audit pillars and the 6-chain cross-plane HNDL correlator."""
    p1 = audit_cbom_target(target)
    p2 = audit_tls_target(target)
    p3 = audit_hndl_target(target)
    all_findings = p1 + p2 + p3
    kill_chains = correlate_hndl_kill_chains(all_findings)
    compliance = build_compliance_summary(all_findings, kill_chains)

    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in all_findings:
        if f.severity in severity_counts:
            severity_counts[f.severity] += 1

    return {
        "tool": "unified_pqc_cbom_sarif_gate",
        "version": __version__,
        "ecosystem": "LS-128 ($129) | LS-115 ($799) | tool_278",
        "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "target": str(target),
        "pillar_counts": {
            "PILLAR_I_CBOM": len(p1),
            "PILLAR_II_TLS13": len(p2),
            "PILLAR_III_HNDL_NIST": len(p3),
            "PILLAR_IV_KILL_CHAINS": len(kill_chains),
        },
        "severity_counts": severity_counts,
        "finding_count": len(all_findings),
        "kill_chain_count": len(kill_chains),
        "compliance_frameworks": compliance,
        "findings": [f.to_dict() for f in all_findings],
        "kill_chains": [kc.to_dict() for kc in kill_chains],
        "_raw_findings": all_findings,
        "_raw_kill_chains": kill_chains,
    }


def evaluate_gate_decision(
    findings: Sequence[AuditFinding],
    kill_chains: Sequence[KillChainMatch],
    fail_on: str = "HIGH",
    allow_kill_chains: bool = False,
) -> Tuple[str, int]:
    """Fail-closed CI/CD gate decision returning ('PASSED', 0) or ('BLOCKED', 2)."""
    threshold = SEVERITY_ORDER[fail_on.upper()]
    has_sev_breach = any(SEVERITY_ORDER.get(f.severity, 0) >= threshold for f in findings)
    has_kc_breach = bool(kill_chains) and not allow_kill_chains
    if has_sev_breach or has_kc_breach:
        return ("BLOCKED", 2)
    return ("PASSED", 0)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Unified Zero-Dependency Post-Quantum CBOM, Hybrid TLS 1.3 & HNDL SARIF 2.1.0 Gate (LS-128 / LS-115 / tool_278)"
    )
    parser.add_argument("--target", required=True, help="File or directory containing CBOM, TLS, and HNDL artifacts")
    parser.add_argument("--sarif", dest="sarif_out", help="Path to write OASIS SARIF 2.1.0 output")
    parser.add_argument("--json", dest="json_out", help="Path to write structured JSON gate report")
    parser.add_argument("--cbom-out", dest="cbom_out", help="Optional path to emit synthesized baseline CycloneDX 1.6 CBOM JSON")
    parser.add_argument(
        "--fail-on",
        choices=("LOW", "MEDIUM", "HIGH", "CRITICAL"),
        default="HIGH",
        help="Minimum severity blocking the CI/CD gate (default: HIGH)",
    )
    parser.add_argument(
        "--allow-kill-chains",
        action="store_true",
        help="Do not automatically block on active PQC-KC01..PQC-KC06 chains unless severity threshold triggers",
    )
    parser.add_argument("--quiet", action="store_true", help="Suppress stdout JSON summary")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    args = parser.parse_args(argv)
    target = Path(args.target)
    if not target.exists():
        print(f"[BLOCKED] Target path does not exist: {target}", file=sys.stderr)
        return 2

    result = run_unified_audit(target)
    raw_findings: List[AuditFinding] = result.pop("_raw_findings")
    raw_kill_chains: List[KillChainMatch] = result.pop("_raw_kill_chains")

    decision, exit_code = evaluate_gate_decision(
        raw_findings,
        raw_kill_chains,
        fail_on=args.fail_on,
        allow_kill_chains=args.allow_kill_chains,
    )
    result["gate_decision"] = decision
    result["exit_code"] = exit_code

    if args.sarif_out:
        sarif_doc = build_sarif_210_report(raw_findings, raw_kill_chains, str(target))
        Path(args.sarif_out).write_text(json.dumps(sarif_doc, indent=2), encoding="utf-8")

    if args.json_out:
        Path(args.json_out).write_text(json.dumps(result, indent=2), encoding="utf-8")

    if args.cbom_out:
        cbom_doc = synthesize_cyclonedx_16_cbom(
            app_name=target.name or "enterprise-pqc-service",
            algorithms=[
                {
                    "name": "ML-KEM-768",
                    "oid": STANDARD_PQC_OIDS["ML-KEM-768"],
                    "primitive": "kem",
                    "parameterSetIdentifier": "768",
                    "nistQuantumSecurityLevel": 3,
                    "hndlClassification": "high-confidentiality",
                    "dataRetentionYears": 15,
                },
                {
                    "name": "ML-DSA-65",
                    "oid": STANDARD_PQC_OIDS["ML-DSA-65"],
                    "primitive": "signature",
                    "parameterSetIdentifier": "65",
                    "nistQuantumSecurityLevel": 3,
                    "hndlClassification": "root-of-trust",
                    "dataRetentionYears": 10,
                },
            ],
        )
        Path(args.cbom_out).write_text(json.dumps(cbom_doc, indent=2), encoding="utf-8")

    if not args.quiet and not args.json_out:
        print(json.dumps(result, indent=2))

    return exit_code


if __name__ == "__main__":
    sys.exit(main())
