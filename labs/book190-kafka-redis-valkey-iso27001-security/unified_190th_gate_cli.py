#!/usr/bin/env python3
"""Book190 Unified 190th Edition DevSecOps Policy Gate CLI & Cross-Pillar Correlator.

Unifies:
  - Pillar 1: kafka_security_auditor.py (LS-106 / tool_221, 25 rules KFK-001..KFK-025)
  - Pillar 2: redis_valkey_auditor.py   (LS-107 / tool_222, 25 rules RDV-001..RDV-025)
  - Pillar 3: iso27001_annexa_auditor.py(LS-108 / tool_223, 25 rules ISO-001..ISO-025)
  - Compound Attack Chains: KRI-X01..KRI-X05
  - OASIS SARIF 2.1.0 & PR Markdown Emitter

Pure Python 3.11+ standard library only; zero third-party dependencies.
"""
from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from iso27001_annexa_auditor import (
    ISO27001_RULES,
    audit_iso27001_posture,
    build_hardened_iso27001_baseline,
    build_vulnerable_iso27001_sample,
)
from kafka_security_auditor import (
    KAFKA_RULES,
    audit_kafka_posture,
    build_hardened_kafka_baseline,
    build_vulnerable_kafka_sample,
)
from redis_valkey_auditor import (
    REDIS_VALKEY_RULES,
    audit_redis_valkey_posture,
    build_hardened_redis_valkey_baseline,
    build_vulnerable_redis_valkey_sample,
)

COMPOUND_CHAINS: list[dict[str, Any]] = [
    {
        "chain_id": "KRI-X01",
        "severity": "CRITICAL",
        "title": "Silent Event-Stream Poisoning & Audit Blindness",
        "required_rules": {"KFK-001", "ISO-019"},
        "description": "Plaintext Kafka listener combined with missing ISO A.8.15 immutable WORM audit logging permits undetectable event-stream injection.",
        "remediation": "Enforce SASL_SSL TLS 1.3 on all Kafka listeners and stream authorizer logs to an immutable WORM SIEM sink.",
    },
    {
        "chain_id": "KRI-X02",
        "severity": "CRITICAL",
        "title": "Cache-to-RCE Lateral Pivot",
        "required_rules": {"RDV-001", "RDV-005", "RDV-011"},
        "description": "Active Redis/Valkey default user on a wildcard network bind with dangerous admin commands unblocked creates a direct remote code execution path.",
        "remediation": "Disable default user, bind to private interface with TLS 1.3, and block -@dangerous / CONFIG / MODULE.",
    },
    {
        "chain_id": "KRI-X03",
        "severity": "CRITICAL",
        "title": "East-West Credential & Session Interception",
        "required_rules": {"KFK-005", "RDV-010"},
        "description": "Unencrypted Kafka inter-broker replication paired with unencrypted Redis/Valkey replication exposes session tokens and financial payloads across VPC traffic.",
        "remediation": "Mandate security.inter.broker.protocol=SASL_SSL and tls-replication yes across all east-west links.",
    },
    {
        "chain_id": "KRI-X04",
        "severity": "HIGH",
        "title": "Regulated PII Retention & Data-Residency Breach",
        "required_rules": {"KFK-016", "ISO-017"},
        "description": "Unbounded Kafka PII topic retention combined with absent ISO A.8.10 deletion and A.8.11 masking violates statutory privacy obligations.",
        "remediation": "Enforce <= 7-day PII topic retention with crypto-shredding and automated non-prod masking.",
    },
    {
        "chain_id": "KRI-X05",
        "severity": "CRITICAL",
        "title": "Systemic Governance & Authorization Collapse",
        "required_rules": {"ISO-025", "ISO-023", "KFK-008"},
        "description": "Expired unapproved compliance waivers, disabled SAST/SARIF CI gates, and wildcard Kafka ACLs allow unreviewed privilege escalation straight into production.",
        "remediation": "Revoke expired waivers, enforce blocking SARIF 2.1.0 CI checks, and replace wildcard ACLs with scoped service principals.",
    },
]

SARIF_LEVEL_MAP = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
}


def build_hardened_unified_bundle(reference_date: str = "2026-12-10") -> dict[str, Any]:
    return {
        "kafka": build_hardened_kafka_baseline(),
        "redis_valkey": build_hardened_redis_valkey_baseline(),
        "iso27001": build_hardened_iso27001_baseline(reference_date),
    }


def build_vulnerable_unified_bundle() -> dict[str, Any]:
    return {
        "kafka": build_vulnerable_kafka_sample(),
        "redis_valkey": build_vulnerable_redis_valkey_sample(),
        "iso27001": build_vulnerable_iso27001_sample(),
    }


def correlate_compound_chains(all_findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    triggered_ids = {f["rule_id"] for f in all_findings}
    hits: list[dict[str, Any]] = []
    for chain in COMPOUND_CHAINS:
        if chain["required_rules"].issubset(triggered_ids):
            hits.append(
                {
                    "chain_id": chain["chain_id"],
                    "severity": chain["severity"],
                    "title": chain["title"],
                    "matched_rules": sorted(chain["required_rules"]),
                    "description": chain["description"],
                    "remediation": chain["remediation"],
                }
            )
    return hits


def evaluate_unified_bundle(bundle: dict[str, Any], reference_date: str = "2026-12-10") -> dict[str, Any]:
    k_res = audit_kafka_posture(bundle.get("kafka", {}))
    r_res = audit_redis_valkey_posture(bundle.get("redis_valkey", {}))
    i_res = audit_iso27001_posture(bundle.get("iso27001", {}), reference_date=reference_date)

    all_findings = k_res["findings"] + r_res["findings"] + i_res["findings"]
    chains = correlate_compound_chains(all_findings)

    avg_score = round((k_res["score"] + r_res["score"] + i_res["score"]) / 3.0, 2)
    chain_penalty = len(chains) * 5
    unified_score = max(0, int(round(avg_score - chain_penalty)))

    has_blocking = any(f["severity"] in ("CRITICAL", "HIGH") for f in all_findings) or len(chains) > 0
    gate_status = "FAIL" if has_blocking else "PASS"

    return {
        "edition": "Book190 — 190th Edition Unified DevSecOps Gate (LS-106 / LS-107 / LS-108)",
        "reference_date": reference_date,
        "rules_evaluated": k_res["rules_evaluated"] + r_res["rules_evaluated"] + i_res["rules_evaluated"],
        "total_findings": len(all_findings),
        "compound_chain_count": len(chains),
        "unified_score": unified_score,
        "gate_status": gate_status,
        "exit_code": 2 if gate_status == "FAIL" else 0,
        "pillars": {
            "kafka": k_res,
            "redis_valkey": r_res,
            "iso27001": i_res,
        },
        "compound_chains": chains,
        "all_findings": all_findings,
    }


def emit_sarif_210(report: dict[str, Any]) -> dict[str, Any]:
    """Emit a standards-compliant OASIS SARIF 2.1.0 document from a unified evaluation report."""
    rules_meta = []
    for catalog in (KAFKA_RULES, REDIS_VALKEY_RULES, ISO27001_RULES):
        for rid, meta in sorted(catalog.items()):
            rules_meta.append(
                {
                    "id": rid,
                    "name": rid.replace("-", ""),
                    "shortDescription": {"text": meta["title"]},
                    "properties": {"severity": meta["severity"], "iso27001": meta["iso"]},
                }
            )
    for ch in COMPOUND_CHAINS:
        rules_meta.append(
            {
                "id": ch["chain_id"],
                "name": ch["chain_id"].replace("-", ""),
                "shortDescription": {"text": ch["title"]},
                "properties": {"severity": ch["severity"], "kind": "compound_chain"},
            }
        )

    results = []
    for f in report["all_findings"]:
        results.append(
            {
                "ruleId": f["rule_id"],
                "level": SARIF_LEVEL_MAP.get(f["severity"], "warning"),
                "message": {"text": f"{f['message']} Remediation: {f['remediation']}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.get("artifact", "posture.json")},
                            "region": {"startLine": 1},
                        }
                    }
                ],
                "properties": {"severity": f["severity"], "iso_control": f.get("iso_control", "")},
            }
        )
    for ch in report["compound_chains"]:
        results.append(
            {
                "ruleId": ch["chain_id"],
                "level": SARIF_LEVEL_MAP.get(ch["severity"], "error"),
                "message": {"text": f"[Compound Chain {','.join(ch['matched_rules'])}] {ch['description']} Remediation: {ch['remediation']}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": "unified_posture_bundle.json"},
                            "region": {"startLine": 1},
                        }
                    }
                ],
                "properties": {"severity": ch["severity"], "matched_rules": ch["matched_rules"]},
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "LaabeStudio-Book190-UnifiedGate",
                        "version": "1.9.0",
                        "informationUri": "https://laabestudio.com/book190",
                        "rules": rules_meta,
                    }
                },
                "results": results,
            }
        ],
    }


def render_pr_markdown(report: dict[str, Any]) -> str:
    """Render a concise pull-request Markdown table summarizing gate posture."""
    p = report["pillars"]
    lines = [
        f"## Book190 Unified Security Gate — `{report['gate_status']}` (Score: `{report['unified_score']}/100`)",
        "",
        "| Pillar | SKU Alignment | Rules | Findings | Score |",
        "| :--- | :--- | ---: | ---: | ---: |",
        f"| Apache Kafka | LS-106 / tool_221 | {p['kafka']['rules_evaluated']} | {p['kafka']['finding_count']} | {p['kafka']['score']}/100 |",
        f"| Redis / Valkey | LS-107 / tool_222 | {p['redis_valkey']['rules_evaluated']} | {p['redis_valkey']['finding_count']} | {p['redis_valkey']['score']}/100 |",
        f"| ISO 27001:2022 Annex A | LS-108 / tool_223 | {p['iso27001']['rules_evaluated']} | {p['iso27001']['finding_count']} | {p['iso27001']['score']}/100 |",
        "",
        f"**Compound Attack Chains Triggered:** `{report['compound_chain_count']}`",
    ]
    if report["compound_chains"]:
        lines.append("")
        lines.append("### Triggered Compound Attack Chains")
        for ch in report["compound_chains"]:
            lines.append(f"- **{ch['chain_id']} ({ch['severity']}) — {ch['title']}**: matched `{', '.join(ch['matched_rules'])}`")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Book190 190th Edition Zero-Dependency Kafka/Redis-Valkey/ISO27001 Gate CLI")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--baseline", action="store_true", help="Evaluate built-in hardened 100/100 baseline")
    mode.add_argument("--vulnerable", action="store_true", help="Evaluate built-in 75-rule vulnerable sample")
    mode.add_argument("--bundle", type=str, help="Path to unified posture JSON file")
    parser.add_argument("--format", choices=["json", "sarif", "markdown"], default="json", help="Output format")
    parser.add_argument("--ref-date", default="2026-12-10", help="Deterministic ISO-8601 reference date (YYYY-MM-DD)")
    args = parser.parse_args(argv)

    if args.baseline:
        bundle = build_hardened_unified_bundle(args.ref_date)
    elif args.vulnerable:
        bundle = build_vulnerable_unified_bundle()
    else:
        with open(args.bundle, "r", encoding="utf-8") as fh:
            bundle = json.load(fh)

    report = evaluate_unified_bundle(bundle, reference_date=args.ref_date)
    if args.format == "sarif":
        print(json.dumps(emit_sarif_210(report), indent=2))
    elif args.format == "markdown":
        print(render_pr_markdown(report))
    else:
        print(json.dumps(report, indent=2))
    return int(report["exit_code"])


if __name__ == "__main__":
    raise SystemExit(main())
