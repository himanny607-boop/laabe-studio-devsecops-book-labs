#!/usr/bin/env python3
"""
Pillar IV: Unified Payment-to-BaaS Cross-Plane Kill-Chain Correlator & SARIF 2.1.0 Gate
=======================================================================================
Combines:
  - Pillar I:   stripe_pci_webhook_auditor.py     (STR-001..STR-015 | LS-133 / tool_293)
  - Pillar II:  supabase_rls_postgres_auditor.py  (SUP-001..SUP-015 | LS-135 / tool_295)
  - Pillar III: firebase_rules_baas_auditor.py    (FBX-001..FBX-015 | LS-135 / tool_295)
  - Pillar IV:  6 Cross-Plane Kill-Chain Rules    (PAY-KC01..PAY-KC06 | LS-130 ($999))

Total Deterministic Rule Inventory: 51 OASIS SARIF 2.1.0 Rule IDs.

Fail-Closed CI/CD Merge Gate Contract:
  - Exit 0 (PASSED): Zero findings >= --fail-on AND zero active PAY-KC01..06 kill-chains
  - Exit 2 (BLOCKED): Any finding >= --fail-on, OR any active kill-chain (unless
    --allow-kill-chains is explicitly set), OR missing/invalid target path.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from firebase_rules_baas_auditor import FIREBASE_RULES, audit_firebase_target
from stripe_pci_webhook_auditor import (
    SEVERITY_ORDER,
    STRIPE_RULES,
    Finding,
    RuleSpec,
    audit_stripe_target,
)
from supabase_rls_postgres_auditor import SUPABASE_RULES, audit_supabase_target

# ---------------------------------------------------------------------------
# Cross-Plane Kill-Chain Catalog (PAY-KC01 .. PAY-KC06)
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class KillChainSpec:
    """Boolean cross-plane correlation rule linking payment and BaaS flaws."""

    chain_id: str
    severity: str
    title: str
    description: str
    remediation: str
    clauses: Tuple[Set[str], ...]
    cwe: str
    compliance: Dict[str, str]
    product: str


KILL_CHAIN_SPECS: Dict[str, KillChainSpec] = {
    "PAY-KC01": KillChainSpec(
        chain_id="PAY-KC01",
        severity="CRITICAL",
        title="Forged or Replayed Stripe Webhook to Supabase Entitlement Escalation & Cross-Tenant Takeover",
        description=(
            "A Stripe webhook authentication or replay/idempotency defect (STR-001/002/003/004) "
            "combines with broken Supabase PostgreSQL RLS isolation or mutable user_metadata "
            "authorization (SUP-001/003/004/008), enabling attackers to forge subscription "
            "upgrades and pivot laterally across multi-tenant database rows."
        ),
        remediation=(
            "Enforce raw-body constant-time Stripe-Signature HMAC-SHA256 verification with "
            "<= 300s tolerance and transactional event.id deduplication; enable & force RLS "
            "on every public table and authorize strictly via server-signed app_metadata."
        ),
        clauses=(
            {"STR-001", "STR-002", "STR-003", "STR-004"},
            {"SUP-001", "SUP-003", "SUP-004", "SUP-008"},
        ),
        cwe="CWE-269",
        compliance={
            "PCI-DSS-4.0": "Req 6.2.4 / Req 7.2.1",
            "OWASP-API": "API1:2023 / API2:2023 / API6:2023",
            "SOC2": "CC6.1 / CC6.6 / PI1.4",
            "GDPR": "Art. 25 / Art. 32",
        },
        product="LS-133 + LS-135 / LS-130 ($999)",
    ),
    "PAY-KC02": KillChainSpec(
        chain_id="PAY-KC02",
        severity="CRITICAL",
        title="Client-Controlled Payment Tampering & Unpaid Checkout Fulfillment to Firebase Privilege Escalation",
        description=(
            "Client-side Stripe price tampering, unpaid async checkout fulfillment, or missing "
            "refund revocation (STR-006/010/014) chains with Firebase missing field immutability, "
            "broken multi-tenant auth rules, or unverified custom-claim mutations "
            "(FBX-002/004/012), enabling zero-cost enterprise tier takeover."
        ),
        remediation=(
            "Resolve all Stripe prices from a server-side catalog, require payment_status == 'paid', "
            "enforce Firestore affectedKeys() field allowlists, and verify admin ID tokens before "
            "calling setCustomUserClaims()."
        ),
        clauses=(
            {"STR-006", "STR-010", "STR-014"},
            {"FBX-002", "FBX-004", "FBX-012"},
        ),
        cwe="CWE-840",
        compliance={
            "PCI-DSS-4.0": "Req 6.2.4 / Req 7.2.2",
            "OWASP-API": "API3:2023 / API5:2023 / API6:2023",
            "SOC2": "CC6.1 / PI1.4",
            "GDPR": "Art. 32",
        },
        product="LS-133 + LS-135 / LS-130 ($999)",
    ),
    "PAY-KC03": KillChainSpec(
        chain_id="PAY-KC03",
        severity="CRITICAL",
        title="PCI-DSS 4.0 Payment Key/Card Exposure & Client Skimming to Full BaaS Service-Role/Admin Takeover",
        description=(
            "Hardcoded Stripe live secrets, plaintext PAN/CVV handling, or missing PCI-DSS 4.0 "
            "Req 6.4.3/11.6.1 script integrity (STR-005/008/009) coincides with leaked Supabase "
            "service_role keys or Firebase Admin SDK private keys (SUP-007/FBX-008), exposing "
            "both payment processing and the entire multi-tenant BaaS backend to total takeover."
        ),
        remediation=(
            "Rotate all leaked Stripe, Supabase service_role, and Firebase Admin credentials "
            "immediately; move secrets to KMS/secrets managers; enforce SAQ-A tokenization, "
            "strict CSP, and SRI hashes on checkout pages."
        ),
        clauses=(
            {"STR-005", "STR-008", "STR-009"},
            {"SUP-007", "FBX-008"},
        ),
        cwe="CWE-798",
        compliance={
            "PCI-DSS-4.0": "Req 3.3.1 / Req 3.5.1 / Req 6.4.3 / Req 11.6.1",
            "OWASP-API": "API2:2023 / API8:2023",
            "SOC2": "CC6.1 / CC6.7",
            "GDPR": "Art. 32",
        },
        product="LS-133 + LS-135 / LS-130 ($999)",
    ),
    "PAY-KC04": KillChainSpec(
        chain_id="PAY-KC04",
        severity="CRITICAL",
        title="Supabase RLS Bypass (security_invoker View / SECURITY DEFINER / anon Write) to Multi-Tenant Billing Exfiltration",
        description=(
            "A PostgreSQL privilege bypass—disabled RLS, unpinned SECURITY DEFINER search_path, "
            "anon write grants, or default security-definer public views (SUP-001/005/006/010)—"
            "chains with public invoice/PII storage buckets, leaked service_role keys, or raw "
            "card/billing data exposure (SUP-009/SUP-007/STR-008) for mass multi-tenant exfiltration."
        ),
        remediation=(
            "Recreate all public views WITH (security_invoker = true), pin SET search_path = '' "
            "on SECURITY DEFINER functions, revoke anon privileges, make sensitive Storage buckets "
            "private with foldername tenant checks, and eliminate raw card logging."
        ),
        clauses=(
            {"SUP-001", "SUP-005", "SUP-006", "SUP-010"},
            {"SUP-009", "SUP-007", "STR-008"},
        ),
        cwe="CWE-284",
        compliance={
            "PCI-DSS-4.0": "Req 3.5.1 / Req 7.2.1 / Req 7.2.2",
            "OWASP-API": "API1:2023 / API5:2023",
            "SOC2": "CC6.1 / CC6.3",
            "GDPR": "Art. 25 / Art. 32",
        },
        product="LS-135 + LS-133 / LS-130 ($999)",
    ),
    "PAY-KC05": KillChainSpec(
        chain_id="PAY-KC05",
        severity="CRITICAL",
        title="Firebase Wildcard/Unscoped list Rules & Missing App Check to Mass Tenant Dump & Stored XSS",
        description=(
            "Permissive Firestore/RTDB open rules, unscoped list queries, or recursive wildcard "
            "shadowing (FBX-001/003/010/011) combine with unvalidated Cloud Storage uploads "
            "or disabled App Check on callable Cloud Functions (FBX-006/009), allowing automated "
            "bot scraping of every tenant and Stored XSS payloads served from project storage."
        ),
        remediation=(
            "Lock recursive wildcards to `if false;`, split get/list with tenant resource filters "
            "and query limits, validate Storage size and MIME allowlists, and enable "
            "`enforceAppCheck: true` across callable Cloud Functions."
        ),
        clauses=(
            {"FBX-001", "FBX-003", "FBX-010", "FBX-011"},
            {"FBX-006", "FBX-009"},
        ),
        cwe="CWE-200",
        compliance={
            "PCI-DSS-4.0": "Req 6.2.4 / Req 7.2.1",
            "OWASP-API": "API1:2023 / API4:2023 / API6:2023",
            "SOC2": "CC6.1 / CC6.6",
            "GDPR": "Art. 25 / Art. 32",
        },
        product="LS-135 / LS-130 ($999)",
    ),
    "PAY-KC06": KillChainSpec(
        chain_id="PAY-KC06",
        severity="HIGH",
        title="Payment-to-BaaS Identity & Subscription Desynchronization (No Revocation + Weak Auth/JWT Boundary)",
        description=(
            "Missing Stripe event allowlists, unrevoked disputes/cancellations, or open checkout "
            "redirects (STR-011/014/015) combine with mutable Supabase claims, Edge Function "
            "verify_jwt=false, missing Firebase email_verified, or unauthenticated custom-claim "
            "endpoints (SUP-004/013/FBX-005/012), leaving canceled or fraudulent accounts permanently privileged."
        ),
        remediation=(
            "Bind Stripe dispute/refund/cancellation webhooks directly to server-side revocation "
            "of Supabase app_metadata and Firebase custom claims (with refresh-token revocation), "
            "enforce verify_jwt=true on Edge Functions, and require email_verified == true."
        ),
        clauses=(
            {"STR-011", "STR-014", "STR-015"},
            {"SUP-004", "SUP-013", "FBX-005", "FBX-012"},
        ),
        cwe="CWE-613",
        compliance={
            "PCI-DSS-4.0": "Req 6.2.4 / Req 8.2",
            "OWASP-API": "API2:2023 / API5:2023 / API6:2023",
            "SOC2": "CC6.1 / CC6.2",
            "GDPR": "Art. 32",
        },
        product="LS-133 + LS-135 / LS-130 ($999)",
    ),
}


@dataclasses.dataclass
class KillChainMatch:
    """Activated cross-plane kill-chain with concrete contributing findings."""

    chain_id: str
    severity: str
    title: str
    description: str
    remediation: str
    matched_rule_ids: List[str]
    affected_files: List[str]
    cwe: str
    compliance: Dict[str, str]
    product: str

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


def get_all_rule_specs() -> Dict[str, RuleSpec]:
    """Return the unified 51-rule catalog (45 single-plane + 6 cross-plane kill-chains)."""
    merged: Dict[str, RuleSpec] = {}
    merged.update(STRIPE_RULES)
    merged.update(SUPABASE_RULES)
    merged.update(FIREBASE_RULES)
    for kc in KILL_CHAIN_SPECS.values():
        merged[kc.chain_id] = RuleSpec(
            rule_id=kc.chain_id,
            pillar="killchain",
            severity=kc.severity,
            title=kc.title,
            description=kc.description,
            remediation=kc.remediation,
            cwe=kc.cwe,
            compliance=kc.compliance,
            product=kc.product,
        )
    return merged


# ---------------------------------------------------------------------------
# Correlation Engine
# ---------------------------------------------------------------------------


def correlate_kill_chains(findings: Sequence[Finding]) -> List[KillChainMatch]:
    """Evaluate all 6 boolean cross-plane kill-chain correlators (PAY-KC01..PAY-KC06)."""
    present_rules: Set[str] = {f.rule_id for f in findings}
    matches: List[KillChainMatch] = []

    for chain_id, spec in KILL_CHAIN_SPECS.items():
        if all(bool(present_rules.intersection(clause)) for clause in spec.clauses):
            union_rules = set().union(*spec.clauses)
            matched_ids = sorted(present_rules.intersection(union_rules))
            affected_files = sorted({f.file_path for f in findings if f.rule_id in union_rules})
            matches.append(
                KillChainMatch(
                    chain_id=spec.chain_id,
                    severity=spec.severity,
                    title=spec.title,
                    description=spec.description,
                    remediation=spec.remediation,
                    matched_rule_ids=matched_ids,
                    affected_files=affected_files,
                    cwe=spec.cwe,
                    compliance=spec.compliance,
                    product=spec.product,
                )
            )

    matches.sort(key=lambda m: (-SEVERITY_ORDER.get(m.severity, 0), m.chain_id))
    return matches


def run_unified_audit(target_path: str | Path) -> Dict[str, Any]:
    """Run all three single-plane auditors and correlate cross-plane kill-chains."""
    target = Path(target_path)
    if not target.exists():
        raise FileNotFoundError(f"Audit target does not exist: {target}")

    stripe_findings = audit_stripe_target(target)
    supabase_findings = audit_supabase_target(target)
    firebase_findings = audit_firebase_target(target)

    all_findings = stripe_findings + supabase_findings + firebase_findings
    all_findings.sort(key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.file_path, f.line, f.rule_id))
    kill_chains = correlate_kill_chains(all_findings)

    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in all_findings:
        if f.severity in severity_counts:
            severity_counts[f.severity] += 1

    return {
        "target": str(target),
        "ecosystem": {
            "pillar_1_stripe": "LS-133 / tool_293",
            "pillar_2_supabase": "LS-135 / tool_295",
            "pillar_3_firebase": "LS-135 / tool_295",
            "pillar_4_enterprise_vault": "LS-130 ($999)",
        },
        "summary": {
            "total_findings": len(all_findings),
            "stripe_findings": len(stripe_findings),
            "supabase_findings": len(supabase_findings),
            "firebase_findings": len(firebase_findings),
            "active_kill_chains": len(kill_chains),
            "severity_counts": severity_counts,
            "total_catalog_rules": len(get_all_rule_specs()),
        },
        "findings": all_findings,
        "kill_chains": kill_chains,
    }


# ---------------------------------------------------------------------------
# OASIS SARIF 2.1.0 Generator
# ---------------------------------------------------------------------------


def _severity_to_sarif_level(severity: str) -> str:
    if severity in ("CRITICAL", "HIGH"):
        return "error"
    if severity == "MEDIUM":
        return "warning"
    return "note"


def _severity_to_security_score(severity: str) -> str:
    return {
        "CRITICAL": "9.5",
        "HIGH": "8.0",
        "MEDIUM": "5.5",
        "LOW": "3.0",
    }.get(severity, "5.0")


def generate_sarif_report(audit_result: Dict[str, Any]) -> Dict[str, Any]:
    """Convert unified audit results into an OASIS SARIF 2.1.0 compliant document."""
    all_specs = get_all_rule_specs()
    rules_payload: List[Dict[str, Any]] = []

    for rule_id in sorted(all_specs.keys()):
        spec = all_specs[rule_id]
        rules_payload.append(
            {
                "id": spec.rule_id,
                "name": spec.title,
                "shortDescription": {"text": spec.title},
                "fullDescription": {"text": spec.description},
                "help": {"text": spec.remediation},
                "defaultConfiguration": {"level": _severity_to_sarif_level(spec.severity)},
                "properties": {
                    "pillar": spec.pillar,
                    "severity": spec.severity,
                    "security-severity": _severity_to_security_score(spec.severity),
                    "cwe": spec.cwe,
                    "compliance": spec.compliance,
                    "product": spec.product,
                    "tags": [
                        "security",
                        spec.pillar,
                        spec.cwe,
                        "PCI-DSS-4.0",
                        "OWASP-API-Top10",
                    ],
                },
            }
        )

    sarif_results: List[Dict[str, Any]] = []
    for f in audit_result["findings"]:
        sarif_results.append(
            {
                "ruleId": f.rule_id,
                "level": _severity_to_sarif_level(f.severity),
                "message": {"text": f.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file_path},
                            "region": {
                                "startLine": max(1, f.line),
                                "snippet": {"text": f.snippet},
                            },
                        }
                    }
                ],
                "properties": {
                    "pillar": f.pillar,
                    "severity": f.severity,
                    "cwe": f.cwe,
                    "remediation": f.remediation,
                },
            }
        )

    for kc in audit_result["kill_chains"]:
        primary_file = kc.affected_files[0] if kc.affected_files else audit_result["target"]
        sarif_results.append(
            {
                "ruleId": kc.chain_id,
                "level": _severity_to_sarif_level(kc.severity),
                "message": {
                    "text": (
                        f"[KILL-CHAIN {kc.chain_id}] {kc.title} | "
                        f"Matched Rules: {', '.join(kc.matched_rule_ids)}"
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": primary_file},
                            "region": {"startLine": 1},
                        }
                    }
                ],
                "properties": {
                    "pillar": "killchain",
                    "severity": kc.severity,
                    "cwe": kc.cwe,
                    "matched_rule_ids": kc.matched_rule_ids,
                    "affected_files": kc.affected_files,
                    "compliance": kc.compliance,
                    "product": kc.product,
                },
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "PaymentBaaSUnifiedSecurityGate",
                        "version": "1.0.0",
                        "informationUri": "https://autofactory.security/LS-130-LS-133-LS-135",
                        "rules": rules_payload,
                    }
                },
                "results": sarif_results,
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "properties": {
                            "ecosystem": audit_result["ecosystem"],
                            "summary": audit_result["summary"],
                        },
                    }
                ],
            }
        ],
    }


# ---------------------------------------------------------------------------
# Fail-Closed CI/CD CLI Gate
# ---------------------------------------------------------------------------


def evaluate_gate_decision(
    audit_result: Dict[str, Any],
    *,
    fail_on: str = "HIGH",
    allow_kill_chains: bool = False,
) -> Tuple[int, List[Finding], List[KillChainMatch]]:
    threshold = SEVERITY_ORDER[fail_on]
    blocking_findings = [
        f for f in audit_result["findings"] if SEVERITY_ORDER.get(f.severity, 0) >= threshold
    ]
    blocking_chains = [] if allow_kill_chains else list(audit_result["kill_chains"])
    exit_code = 2 if (blocking_findings or blocking_chains) else 0
    return exit_code, blocking_findings, blocking_chains


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Pillar IV: Unified Stripe PCI, Supabase RLS & Firebase Rules Cross-Plane "
            "Kill-Chain Correlator & Fail-Closed SARIF 2.1.0 Gate (51 Rules)"
        )
    )
    parser.add_argument("target", help="Repository directory or file to audit")
    parser.add_argument(
        "--fail-on",
        choices=("LOW", "MEDIUM", "HIGH", "CRITICAL"),
        default="HIGH",
        help="Minimum single-plane severity triggering exit code 2 (default: HIGH)",
    )
    parser.add_argument(
        "--allow-kill-chains",
        action="store_true",
        help="Do not fail solely on active PAY-KC01..06 kill-chains (not recommended)",
    )
    parser.add_argument(
        "--sarif-out",
        help="Optional output path to write OASIS SARIF 2.1.0 JSON report",
    )
    parser.add_argument("--json", action="store_true", help="Print JSON summary to stdout")
    args = parser.parse_args(argv)

    try:
        audit_result = run_unified_audit(args.target)
    except FileNotFoundError as exc:
        print(f"GATE BLOCKED (ERROR): {exc}", file=sys.stderr)
        return 2

    sarif_doc = generate_sarif_report(audit_result)
    if args.sarif_out:
        out_path = Path(args.sarif_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(sarif_doc, indent=2), encoding="utf-8")

    exit_code, blocking_findings, blocking_chains = evaluate_gate_decision(
        audit_result,
        fail_on=args.fail_on,
        allow_kill_chains=args.allow_kill_chains,
    )

    if args.json:
        print(
            json.dumps(
                {
                    "gate_status": "BLOCKED" if exit_code != 0 else "PASSED",
                    "exit_code": exit_code,
                    "fail_on": args.fail_on,
                    "ecosystem": audit_result["ecosystem"],
                    "summary": audit_result["summary"],
                    "blocking_findings": len(blocking_findings),
                    "blocking_kill_chains": [kc.chain_id for kc in blocking_chains],
                    "kill_chains": [kc.to_dict() for kc in audit_result["kill_chains"]],
                    "findings": [f.to_dict() for f in audit_result["findings"]],
                },
                indent=2,
            )
        )
    else:
        for kc in audit_result["kill_chains"]:
            print(
                f"[KILL-CHAIN:{kc.severity}] {kc.chain_id} - {kc.title} "
                f"(rules: {', '.join(kc.matched_rule_ids)})"
            )
        for f in audit_result["findings"]:
            print(f"[{f.severity}] {f.rule_id} ({f.pillar}) {f.file_path}:{f.line} - {f.message}")
        status = "BLOCKED" if exit_code != 0 else "PASSED"
        print(
            f"GATE {status}: {len(audit_result['findings'])} findings "
            f"({len(blocking_findings)} >= {args.fail_on}), "
            f"{len(audit_result['kill_chains'])} active kill-chains."
        )

    return exit_code


if __name__ == "__main__":
    sys.exit(main())
