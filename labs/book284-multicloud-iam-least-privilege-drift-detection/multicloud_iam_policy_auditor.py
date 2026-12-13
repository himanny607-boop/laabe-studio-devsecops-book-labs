#!/usr/bin/env python3
"""
Book284 Companion Lab -- Module 1: Multi-Cloud IAM Least-Privilege & Drift Static Auditor.
18 deterministic audit rules (IAM001-IAM018), JSON readiness scorecards, and OASIS SARIF 2.1.0 export.
Zero third-party dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass
from typing import Any

TOOL_NAME = "laabe-multicloud-iam-policy-auditor"
TOOL_VERSION = "2.16.0"

RULE_CATALOG: dict[str, dict[str, str]] = {
    "IAM001": {
        "title": "Wildcard Cloud Admin Policy (Action:* / Resource:* / roles/owner / Azure Owner)",
        "severity": "CRITICAL",
        "cwe": "CWE-250",
        "remediation": "Replace wildcard admin grants with scoped least-privilege service actions and explicit resource ARNs/IDs.",
    },
    "IAM002": {
        "title": "Privilege Escalation Vector (iam:PassRole / CreatePolicyVersion / Wildcard AssumeRole)",
        "severity": "CRITICAL",
        "cwe": "CWE-269",
        "remediation": "Constrain iam:PassRole with iam:PassedToService conditions and forbid non-admin principals from mutating IAM policy versions.",
    },
    "IAM003": {
        "title": "Long-Lived Static Access Keys or Service-Account JSON Keys Enabled",
        "severity": "CRITICAL",
        "cwe": "CWE-522",
        "remediation": "Disable static IAM access keys and GCP JSON keys; authenticate workloads via OIDC Workload Identity Federation and short-lived STS tokens.",
    },
    "IAM004": {
        "title": "Missing MFA Enforcement on Privileged Human or Break-Glass Roles",
        "severity": "CRITICAL",
        "cwe": "CWE-308",
        "remediation": "Require aws:MultiFactorAuthPresent=true or hardware FIDO2 Conditional Access on all privileged human roles.",
    },
    "IAM005": {
        "title": "Cross-Account Trust Policy Missing sts:ExternalId or PrincipalOrgID (Confused Deputy)",
        "severity": "HIGH",
        "cwe": "CWE-441",
        "remediation": "Bind every third-party or cross-account assume-role trust policy to a unique sts:ExternalId or aws:PrincipalOrgID condition.",
    },
    "IAM006": {
        "title": "Unscoped GitHub Actions / CI OIDC Trust (Wildcard sub Claim)",
        "severity": "CRITICAL",
        "cwe": "CWE-287",
        "remediation": "Restrict OIDC sub claims strictly to repo:org/repo:ref:refs/heads/main or named deployment environments; never allow wildcard sub.",
    },
    "IAM007": {
        "title": "Missing Permission Boundary / Organization SCP / GCP Org Policy Guardrail",
        "severity": "HIGH",
        "cwe": "CWE-266",
        "remediation": "Attach mandatory IAM permission boundaries and Organization SCPs / GCP Org Policies capping maximum effective privileges.",
    },
    "IAM008": {
        "title": "Standing Permanent Production Admin Privileges (Missing JIT Elevation)",
        "severity": "HIGH",
        "cwe": "CWE-272",
        "remediation": "Eliminate standing production admin assignments; require time-bound Just-in-Time (JIT) elevation leases with ticket and peer approval.",
    },
    "IAM009": {
        "title": "Publicly Accessible Resource Policy (Principal:* / allUsers / allAuthenticatedUsers)",
        "severity": "CRITICAL",
        "cwe": "CWE-284",
        "remediation": "Remove Principal: '*' and GCP allUsers/allAuthenticatedUsers from storage buckets, KMS keys, and secret resource policies.",
    },
    "IAM010": {
        "title": "Overly Broad NotAction or NotResource Implicit Allow Statement",
        "severity": "HIGH",
        "cwe": "CWE-285",
        "remediation": "Replace Allow + NotAction/NotResource constructs with explicit Allow lists so newly launched cloud APIs are never silently granted.",
    },
    "IAM011": {
        "title": "Missing Explicit Deny Guardrail Protecting CloudTrail / Audit Logging",
        "severity": "HIGH",
        "cwe": "CWE-778",
        "remediation": "Enforce an Organization SCP / Org Policy explicitly denying CloudTrail/Audit-Log deletion or tampering.",
    },
    "IAM012": {
        "title": "Stale Unused Principal or Unrotated Credential Exceeding 90 Days",
        "severity": "MEDIUM",
        "cwe": "CWE-262",
        "remediation": "Set max_unused_principal_days <= 90 and automatically disable or prune dormant identities and credentials.",
    },
    "IAM013": {
        "title": "Missing Isolated Hardware-MFA Break-Glass Account & Instant Pager Alert",
        "severity": "MEDIUM",
        "cwe": "CWE-287",
        "remediation": "Isolate emergency break-glass accounts with hardware FIDO2 keys, zero daily use, and immediate real-time alerting on login.",
    },
    "IAM014": {
        "title": "Unmanaged Inline IAM Policies Bypassing GitOps / Policy-as-Code Review",
        "severity": "MEDIUM",
        "cwe": "CWE-732",
        "remediation": "Disallow manual inline policies; manage all role attachments declaratively via reviewed IaC / Policy-as-Code modules.",
    },
    "IAM015": {
        "title": "Missing Continuous IAM Drift Detection & Baseline Lock",
        "severity": "HIGH",
        "cwe": "CWE-693",
        "remediation": "Run continuous SHA-256 baseline drift scans across AWS, GCP, and Azure to catch and revert unauthorized console ClickOps edits.",
    },
    "IAM016": {
        "title": "Unconstrained Cross-Cloud Service Account Impersonation Chain",
        "severity": "HIGH",
        "cwe": "CWE-269",
        "remediation": "Scope iam.serviceAccountTokenCreator and sts:AssumeRole to explicit target principals and block multi-hop impersonation fan-out.",
    },
    "IAM017": {
        "title": "Hardcoded Cloud Access Key (AKIA...) or Private Key PEM in Policy / IaC",
        "severity": "CRITICAL",
        "cwe": "CWE-798",
        "remediation": "Remove literal AKIA access keys and RSA/EC private keys from IaC/policy files and rotate compromised credentials immediately.",
    },
    "IAM018": {
        "title": "Missing Tamper-Evident Entitlement Recertification & Policy Approval Trail",
        "severity": "MEDIUM",
        "cwe": "CWE-778",
        "remediation": "Record every IAM policy change, JIT lease, and quarterly access recertification in an HMAC-SHA256 chained audit ledger.",
    },
}

SEVERITY_PENALTIES = {"CRITICAL": 18, "HIGH": 10, "MEDIUM": 5, "LOW": 2}
SARIF_LEVEL_MAP = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}


@dataclass(frozen=True)
class AuditFinding:
    rule_id: str
    severity: str
    cwe: str
    title: str
    source: str
    line: int
    evidence: str
    remediation: str


def _parse_kv_lines(config_text: str) -> list[tuple[int, str, str, str]]:
    parsed: list[tuple[int, str, str, str]] = []
    for lineno, raw in enumerate(config_text.splitlines(), start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        m = re.match(r'^"?([a-zA-Z0-9_.-]+)"?\s*:\s*(.*)$', stripped)
        if m:
            key = m.group(1).strip().lower()
            val = m.group(2).strip().rstrip(",").strip().strip('"').strip("'")
            parsed.append((lineno, key, val, stripped))
    return parsed


def _find_line(config_text: str, pattern: str, default: int = 1) -> int:
    rx = re.compile(pattern, re.IGNORECASE)
    for idx, line in enumerate(config_text.splitlines(), start=1):
        if rx.search(line):
            return idx
    return default


def audit_iam_config(config_text: str, source_name: str = "iam_baseline.yaml") -> list[AuditFinding]:
    """Audit a multi-cloud IAM Policy-as-Code configuration against all 18 rules (IAM001-IAM018)."""
    findings: list[AuditFinding] = []
    seen: set[str] = set()
    kv_rows = _parse_kv_lines(config_text)
    kv_map: dict[str, tuple[int, str, str]] = {k: (ln, v, raw) for ln, k, v, raw in kv_rows}

    def add(rule_id: str, line: int, evidence: str) -> None:
        if rule_id in seen:
            return
        seen.add(rule_id)
        meta = RULE_CATALOG[rule_id]
        findings.append(
            AuditFinding(
                rule_id=rule_id,
                severity=meta["severity"],
                cwe=meta["cwe"],
                title=meta["title"],
                source=source_name,
                line=max(1, line),
                evidence=evidence[:180],
                remediation=meta["remediation"],
            )
        )

    # IAM001: Wildcard admin policy
    r01 = kv_map.get("wildcard_admin_blocked")
    if re.search(r'(?:action\s*:\s*["\']?\*["\']?|roles/owner|administratoraccess)', config_text, re.IGNORECASE):
        add("IAM001", _find_line(config_text, r"action|roles/owner|administratoraccess"), "Wildcard admin grant detected")
    elif r01 is None or r01[1].lower() not in ("true", "1", "yes"):
        add("IAM001", r01[0] if r01 else 1, r01[2] if r01 else "wildcard_admin_blocked missing or false")

    # IAM002: Privilege escalation guard
    r02 = kv_map.get("escalation_paths_blocked")
    if re.search(r"(?:iam:passrole\s*\*|iam:createpolicyversion)", config_text, re.IGNORECASE):
        add("IAM002", _find_line(config_text, r"passrole|createpolicyversion"), "Privilege escalation action detected")
    elif r02 is None or r02[1].lower() not in ("true", "1", "yes"):
        add("IAM002", r02[0] if r02 else 1, r02[2] if r02 else "escalation_paths_blocked missing or false")

    # IAM003: Zero static keys / OIDC workload identity
    r03 = kv_map.get("static_keys_disabled")
    if r03 is None or r03[1].lower() not in ("true", "1", "yes"):
        add("IAM003", r03[0] if r03 else 1, r03[2] if r03 else "static_keys_disabled missing or false")

    # IAM004: MFA on privileged human roles
    r04 = kv_map.get("require_mfa_privileged")
    if r04 is None or r04[1].lower() not in ("true", "1", "yes"):
        add("IAM004", r04[0] if r04 else 1, r04[2] if r04 else "require_mfa_privileged missing or false")

    # IAM005: Cross-account ExternalId / PrincipalOrgID
    r05 = kv_map.get("cross_account_external_id")
    if r05 is None or r05[1].lower() not in ("true", "1", "yes", "org_id"):
        add("IAM005", r05[0] if r05 else 1, r05[2] if r05 else "cross_account_external_id missing or false")

    # IAM006: Scoped OIDC sub claim
    r06 = kv_map.get("oidc_sub_claim_pattern")
    if r06 is None:
        add("IAM006", 1, "oidc_sub_claim_pattern missing")
    else:
        sub_val = r06[1].strip()
        if sub_val in ("*", "repo:*", "repo:*/*:*") or not sub_val.startswith("repo:") or sub_val.endswith(":*"):
            add("IAM006", r06[0], f"Overbroad OIDC sub claim: {sub_val}")

    # IAM007: Permission boundary / Org SCP guardrail
    r07 = kv_map.get("permission_boundary_enforced")
    if r07 is None or r07[1].lower() not in ("true", "1", "yes"):
        add("IAM007", r07[0] if r07 else 1, r07[2] if r07 else "permission_boundary_enforced missing or false")

    # IAM008: Zero standing admin / JIT elevation
    r08 = kv_map.get("jit_elevation_required")
    if r08 is None or r08[1].lower() not in ("true", "1", "yes"):
        add("IAM008", r08[0] if r08 else 1, r08[2] if r08 else "jit_elevation_required missing or false")

    # IAM009: Block public resource policies
    r09 = kv_map.get("public_resource_policies_blocked")
    if re.search(r'(?:principal\s*:\s*["\']?\*["\']?|allUsers|allAuthenticatedUsers)', config_text, re.IGNORECASE):
        add("IAM009", _find_line(config_text, r"principal|allUsers|allAuthenticatedUsers"), "Public principal exposure detected")
    elif r09 is None or r09[1].lower() not in ("true", "1", "yes"):
        add("IAM009", r09[0] if r09 else 1, r09[2] if r09 else "public_resource_policies_blocked missing or false")

    # IAM010: Disallow NotAction / NotResource implicit allow
    r10 = kv_map.get("forbid_notaction_allow")
    if re.search(r"\bnotaction\s*:\s*\[", config_text, re.IGNORECASE):
        add("IAM010", _find_line(config_text, r"notaction"), "NotAction implicit allow detected")
    elif r10 is None or r10[1].lower() not in ("true", "1", "yes"):
        add("IAM010", r10[0] if r10 else 1, r10[2] if r10 else "forbid_notaction_allow missing or false")

    # IAM011: Explicit Deny protecting audit logs
    r11 = kv_map.get("audit_log_deny_scp")
    if r11 is None or r11[1].lower() not in ("true", "1", "yes"):
        add("IAM011", r11[0] if r11 else 1, r11[2] if r11 else "audit_log_deny_scp missing or false")

    # IAM012: Max unused principal days <= 90
    r12 = kv_map.get("max_unused_principal_days")
    if r12 is None:
        add("IAM012", 1, "max_unused_principal_days missing")
    else:
        try:
            days = int(float(r12[1]))
            if days <= 0 or days > 90:
                add("IAM012", r12[0], f"max_unused_principal_days={days} exceeds 90-day hygiene cap")
        except ValueError:
            add("IAM012", r12[0], f"invalid max_unused_principal_days: {r12[1]}")

    # IAM013: Isolated break-glass account with pager alert
    r13 = kv_map.get("break_glass_isolated_alerting")
    if r13 is None or r13[1].lower() not in ("true", "1", "yes"):
        add("IAM013", r13[0] if r13 else 1, r13[2] if r13 else "break_glass_isolated_alerting missing or false")

    # IAM014: Inline policies forbidden
    r14 = kv_map.get("inline_policies_forbidden")
    if r14 is None or r14[1].lower() not in ("true", "1", "yes"):
        add("IAM014", r14[0] if r14 else 1, r14[2] if r14 else "inline_policies_forbidden missing or false")

    # IAM015: Continuous IAM drift detection
    r15 = kv_map.get("continuous_drift_detection")
    if r15 is None or r15[1].lower() not in ("true", "1", "yes"):
        add("IAM015", r15[0] if r15 else 1, r15[2] if r15 else "continuous_drift_detection missing or false")

    # IAM016: Scoped cross-cloud service account impersonation
    r16 = kv_map.get("scoped_sa_impersonation")
    if r16 is None or r16[1].lower() not in ("true", "1", "yes"):
        add("IAM016", r16[0] if r16 else 1, r16[2] if r16 else "scoped_sa_impersonation missing or false")

    # IAM017: Hardcoded AWS AKIA key or PEM private key
    secret_pat = r"(?:AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|-----BEGIN (?:RSA |EC )?PRIVATE KEY-----)"
    m_sec = re.search(secret_pat, config_text)
    if m_sec:
        add("IAM017", _find_line(config_text, secret_pat), f"Hardcoded cloud credential detected: {m_sec.group(0)[:14]}...")

    # IAM018: Tamper-evident entitlement recertification ledger
    r18 = kv_map.get("tamper_evident_iam_audit")
    if r18 is None or r18[1].lower() not in ("true", "1", "yes"):
        add("IAM018", r18[0] if r18 else 1, r18[2] if r18 else "tamper_evident_iam_audit missing or false")

    findings.sort(key=lambda f: (f.rule_id, f.line))
    return findings


def compute_readiness_score(findings: list[AuditFinding]) -> dict[str, Any]:
    """Compute a 0-100 multi-cloud IAM readiness score, grade, and release-gate verdict."""
    penalty = sum(SEVERITY_PENALTIES.get(f.severity, 2) for f in findings)
    score = max(0, 100 - penalty)
    crit = sum(1 for f in findings if f.severity == "CRITICAL")
    high = sum(1 for f in findings if f.severity == "HIGH")
    med = sum(1 for f in findings if f.severity == "MEDIUM")
    if score >= 95 and crit == 0 and high == 0:
        grade = "A"
    elif score >= 85 and crit == 0:
        grade = "B"
    elif score >= 70:
        grade = "C"
    elif score >= 50:
        grade = "D"
    else:
        grade = "F"
    return {
        "score": score,
        "grade": grade,
        "total_findings": len(findings),
        "critical": crit,
        "high": high,
        "medium": med,
        "release_blocked": (crit > 0 or high > 0),
        "findings": [asdict(f) for f in findings],
    }


def export_sarif(findings: list[AuditFinding]) -> dict[str, Any]:
    """Export findings to OASIS SARIF 2.1.0 format for CI/CD policy gates."""
    rules = [
        {
            "id": rid,
            "name": meta["title"].replace(" ", ""),
            "shortDescription": {"text": meta["title"]},
            "help": {"text": meta["remediation"]},
            "properties": {"tags": ["multicloud-iam", "least-privilege", meta["cwe"]], "severity": meta["severity"]},
        }
        for rid, meta in sorted(RULE_CATALOG.items())
    ]
    results = [
        {
            "ruleId": f.rule_id,
            "level": SARIF_LEVEL_MAP.get(f.severity, "warning"),
            "message": {"text": f"{f.title} -- {f.evidence}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.source},
                        "region": {"startLine": f.line},
                    }
                }
            ],
        }
        for f in findings
    ]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "informationUri": "https://laabe-studio.pages.dev/",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }


if __name__ == "__main__":
    demo = "wildcard_admin_blocked: false\noidc_sub_claim_pattern: repo:*\n"
    res = audit_iam_config(demo, "demo_iam.yaml")
    print(json.dumps(compute_readiness_score(res), indent=2))
