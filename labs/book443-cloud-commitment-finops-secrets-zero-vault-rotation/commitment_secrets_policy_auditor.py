#!/usr/bin/env python3
"""Cloud Commitment FinOps & Secrets-Zero 18-rule static auditor + OASIS SARIF 2.1.0 exporter."""
from __future__ import annotations

from copy import deepcopy
from typing import Any, Callable

RULE_CATALOG: list[tuple[str, str, str, str]] = [
    ("CFZS001", "error", "CommitmentCoverageFloorMet", "Savings Plans, CUDs, and RIs must cover >= 75% of steady-state compute baseline."),
    ("CFZS002", "error", "CommitmentUtilizationFloorMet", "Active cloud commitments must maintain >= 90% utilization to prevent stranded spend."),
    ("CFZS003", "error", "ZeroStaticLongLivedCiSecrets", "CI/CD and cloud workloads must use OIDC federation with zero static long-lived secrets."),
    ("CFZS004", "error", "VaultDynamicLeaseTtlCapped", "HashiCorp Vault and STS dynamic credential leases must expire within <= 60 minutes."),
    ("CFZS005", "error", "AutomatedSecretAndKmsRotationCadence", "Managed secrets, KMS keys, and database credentials must rotate automatically <= every 30 days."),
    ("CFZS006", "error", "ZeroPlaintextSecretsInFinOpsExports", "CUR billing pipelines, IaC plans, and Vault audit logs must redact tokens and PII."),
    ("CFZS007", "error", "OneYearFlexibleCommitmentCap", "Illiquid 3-year rigid commitments must stay <= 25% of total committed portfolio."),
    ("CFZS008", "error", "BreakGlassJitAccessTtlCapped", "Break-glass privileged sessions must require dual approval and <= 15-minute JIT TTL."),
    ("CFZS009", "error", "VaultAuditAndQuorumSealEnabled", "Vault Raft HA quorum and fail-closed audit devices must remain continuously enabled."),
    ("CFZS010", "error", "IdleCommitmentAndZombieKeyPurge", "Unused KMS/IAM keys and orphaned commitments must be reclaimed within <= 14 days."),
    ("CFZS011", "error", "HmacCommitmentAndVaultLedgerEnabled", "Commitment purchases, exchanges, and Vault policy edits must anchor in an HMAC-SHA256 ledger."),
    ("CFZS012", "error", "PreCommitAndCiSecretScanBlocking", "Pre-commit and CI secret-scanning gates must fail-closed on any credential pattern."),
    ("CFZS013", "warning", "EffectiveSavingsRateTargetMet", "Blended Effective Savings Rate (ESR) across SP/RI/Spot must remain >= 28%."),
    ("CFZS014", "warning", "ZeroUnallocatedSpDiscountWaste", "Unattributed amortized commitment discount variance must stay <= 2.0%."),
    ("CFZS015", "warning", "PreemptibleSpotBufferRatioTarget", "Stateless batch and CI workloads should absorb >= 15% Spot capacity before adding commitments."),
    ("CFZS016", "warning", "EphemeralPkiCertTtlCapped", "SPIFFE/mTLS workload certificates must auto-rotate with TTL <= 24 hours."),
    ("CFZS017", "warning", "MandatoryCfzsAttributionTags", "Every commitment and Vault mount must carry service, owner, cost_center, and env tags."),
    ("CFZS018", "warning", "WeeklyCommitmentAndSecretHygieneSweep", "Automated commitment utilization and secret-age hygiene sweeps must run <= every 7 days."),
]


def build_hardened_cfzs_policy() -> dict[str, Any]:
    """Return a compliant 2027 Cloud Commitment FinOps & Secrets-Zero policy manifest."""
    return {
        "org_name": "laabe-finops-vault-prod",
        "commitment_coverage_pct": 82.0,
        "commitment_utilization_pct": 95.5,
        "static_ci_secrets_count": 0,
        "vault_max_lease_minutes": 30,
        "secret_rotation_days": 14,
        "secret_redaction_enabled": True,
        "three_year_illiquid_lockin_pct": 12.0,
        "break_glass_ttl_minutes": 10,
        "vault_audit_ha_enabled": True,
        "zombie_key_purge_days": 7,
        "hmac_cfzs_ledger_enabled": True,
        "secret_scan_gate_blocking": True,
        "effective_savings_rate_pct": 34.5,
        "unallocated_discount_pct": 0.8,
        "spot_workload_pct": 22.0,
        "workload_cert_ttl_hours": 12,
        "tags": {
            "service": "commitment-vault-plane",
            "owner": "finops-secops-lead",
            "cost_center": "cc-6100-cfzs",
            "env": "production",
        },
        "hygiene_sweep_days": 3,
    }


def _check_rules(policy: dict[str, Any]) -> list[tuple[str, str, str, str]]:
    checks: dict[str, Callable[[dict[str, Any]], bool]] = {
        "CFZS001": lambda p: float(p.get("commitment_coverage_pct", 0.0)) >= 75.0,
        "CFZS002": lambda p: float(p.get("commitment_utilization_pct", 0.0)) >= 90.0,
        "CFZS003": lambda p: int(p.get("static_ci_secrets_count", 99)) == 0,
        "CFZS004": lambda p: 1 <= int(p.get("vault_max_lease_minutes", 9999)) <= 60,
        "CFZS005": lambda p: 1 <= int(p.get("secret_rotation_days", 999)) <= 30,
        "CFZS006": lambda p: bool(p.get("secret_redaction_enabled")),
        "CFZS007": lambda p: 0.0 <= float(p.get("three_year_illiquid_lockin_pct", 100.0)) <= 25.0,
        "CFZS008": lambda p: 1 <= int(p.get("break_glass_ttl_minutes", 999)) <= 15,
        "CFZS009": lambda p: bool(p.get("vault_audit_ha_enabled")),
        "CFZS010": lambda p: 1 <= int(p.get("zombie_key_purge_days", 999)) <= 14,
        "CFZS011": lambda p: bool(p.get("hmac_cfzs_ledger_enabled")),
        "CFZS012": lambda p: bool(p.get("secret_scan_gate_blocking")),
        "CFZS013": lambda p: float(p.get("effective_savings_rate_pct", 0.0)) >= 28.0,
        "CFZS014": lambda p: 0.0 <= float(p.get("unallocated_discount_pct", 100.0)) <= 2.0,
        "CFZS015": lambda p: float(p.get("spot_workload_pct", 0.0)) >= 15.0,
        "CFZS016": lambda p: 1 <= int(p.get("workload_cert_ttl_hours", 999)) <= 24,
        "CFZS017": lambda p: all(
            bool(p.get("tags", {}).get(k)) for k in ("service", "owner", "cost_center", "env")
        ),
        "CFZS018": lambda p: 1 <= int(p.get("hygiene_sweep_days", 99)) <= 7,
    }
    return [(rid, sev, name, msg) for rid, sev, name, msg in RULE_CATALOG if not checks[rid](policy)]


def audit_cfzs_policy(policy: dict[str, Any]) -> dict[str, Any]:
    """Audit Cloud Commitment FinOps & Secrets-Zero policy manifest against 18 CFZS rules."""
    findings = _check_rules(policy)
    errors = [f for f in findings if f[1] == "error"]
    warnings = [f for f in findings if f[1] == "warning"]
    score = max(0, 100 - len(errors) * 8 - len(warnings) * 3)
    return {
        "passed": len(errors) == 0,
        "score": score,
        "error_count": len(errors),
        "warning_count": len(warnings),
        "failed_rule_ids": [f[0] for f in findings],
        "error_rule_ids": [f[0] for f in errors],
        "findings": [
            {"rule_id": r, "severity": s, "name": n, "message": m}
            for r, s, n, m in findings
        ],
    }


def export_cfzs_sarif(policy: dict[str, Any], uri: str = "cfzs-policy.json") -> dict[str, Any]:
    """Export findings as an OASIS SARIF 2.1.0 compliant JSON payload."""
    audit = audit_cfzs_policy(policy)
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "laabe-commitment-finops-secrets-zero-auditor",
                        "version": "2.56.0",
                        "rules": [
                            {"id": r, "name": n, "shortDescription": {"text": m}}
                            for r, _, n, m in RULE_CATALOG
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": f["rule_id"],
                        "level": "error" if f["severity"] == "error" else "warning",
                        "message": {"text": f["message"]},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}],
                    }
                    for f in audit["findings"]
                ],
            }
        ],
    }


RULE_MUTATIONS: dict[str, Callable[[dict[str, Any]], None]] = {
    "CFZS001": lambda p: p.__setitem__("commitment_coverage_pct", 38.0),
    "CFZS002": lambda p: p.__setitem__("commitment_utilization_pct", 62.0),
    "CFZS003": lambda p: p.__setitem__("static_ci_secrets_count", 14),
    "CFZS004": lambda p: p.__setitem__("vault_max_lease_minutes", 1440),
    "CFZS005": lambda p: p.__setitem__("secret_rotation_days", 180),
    "CFZS006": lambda p: p.__setitem__("secret_redaction_enabled", False),
    "CFZS007": lambda p: p.__setitem__("three_year_illiquid_lockin_pct", 78.0),
    "CFZS008": lambda p: p.__setitem__("break_glass_ttl_minutes", 240),
    "CFZS009": lambda p: p.__setitem__("vault_audit_ha_enabled", False),
    "CFZS010": lambda p: p.__setitem__("zombie_key_purge_days", 90),
    "CFZS011": lambda p: p.__setitem__("hmac_cfzs_ledger_enabled", False),
    "CFZS012": lambda p: p.__setitem__("secret_scan_gate_blocking", False),
    "CFZS013": lambda p: p.__setitem__("effective_savings_rate_pct", 11.0),
    "CFZS014": lambda p: p.__setitem__("unallocated_discount_pct", 14.5),
    "CFZS015": lambda p: p.__setitem__("spot_workload_pct", 2.0),
    "CFZS016": lambda p: p.__setitem__("workload_cert_ttl_hours", 720),
    "CFZS017": lambda p: p["tags"].pop("cost_center", None),
    "CFZS018": lambda p: p.__setitem__("hygiene_sweep_days", 45),
}


def clone_and_mutate(rule_id: str) -> dict[str, Any]:
    """Clone hardened CFZS policy and inject a single violation."""
    p = deepcopy(build_hardened_cfzs_policy())
    RULE_MUTATIONS[rule_id](p)
    return p
