#!/usr/bin/env python3
"""Cloud Backup & Snapshot FinOps static policy auditor + SARIF 2.1.0 exporter."""
from __future__ import annotations

from copy import deepcopy
from typing import Any, Callable

RULE_CATALOG: list[tuple[str, str, str, str]] = [
    ("BKUP001", "error", "OrphanedVolumeSweep", "Unattached/orphaned block volumes older than 7 days must be swept to cold archive or purged."),
    ("BKUP002", "error", "OrphanedSnapshotGc", "Snapshots without active AMI or volume lineage must be garbage-collected automatically."),
    ("BKUP003", "error", "RetentionCeilingDays", "Standard operational snapshot retention must be capped <= 90 days unless marked WORM legal hold."),
    ("BKUP004", "error", "ColdTierArchiveTransition", "Snapshots older than 30 days must transition to archive/cold storage tier."),
    ("BKUP005", "error", "IncrementalForeverChain", "Recurring backups must use incremental-forever delta chains instead of daily full copies."),
    ("BKUP006", "error", "CrossRegionReplicationBudget", "Cross-region DR replication must be restricted to Tier-0/Tier-1 RPO workloads only."),
    ("BKUP007", "error", "KmsCmkEncryptionAtRest", "All backups and snapshots must be encrypted with customer-managed KMS keys."),
    ("BKUP008", "error", "ImmutableVaultLock", "Production backup vaults must enable WORM / Object Lock against ransomware deletion."),
    ("BKUP009", "error", "AutomatedRestoreDrillSla", "Automated restore verification drills must run every <= 30 days with checksum validation."),
    ("BKUP010", "error", "CrossAccountAirGapVault", "Tier-0 backups must replicate to a separate isolated security/vault AWS/cloud account."),
    ("BKUP011", "error", "DuplicateSchedulePrevention", "Each volume must bind to at most one active snapshot schedule to prevent bloat."),
    ("BKUP012", "error", "ZeroUnencryptedPublicShare", "Snapshots must block public or unapproved external account sharing."),
    ("BKUP013", "warning", "EbsGp3Migration", "Legacy gp2/standard volumes must migrate to gp3/balanced tiers for >=20% savings."),
    ("BKUP014", "warning", "DatabasePitRRetentionCap", "Managed DB automated backup / PITR retention must stay <= 35 days."),
    ("BKUP015", "warning", "CompressionDedupRatio", "Backup streams must achieve >= 1.5x deduplication/compression efficiency."),
    ("BKUP016", "warning", "CostPerTerabyteCeiling", "Blended backup & snapshot cost must remain <= $22.00 USD/TB-month."),
    ("BKUP017", "warning", "MandatoryFinOpsTags", "Every volume and snapshot must carry service, owner, cost_center, and env tags."),
    ("BKUP018", "warning", "WeeklyOrphanAuditCadence", "Automated orphaned-volume and stale-snapshot FinOps sweeps must run every <= 7 days."),
]


def build_hardened_backup_policy() -> dict[str, Any]:
    """Return a compliant 2027 Cloud Backup & Snapshot FinOps policy manifest."""
    return {
        "workload": "core-ledger-postgres-storage",
        "orphaned_volume_ttl_days": 7,
        "orphan_snapshot_gc_enabled": True,
        "max_retention_days": 60,
        "archive_transition_days": 30,
        "incremental_forever_enabled": True,
        "cross_region_tier_scope": "tier0_tier1_only",
        "kms_cmk_encrypted": True,
        "immutable_vault_lock_enabled": True,
        "restore_drill_interval_days": 14,
        "cross_account_airgap_enabled": True,
        "duplicate_schedules_count": 0,
        "public_snapshot_shares_count": 0,
        "legacy_gp2_volume_count": 0,
        "db_pitr_retention_days": 14,
        "dedup_compression_ratio": 2.4,
        "blended_cost_per_tb_usd": 14.20,
        "tags": {
            "service": "core-ledger-storage",
            "owner": "platform-finops",
            "cost_center": "cc-4070",
            "env": "prod",
        },
        "orphan_sweep_interval_days": 7,
    }


def _check_rules(policy: dict[str, Any]) -> list[tuple[str, str, str, str]]:
    checks: dict[str, Callable[[dict[str, Any]], bool]] = {
        "BKUP001": lambda p: 1 <= int(p.get("orphaned_volume_ttl_days", 999)) <= 7,
        "BKUP002": lambda p: bool(p.get("orphan_snapshot_gc_enabled")),
        "BKUP003": lambda p: 1 <= int(p.get("max_retention_days", 9999)) <= 90,
        "BKUP004": lambda p: 1 <= int(p.get("archive_transition_days", 999)) <= 30,
        "BKUP005": lambda p: bool(p.get("incremental_forever_enabled")),
        "BKUP006": lambda p: p.get("cross_region_tier_scope") == "tier0_tier1_only",
        "BKUP007": lambda p: bool(p.get("kms_cmk_encrypted")),
        "BKUP008": lambda p: bool(p.get("immutable_vault_lock_enabled")),
        "BKUP009": lambda p: 1 <= int(p.get("restore_drill_interval_days", 999)) <= 30,
        "BKUP010": lambda p: bool(p.get("cross_account_airgap_enabled")),
        "BKUP011": lambda p: int(p.get("duplicate_schedules_count", 99)) == 0,
        "BKUP012": lambda p: int(p.get("public_snapshot_shares_count", 99)) == 0,
        "BKUP013": lambda p: int(p.get("legacy_gp2_volume_count", 99)) == 0,
        "BKUP014": lambda p: 1 <= int(p.get("db_pitr_retention_days", 999)) <= 35,
        "BKUP015": lambda p: float(p.get("dedup_compression_ratio", 0.0)) >= 1.5,
        "BKUP016": lambda p: float(p.get("blended_cost_per_tb_usd", 999.0)) <= 22.0,
        "BKUP017": lambda p: all(bool(p.get("tags", {}).get(k)) for k in ("service", "owner", "cost_center", "env")),
        "BKUP018": lambda p: 1 <= int(p.get("orphan_sweep_interval_days", 99)) <= 7,
    }
    return [(rid, sev, name, msg) for rid, sev, name, msg in RULE_CATALOG if not checks[rid](policy)]


def audit_backup_policy(policy: dict[str, Any]) -> dict[str, Any]:
    """Audit backup manifest against all 18 BKUP rules and return deterministic score."""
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


def export_backup_sarif(policy: dict[str, Any], uri: str = "backup-finops-manifest.json") -> dict[str, Any]:
    """Export findings as an OASIS SARIF 2.1.0 compliant JSON object."""
    audit = audit_backup_policy(policy)
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "laabe-backup-snapshot-finops-auditor",
                        "version": "2.47.0",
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
    "BKUP001": lambda p: p.__setitem__("orphaned_volume_ttl_days", 45),
    "BKUP002": lambda p: p.__setitem__("orphan_snapshot_gc_enabled", False),
    "BKUP003": lambda p: p.__setitem__("max_retention_days", 3650),
    "BKUP004": lambda p: p.__setitem__("archive_transition_days", 180),
    "BKUP005": lambda p: p.__setitem__("incremental_forever_enabled", False),
    "BKUP006": lambda p: p.__setitem__("cross_region_tier_scope", "all_volumes_unfiltered"),
    "BKUP007": lambda p: p.__setitem__("kms_cmk_encrypted", False),
    "BKUP008": lambda p: p.__setitem__("immutable_vault_lock_enabled", False),
    "BKUP009": lambda p: p.__setitem__("restore_drill_interval_days", 180),
    "BKUP010": lambda p: p.__setitem__("cross_account_airgap_enabled", False),
    "BKUP011": lambda p: p.__setitem__("duplicate_schedules_count", 4),
    "BKUP012": lambda p: p.__setitem__("public_snapshot_shares_count", 2),
    "BKUP013": lambda p: p.__setitem__("legacy_gp2_volume_count", 19),
    "BKUP014": lambda p: p.__setitem__("db_pitr_retention_days", 90),
    "BKUP015": lambda p: p.__setitem__("dedup_compression_ratio", 1.05),
    "BKUP016": lambda p: p.__setitem__("blended_cost_per_tb_usd", 64.50),
    "BKUP017": lambda p: p["tags"].pop("cost_center", None),
    "BKUP018": lambda p: p.__setitem__("orphan_sweep_interval_days", 30),
}


def clone_and_mutate(rule_id: str) -> dict[str, Any]:
    """Clone hardened backup policy and inject a single deterministic violation."""
    p = deepcopy(build_hardened_backup_policy())
    RULE_MUTATIONS[rule_id](p)
    return p
