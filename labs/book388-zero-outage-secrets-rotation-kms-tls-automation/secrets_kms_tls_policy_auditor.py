#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 388 Companion Lab (Lab #147): Zero-Outage Secrets Rotation, KMS & TLS Policy Auditor
18 deterministic rules (SECKMS001..SECKMS018) with OASIS SARIF 2.1.0 export. Zero third-party deps.
"""
from __future__ import annotations

from typing import Any, Callable, Dict, List, Tuple

RuleSpec = Tuple[str, str, str, Callable[[Dict[str, Any]], bool], str]


def build_hardened_secrets_kms_tls_policy() -> Dict[str, Any]:
    """Return a baseline 2027 production Zero-Outage Secrets, KMS & TLS policy passing all 18 rules."""
    return {
        "secrets_rotation": {
            "dual_active_overlap_hours": 48,
            "db_dynamic_credential_ttl_hours": 12,
            "api_key_rotation_interval_days": 30,
            "static_secrets_in_git_blocked": True,
            "graceful_pool_reload_enabled": True,
            "revocation_slo_minutes": 10,
        },
        "kms_lifecycle": {
            "envelope_encryption_required": True,
            "cmk_annual_rotation_enabled": True,
            "kms_key_deletion_window_days": 30,
            "hardware_hsm_backed": True,
            "cross_account_kms_least_privilege": True,
            "dek_cache_ttl_seconds": 300,
        },
        "tls_automation": {
            "acme_auto_renewal_days_before_expiry": 30,
            "max_leaf_cert_lifetime_days": 90,
            "min_tls_version": "1.3",
            "mtls_workload_spiffe_enabled": True,
            "ocsp_stapling_enabled": True,
            "cert_expiry_alert_days": 21,
        },
    }


def _get(d: Dict[str, Any], section: str, key: str, default: Any = None) -> Any:
    sec = d.get(section)
    if not isinstance(sec, dict):
        return default
    return sec.get(key, default)


RULE_CATALOG: List[RuleSpec] = [
    ("SECKMS001", "error", "Enforce dual-active secret overlap window >= 24 hours during rotation",
     lambda p: isinstance(_get(p, "secrets_rotation", "dual_active_overlap_hours"), int) and 24 <= _get(p, "secrets_rotation", "dual_active_overlap_hours") <= 168,
     "Keep both N and N-1 credentials valid for 24-168 hours before revoking old keys."),
    ("SECKMS002", "error", "Bound dynamic database/IAM credential TTL <= 24 hours",
     lambda p: isinstance(_get(p, "secrets_rotation", "db_dynamic_credential_ttl_hours"), int) and 1 <= _get(p, "secrets_rotation", "db_dynamic_credential_ttl_hours") <= 24,
     "Issue short-lived Vault/STS dynamic leases with TTL <= 24 hours."),
    ("SECKMS003", "error", "Enforce automated API & webhook signing key rotation <= 90 days",
     lambda p: isinstance(_get(p, "secrets_rotation", "api_key_rotation_interval_days"), int) and 1 <= _get(p, "secrets_rotation", "api_key_rotation_interval_days") <= 90,
     "Rotate long-lived API tokens and HMAC signing secrets at least every 90 days."),
    ("SECKMS004", "error", "Block plaintext secrets in Git commits, Helm charts, and container layers",
     lambda p: _get(p, "secrets_rotation", "static_secrets_in_git_blocked") is True,
     "Enforce pre-commit and CI secret scanning to reject hardcoded credentials."),
    ("SECKMS005", "error", "Require zero-restart SIGHUP/pool reload when rotated secrets arrive",
     lambda p: _get(p, "secrets_rotation", "graceful_pool_reload_enabled") is True,
     "Reload database connection pools and TLS contexts gracefully without dropping connections."),
    ("SECKMS006", "warning", "Guarantee emergency secret revocation SLO <= 15 minutes",
     lambda p: isinstance(_get(p, "secrets_rotation", "revocation_slo_minutes"), int) and 1 <= _get(p, "secrets_rotation", "revocation_slo_minutes") <= 15,
     "Automate one-click secret revocation and consumer propagation within <= 15 minutes."),
    ("SECKMS007", "error", "Require KMS envelope encryption (KEK + DEK) for all persisted PII and backups",
     lambda p: _get(p, "kms_lifecycle", "envelope_encryption_required") is True,
     "Encrypt data locally with ephemeral DEKs wrapped by hardware-backed KMS KEKs."),
    ("SECKMS008", "error", "Enable automated annual KMS Customer Managed Key (CMK) rotation",
     lambda p: _get(p, "kms_lifecycle", "cmk_annual_rotation_enabled") is True,
     "Enable automatic 365-day KMS backing key rotation while retaining decrypt versions."),
    ("SECKMS009", "error", "Enforce KMS pending-deletion safety window between 14 and 30 days",
     lambda p: isinstance(_get(p, "kms_lifecycle", "kms_key_deletion_window_days"), int) and 14 <= _get(p, "kms_lifecycle", "kms_key_deletion_window_days") <= 30,
     "Mandate a 14-30 day waiting period and quorum approval before destroying KMS keys."),
    ("SECKMS010", "warning", "Back Tier-0 root KMS keys with FIPS 140-3 Level 3 HSMs",
     lambda p: _get(p, "kms_lifecycle", "hardware_hsm_backed") is True,
     "Store root KEKs inside FIPS 140-3 HSM modules with non-exportable key material."),
    ("SECKMS011", "error", "Enforce least-privilege KMS key policies blocking wildcard kms:* principals",
     lambda p: _get(p, "kms_lifecycle", "cross_account_kms_least_privilege") is True,
     "Separate key-administration IAM roles from cryptographic Encrypt/Decrypt roles."),
    ("SECKMS012", "warning", "Cap local data-key (DEK) cache TTL <= 600 seconds to limit blast radius",
     lambda p: isinstance(_get(p, "kms_lifecycle", "dek_cache_ttl_seconds"), int) and 30 <= _get(p, "kms_lifecycle", "dek_cache_ttl_seconds") <= 600,
     "Cache plaintext DEKs in memory for <= 600 seconds before re-unwrapping via KMS."),
    ("SECKMS013", "error", "Renew TLS certificates automatically >= 20 days prior to expiration",
     lambda p: isinstance(_get(p, "tls_automation", "acme_auto_renewal_days_before_expiry"), int) and 20 <= _get(p, "tls_automation", "acme_auto_renewal_days_before_expiry") <= 60,
     "Trigger ACME/cert-manager renewal at 2/3 lifetime (or >= 20 days before expiry)."),
    ("SECKMS014", "error", "Bound public and internal leaf TLS certificate lifetimes <= 90 days",
     lambda p: isinstance(_get(p, "tls_automation", "max_leaf_cert_lifetime_days"), int) and 1 <= _get(p, "tls_automation", "max_leaf_cert_lifetime_days") <= 90,
     "Adopt <= 90-day (and 47-day 2027-ready) automated short-lived TLS certificates."),
    ("SECKMS015", "error", "Enforce TLS 1.3 minimum protocol version on all external and mesh endpoints",
     lambda p: _get(p, "tls_automation", "min_tls_version") == "1.3",
     "Disable TLS 1.0/1.1/1.2 legacy ciphers and mandate TLS 1.3."),
    ("SECKMS016", "error", "Enable automated SPIFFE/SPIRE mTLS workload identity rotation",
     lambda p: _get(p, "tls_automation", "mtls_workload_spiffe_enabled") is True,
     "Issue short-lived X.509 SVIDs via SPIFFE/mesh for service-to-service mTLS."),
    ("SECKMS017", "warning", "Enable OCSP stapling and Certificate Transparency verification on edge TLS",
     lambda p: _get(p, "tls_automation", "ocsp_stapling_enabled") is True,
     "Serve stapled OCSP responses at edge proxies for fast revocation checking."),
    ("SECKMS018", "warning", "Fire Pager/FinOps alerts at >= 14 days before any TLS certificate expiry",
     lambda p: isinstance(_get(p, "tls_automation", "cert_expiry_alert_days"), int) and 14 <= _get(p, "tls_automation", "cert_expiry_alert_days") <= 45,
     "Monitor leaf/intermediate cert chains continuously and alert >= 14 days pre-expiry."),
]


def audit_secrets_kms_tls_policy(policy: Dict[str, Any]) -> Dict[str, Any]:
    """Audit zero-outage secrets, KMS, and TLS policy against 18 rules and emit OASIS SARIF 2.1.0."""
    if not isinstance(policy, dict):
        policy = {}
    findings: List[Dict[str, Any]] = []
    sarif_results: List[Dict[str, Any]] = []
    blocking_failed = False

    for rule_id, level, title, predicate, remediation in RULE_CATALOG:
        ok = False
        try:
            ok = bool(predicate(policy))
        except Exception:
            ok = False
        if not ok:
            if level == "error":
                blocking_failed = True
            findings.append({
                "rule_id": rule_id,
                "level": level,
                "title": title,
                "remediation": remediation,
            })
            sarif_results.append({
                "ruleId": rule_id,
                "level": level,
                "message": {"text": f"{title} — {remediation}"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": "secrets-kms-tls-policy.json"}}}],
            })

    total = len(RULE_CATALOG)
    failed = len(findings)
    score = round(((total - failed) / total) * 100)
    return {
        "passed": failed == 0,
        "blocking_failed": blocking_failed,
        "score": score,
        "total_rules": total,
        "failed_rules": failed,
        "findings": findings,
        "sarif": {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "Laabe Zero-Outage Secrets, KMS & TLS Auditor",
                            "version": "2.42.0",
                            "rules": [
                                {"id": r[0], "shortDescription": {"text": r[2]}}
                                for r in RULE_CATALOG
                            ],
                        }
                    },
                    "results": sarif_results,
                }
            ],
        },
    }
