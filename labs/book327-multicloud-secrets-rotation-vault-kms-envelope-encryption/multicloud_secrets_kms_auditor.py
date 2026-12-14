#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Lab #116 (Book 327) -- Multi-Cloud Secrets Rotation, Vault & KMS Envelope Encryption Auditor
Zero-dependency Python 3.11+ stdlib implementation with 18 deterministic rules (MSR001-MSR018)
and native OASIS SARIF 2.1.0 export.
"""
from __future__ import annotations

import argparse
import json
import math
import re
import sys
from dataclasses import asdict, dataclass
from typing import Any, Dict, List, Optional, Tuple

TOOL_NAME = "LaabeMultiCloudSecretsKMSAuditor"
TOOL_VERSION = "2027.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

RULES: Dict[str, Dict[str, str]] = {
    "MSR001": {
        "name": "StaticLongLivedCloudCredentialsDetected",
        "severity": "error",
        "cwe": "CWE-798",
        "summary": "Static long-lived cloud IAM access keys or service-account JSON keys detected instead of short-lived OIDC/STS federation.",
        "remediation": "Eliminate static IAM keys and service-account JSON credentials; adopt OIDC workload identity federation with TTL <= 3600s.",
    },
    "MSR002": {
        "name": "KmsKekAnnualRotationDisabledOrOverdue",
        "severity": "error",
        "cwe": "CWE-324",
        "summary": "Customer-managed KMS Key Encryption Key (KEK) lacks automatic rotation or exceeds the 365-day rotation ceiling.",
        "remediation": "Enable automatic KMS KEK rotation with period_days <= 365 (recommended 90-180 days for Tier-0 keys).",
    },
    "MSR003": {
        "name": "EnvelopeDekReuseOrMissingAadBinding",
        "severity": "error",
        "cwe": "CWE-323",
        "summary": "Envelope encryption reuses a Data Encryption Key (DEK) beyond safe limits or omits tenant/resource AAD binding.",
        "remediation": "Bind canonical tenant_id, resource_uri, and key_version into AAD on every encrypt/decrypt call and rotate DEKs <= 30 days.",
    },
    "MSR004": {
        "name": "WeakSymmetricAlgorithmOrStaticIv",
        "severity": "error",
        "cwe": "CWE-327",
        "summary": "Envelope cipher uses deprecated algorithm (AES-ECB/DES/3DES/RC4) or static/predictable IV/nonce.",
        "remediation": "Require AEAD ciphers (AES-256-GCM, ChaCha20-Poly1305, or AES-256-GCM-SIV) with CSPRNG 96-bit unique nonces.",
    },
    "MSR005": {
        "name": "VaultRootTokenActiveOrUnrevoked",
        "severity": "error",
        "cwe": "CWE-250",
        "summary": "HashiCorp Vault root token remains active in production or exceeds break-glass TTL.",
        "remediation": "Revoke initial Vault root tokens immediately after bootstrap and require Shamir/HSM quorum recovery for break-glass.",
    },
    "MSR006": {
        "name": "VaultUnsealQuorumOrAutoUnsealMisconfigured",
        "severity": "error",
        "cwe": "CWE-320",
        "summary": "Vault seal configuration lacks HSM/KMS Auto-Unseal or uses unsafe Shamir threshold (< 3 of 5).",
        "remediation": "Enable KMS/HSM Auto-Unseal with recovery_shares >= 5 and recovery_threshold >= 3.",
    },
    "MSR007": {
        "name": "DynamicSecretLeaseTtlExceedsCeiling",
        "severity": "warning",
        "cwe": "CWE-613",
        "summary": "Dynamic database or cloud secret lease TTL exceeds hardened production ceiling (default <= 3600s, max <= 86400s).",
        "remediation": "Clamp default_ttl <= 3600s and max_ttl <= 86400s on all Vault dynamic secrets engines.",
    },
    "MSR008": {
        "name": "SingleSlotSecretRotationCausesOutageRisk",
        "severity": "error",
        "cwe": "CWE-755",
        "summary": "In-place single-slot secret overwrite detected instead of zero-downtime dual-slot (CURRENT/PREVIOUS/PENDING) rollover.",
        "remediation": "Implement dual-slot credential rotation with overlap grace window >= 300s and automated health verification before promotion.",
    },
    "MSR009": {
        "name": "HardcodedHighEntropySecretInManifest",
        "severity": "error",
        "cwe": "CWE-798",
        "summary": "High-entropy literal secret, private key block, or cloud token pattern embedded inside configuration manifest.",
        "remediation": "Purge hardcoded secrets from source and IaC manifests; reference secret URIs via KMS/Vault/Secrets Manager.",
    },
    "MSR010": {
        "name": "KmsKeyPolicyOverlyPermissiveWildcard",
        "severity": "error",
        "cwe": "CWE-732",
        "summary": "KMS key policy grants wildcard principal '*' or unconstrained 'kms:*' without aws:PrincipalOrgID or ViaService condition.",
        "remediation": "Separate key administrators from cryptographic users and enforce strict PrincipalOrgID / kms:ViaService / kms:EncryptionContext conditions.",
    },
    "MSR011": {
        "name": "CrossCloudKekSharedAcrossEnvironments",
        "severity": "error",
        "cwe": "CWE-653",
        "summary": "Same KMS KEK ARN/resource ID shared across production and non-production environments.",
        "remediation": "Provision isolated KMS KEKs per environment (prod/staging/dev) and per cloud boundary.",
    },
    "MSR012": {
        "name": "VaultAuditDeviceMissingOrRawSecretLogging",
        "severity": "error",
        "cwe": "CWE-532",
        "summary": "Vault audit backend is disabled, lacks redundant sinks, or logs unhashed secret values.",
        "remediation": "Enable at least two independent Vault audit devices (file + syslog/socket) with hmac_accessor=true and raw logging disabled.",
    },
    "MSR013": {
        "name": "KubernetesPlaintextSecretMountedOrEtcdUnencrypted",
        "severity": "error",
        "cwe": "CWE-312",
        "summary": "Workload mounts plaintext Kubernetes Secrets or etcd lacks KMS v2 envelope encryption at rest.",
        "remediation": "Enable Kubernetes etcd KMS v2 encryption provider and deliver runtime secrets via CSI tmpfs in-memory mounts.",
    },
    "MSR014": {
        "name": "BreakGlassAccessLacksDualApprovalOrExpiry",
        "severity": "error",
        "cwe": "CWE-287",
        "summary": "Emergency KMS/Vault break-glass policy omits dual-approver ticket verification or automatic <= 3600s revocation.",
        "remediation": "Require >= 2 distinct approvers, change ticket ID, and automatic session expiry <= 3600s for break-glass elevation.",
    },
    "MSR015": {
        "name": "SecretVersionRetentionOrDeletionWindowUnsafe",
        "severity": "warning",
        "cwe": "CWE-404",
        "summary": "KMS pending deletion window < 7 days or secret version retention fails to retain prior rollback slot.",
        "remediation": "Enforce KMS pending_window_in_days >= 14 (recommended 30) and retain >= 2 active secret versions during rollover.",
    },
    "MSR016": {
        "name": "TlsOrMtlsDisabledOnVaultKmsControlPlane",
        "severity": "error",
        "cwe": "CWE-319",
        "summary": "Vault/KMS API endpoint permits plaintext HTTP or TLS < 1.3 or disables client mTLS authentication.",
        "remediation": "Mandate TLS 1.3 with mutual TLS (mTLS) and pinned internal CA bundles across all Vault and KMS proxies.",
    },
    "MSR017": {
        "name": "MultiRegionKmsReplicationOrFailoverDrift",
        "severity": "warning",
        "cwe": "CWE-693",
        "summary": "Tier-0 multi-region service lacks synchronized KMS multi-region primary/replica KEKs or exceeds failover RTO.",
        "remediation": "Configure multi-region KMS replica keys with matching key policy hash and automated failover drill verification.",
    },
    "MSR018": {
        "name": "TamperEvidentAuditLedgerOrRevocationSlaMissing",
        "severity": "warning",
        "cwe": "CWE-778",
        "summary": "Secrets rotation pipeline lacks HMAC-SHA256 hash-chained audit ledger or exceeds 15-minute compromise revocation SLA.",
        "remediation": "Append every rotation/lease/rewrap event into an HMAC-SHA256 chained ledger and enforce emergency revocation SLA <= 900s.",
    },
}

SECRET_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    ("AWS_ACCESS_KEY", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("PRIVATE_KEY_PEM", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("VAULT_TOKEN", re.compile(r"\b(?:hvs|hvb|s)\.[A-Za-z0-9_-]{20,}\b")),
    ("GCP_API_KEY", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("GENERIC_BEARER", re.compile(r"(?i)(?:password|secret|api_key|token)\s*[:=]\s*['\"]?[A-Za-z0-9/+_=.-]{20,}['\"]?")),
]

SAFE_CIPHERS = {"AES-256-GCM", "AES-256-GCM-SIV", "CHACHA20-POLY1305", "AES-256-CTR-HMAC-SHA256"}
WEAK_CIPHERS = {"AES-128-ECB", "AES-256-ECB", "DES", "3DES", "RC4", "AES-128-CBC", "NONE"}


@dataclass
class AuditFinding:
    rule_id: str
    severity: str
    cwe: str
    resource: str
    message: str
    remediation: str
    evidence: Dict[str, Any]


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    length = float(len(text))
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def scan_text_for_secrets(text: str, entropy_threshold: float = 4.3) -> List[Dict[str, Any]]:
    hits: List[Dict[str, Any]] = []
    for label, pat in SECRET_PATTERNS:
        for m in pat.finditer(text):
            hits.append({"type": label, "match_prefix": m.group(0)[:8] + "***"})
    for tok in re.findall(r"[A-Za-z0-9+/=_-]{28,}", text):
        if tok.startswith(("arn:", "projects/", "/subscriptions/", "vault:", "kms://")):
            continue
        ent = shannon_entropy(tok)
        if ent >= entropy_threshold:
            hits.append({"type": "HIGH_ENTROPY_TOKEN", "entropy": round(ent, 3), "length": len(tok)})
    return hits


def _add_finding(
    findings: List[AuditFinding],
    rule_id: str,
    resource: str,
    message: str,
    evidence: Optional[Dict[str, Any]] = None,
) -> None:
    meta = RULES[rule_id]
    findings.append(
        AuditFinding(
            rule_id=rule_id,
            severity=meta["severity"],
            cwe=meta["cwe"],
            resource=resource,
            message=message,
            remediation=meta["remediation"],
            evidence=evidence or {},
        )
    )


def audit_secrets_kms_config(cfg: Dict[str, Any]) -> Dict[str, Any]:
    """Run all 18 deterministic rules (MSR001-MSR018) on a multi-cloud secrets/Vault/KMS config."""
    findings: List[AuditFinding] = []
    env_name = str(cfg.get("environment", "prod"))

    # MSR001: Static long-lived cloud credentials
    for idx, cred in enumerate(cfg.get("cloud_credentials", [])):
        cname = str(cred.get("name", f"cred-{idx}"))
        auth_mode = str(cred.get("auth_mode", "static")).lower()
        ttl = int(cred.get("ttl_seconds", 86400 * 90))
        if auth_mode in ("static", "iam_access_key", "sa_json_key") or ttl > 3600:
            _add_finding(
                findings,
                "MSR001",
                f"cloud_credentials/{cname}",
                f"Credential '{cname}' uses auth_mode='{auth_mode}' with ttl={ttl}s (> 3600s OIDC ceiling).",
                {"auth_mode": auth_mode, "ttl_seconds": ttl},
            )

    # MSR002 & MSR010 & MSR011 & MSR015 & MSR017: KMS keys
    kek_env_map: Dict[str, set[str]] = {}
    for idx, key in enumerate(cfg.get("kms_keys", [])):
        kid = str(key.get("key_id", f"kms-{idx}"))
        rot_enabled = bool(key.get("auto_rotation_enabled", False))
        rot_days = int(key.get("rotation_period_days", 9999))
        if not rot_enabled or rot_days > 365 or rot_days <= 0:
            _add_finding(
                findings,
                "MSR002",
                f"kms_keys/{kid}",
                f"KMS KEK '{kid}' has auto_rotation={rot_enabled}, rotation_period_days={rot_days} (must be enabled and <= 365).",
                {"auto_rotation_enabled": rot_enabled, "rotation_period_days": rot_days},
            )

        # MSR010: KMS key policy
        for st_idx, stmt in enumerate(key.get("policy_statements", [])):
            effect = str(stmt.get("effect", "Allow"))
            principals = stmt.get("principals", [])
            actions = stmt.get("actions", [])
            conditions = stmt.get("conditions", {})
            if effect == "Allow" and ("*" in principals or ("kms:*" in actions and not conditions)):
                _add_finding(
                    findings,
                    "MSR010",
                    f"kms_keys/{kid}/policy[{st_idx}]",
                    f"KMS key policy statement on '{kid}' allows wildcard principal or unconstrained kms:*.",
                    {"principals": principals, "actions": actions, "has_conditions": bool(conditions)},
                )

        # MSR011: Cross-environment KEK isolation
        shared_envs = set(str(e).lower() for e in key.get("shared_environments", [env_name]))
        kek_env_map.setdefault(kid, set()).update(shared_envs)
        if len(kek_env_map[kid]) > 1 and ("prod" in kek_env_map[kid] or "production" in kek_env_map[kid]):
            _add_finding(
                findings,
                "MSR011",
                f"kms_keys/{kid}",
                f"KMS KEK '{kid}' is shared across production and non-production environments: {sorted(kek_env_map[kid])}.",
                {"shared_environments": sorted(kek_env_map[kid])},
            )

        # MSR015: Pending deletion window
        del_days = int(key.get("pending_deletion_window_days", 7))
        if del_days < 7:
            _add_finding(
                findings,
                "MSR015",
                f"kms_keys/{kid}",
                f"KMS KEK '{kid}' pending deletion window is {del_days} days (< 7 day minimum safety floor).",
                {"pending_deletion_window_days": del_days},
            )

        # MSR017: Multi-region replication for Tier-0 keys
        if bool(key.get("tier0_multi_region", False)):
            replicas = key.get("replica_regions", [])
            policy_sync = bool(key.get("replica_policy_hash_match", False))
            rto_sec = int(key.get("failover_rto_seconds", 9999))
            if not replicas or not policy_sync or rto_sec > 300:
                _add_finding(
                    findings,
                    "MSR017",
                    f"kms_keys/{kid}",
                    f"Tier-0 multi-region KEK '{kid}' has incomplete replica configuration or failover RTO {rto_sec}s > 300s.",
                    {"replicas": replicas, "policy_hash_match": policy_sync, "failover_rto_seconds": rto_sec},
                )

    # MSR003 & MSR004: Envelope encryption policies
    for idx, env_cfg in enumerate(cfg.get("envelope_configs", [])):
        ename = str(env_cfg.get("name", f"envelope-{idx}"))
        aad_fields = set(str(f) for f in env_cfg.get("aad_fields", []))
        dek_max_days = int(env_cfg.get("dek_rotation_days", 999))
        dek_max_ops = int(env_cfg.get("dek_max_encryptions", 10**12))
        if not {"tenant_id", "resource_uri"}.issubset(aad_fields) or dek_max_days > 30 or dek_max_ops > 2**20:
            _add_finding(
                findings,
                "MSR003",
                f"envelope_configs/{ename}",
                f"Envelope '{ename}' missing mandatory AAD fields (tenant_id, resource_uri) or DEK limits exceed safe bounds.",
                {"aad_fields": sorted(aad_fields), "dek_rotation_days": dek_max_days, "dek_max_encryptions": dek_max_ops},
            )

        cipher = str(env_cfg.get("cipher", "AES-128-ECB")).upper()
        nonce_mode = str(env_cfg.get("nonce_mode", "static")).lower()
        if cipher in WEAK_CIPHERS or cipher not in SAFE_CIPHERS or nonce_mode not in ("csprng_96bit", "hkdf_counter_unique", "siv"):
            _add_finding(
                findings,
                "MSR004",
                f"envelope_configs/{ename}",
                f"Envelope '{ename}' uses weak cipher '{cipher}' or unsafe nonce_mode '{nonce_mode}'.",
                {"cipher": cipher, "nonce_mode": nonce_mode},
            )

    # MSR005, MSR006, MSR007, MSR012, MSR016: Vault cluster controls
    vault = cfg.get("vault", {})
    if vault:
        if bool(vault.get("root_token_active", False)) or int(vault.get("active_root_tokens", 0)) > 0:
            _add_finding(
                findings,
                "MSR005",
                "vault/root_tokens",
                "Active Vault root token detected in production cluster.",
                {"root_token_active": vault.get("root_token_active"), "active_root_tokens": vault.get("active_root_tokens", 0)},
            )

        auto_unseal = bool(vault.get("auto_unseal_kms_enabled", False))
        shares = int(vault.get("recovery_shares", 0))
        thresh = int(vault.get("recovery_threshold", 0))
        if not auto_unseal or shares < 5 or thresh < 3 or thresh > shares:
            _add_finding(
                findings,
                "MSR006",
                "vault/seal",
                f"Vault seal misconfigured: auto_unseal={auto_unseal}, shares={shares}, threshold={thresh}.",
                {"auto_unseal_kms_enabled": auto_unseal, "recovery_shares": shares, "recovery_threshold": thresh},
            )

        for eng_idx, eng in enumerate(vault.get("dynamic_engines", [])):
            epath = str(eng.get("path", f"engine-{eng_idx}"))
            def_ttl = int(eng.get("default_ttl_seconds", 99999))
            max_ttl = int(eng.get("max_ttl_seconds", 999999))
            if def_ttl > 3600 or max_ttl > 86400 or def_ttl <= 0 or max_ttl < def_ttl:
                _add_finding(
                    findings,
                    "MSR007",
                    f"vault/dynamic_engines/{epath}",
                    f"Dynamic engine '{epath}' TTL out of bounds: default={def_ttl}s (<=3600), max={max_ttl}s (<=86400).",
                    {"default_ttl_seconds": def_ttl, "max_ttl_seconds": max_ttl},
                )

        audit_devs = vault.get("audit_devices", [])
        raw_log = bool(vault.get("log_raw_secrets", False))
        hmac_acc = bool(vault.get("hmac_accessor", True))
        if len(audit_devs) < 2 or raw_log or not hmac_acc:
            _add_finding(
                findings,
                "MSR012",
                "vault/audit_devices",
                f"Vault audit logging weak: devices={len(audit_devs)} (<2), log_raw={raw_log}, hmac_accessor={hmac_acc}.",
                {"device_count": len(audit_devs), "log_raw_secrets": raw_log, "hmac_accessor": hmac_acc},
            )

        tls_ver = str(vault.get("tls_min_version", "1.0"))
        mtls_req = bool(vault.get("mtls_required", False))
        http_allowed = bool(vault.get("allow_plaintext_http", False))
        if http_allowed or tls_ver not in ("1.3", "TLS1.3") or not mtls_req:
            _add_finding(
                findings,
                "MSR016",
                "vault/tls",
                f"Vault transport insecure: allow_http={http_allowed}, tls_min={tls_ver}, mtls={mtls_req}.",
                {"allow_plaintext_http": http_allowed, "tls_min_version": tls_ver, "mtls_required": mtls_req},
            )

    # MSR008 & MSR015: Secret rotation policies
    for idx, rot in enumerate(cfg.get("rotation_policies", [])):
        rname = str(rot.get("name", f"rotation-{idx}"))
        strategy = str(rot.get("strategy", "single_slot")).lower()
        grace = int(rot.get("overlap_grace_seconds", 0))
        health_chk = bool(rot.get("verify_health_before_promote", False))
        if strategy != "dual_slot" or grace < 300 or not health_chk:
            _add_finding(
                findings,
                "MSR008",
                f"rotation_policies/{rname}",
                f"Rotation policy '{rname}' lacks zero-downtime dual-slot rollover (strategy={strategy}, grace={grace}s, health_check={health_chk}).",
                {"strategy": strategy, "overlap_grace_seconds": grace, "verify_health_before_promote": health_chk},
            )
        versions_kept = int(rot.get("retained_versions", 1))
        if versions_kept < 2:
            _add_finding(
                findings,
                "MSR015",
                f"rotation_policies/{rname}",
                f"Rotation policy '{rname}' retains only {versions_kept} version(s) (< 2 rollback minimum).",
                {"retained_versions": versions_kept},
            )

    # MSR009: Hardcoded secrets in inline manifests
    for idx, snippet in enumerate(cfg.get("manifest_snippets", [])):
        mpath = str(snippet.get("path", f"manifest-{idx}"))
        content = str(snippet.get("content", ""))
        hits = scan_text_for_secrets(content)
        if hits:
            _add_finding(
                findings,
                "MSR009",
                f"manifests/{mpath}",
                f"Detected {len(hits)} hardcoded secret/high-entropy token pattern(s) in '{mpath}'.",
                {"hits": hits[:5]},
            )

    # MSR013: Kubernetes secrets & etcd KMS v2
    k8s = cfg.get("kubernetes", {})
    if k8s:
        etcd_kms = str(k8s.get("etcd_encryption_provider", "identity")).lower()
        csi_tmpfs = bool(k8s.get("csi_tmpfs_only", False))
        plaintext_env = bool(k8s.get("plaintext_secret_env_mounts", False))
        if etcd_kms != "kmsv2" or not csi_tmpfs or plaintext_env:
            _add_finding(
                findings,
                "MSR013",
                "kubernetes/secrets",
                f"Kubernetes secret hygiene violated: etcd={etcd_kms}, csi_tmpfs={csi_tmpfs}, plaintext_env={plaintext_env}.",
                {"etcd_encryption_provider": etcd_kms, "csi_tmpfs_only": csi_tmpfs, "plaintext_secret_env_mounts": plaintext_env},
            )

    # MSR014: Break-glass elevation controls
    bg = cfg.get("break_glass", {})
    if bg:
        approvers = int(bg.get("min_approvers", 0))
        ticket_req = bool(bg.get("require_change_ticket", False))
        bg_ttl = int(bg.get("max_session_seconds", 86400))
        if approvers < 2 or not ticket_req or bg_ttl > 3600 or bg_ttl <= 0:
            _add_finding(
                findings,
                "MSR014",
                "break_glass/policy",
                f"Break-glass control weak: min_approvers={approvers} (>=2), ticket={ticket_req}, max_ttl={bg_ttl}s (<=3600).",
                {"min_approvers": approvers, "require_change_ticket": ticket_req, "max_session_seconds": bg_ttl},
            )

    # MSR018: Tamper-evident audit ledger & compromise revocation SLA
    gov = cfg.get("governance", {})
    if gov:
        ledger_hmac = bool(gov.get("hmac_chained_audit_ledger", False))
        rev_sla = int(gov.get("compromise_revocation_sla_seconds", 99999))
        if not ledger_hmac or rev_sla > 900 or rev_sla <= 0:
            _add_finding(
                findings,
                "MSR018",
                "governance/audit_and_revocation",
                f"Governance invariant failed: hmac_ledger={ledger_hmac}, revocation_sla={rev_sla}s (<=900).",
                {"hmac_chained_audit_ledger": ledger_hmac, "compromise_revocation_sla_seconds": rev_sla},
            )

    errors = sum(1 for f in findings if f.severity == "error")
    warnings = sum(1 for f in findings if f.severity == "warning")
    score = max(0, 100 - errors * 10 - warnings * 4)
    return {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "environment": env_name,
        "score": score,
        "decision": "PASS" if errors == 0 else "FAIL",
        "summary": {
            "total_rules": len(RULES),
            "total_findings": len(findings),
            "errors": errors,
            "warnings": warnings,
        },
        "findings": [asdict(f) for f in findings],
    }


def export_sarif(report: Dict[str, Any]) -> Dict[str, Any]:
    """Convert audit report to deterministic OASIS SARIF 2.1.0 JSON."""
    sarif_rules = []
    for rid in sorted(RULES.keys()):
        meta = RULES[rid]
        sarif_rules.append({
            "id": rid,
            "name": meta["name"],
            "shortDescription": {"text": meta["summary"]},
            "help": {"text": meta["remediation"]},
            "defaultConfiguration": {"level": meta["severity"]},
            "properties": {"cwe": meta["cwe"], "tags": ["security", "secrets", "kms", "vault"]},
        })

    results = []
    for f in report["findings"]:
        results.append({
            "ruleId": f["rule_id"],
            "level": f["severity"],
            "message": {"text": f"{f['message']} Remediation: {f['remediation']}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f["resource"]},
                    },
                    "logicalLocations": [
                        {"fullyQualifiedName": f["resource"], "kind": "resource"}
                    ],
                }
            ],
            "properties": {"cwe": f["cwe"], "evidence": f["evidence"]},
        })

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "informationUri": "https://laabe-studio.pages.dev/",
                        "rules": sarif_rules,
                    }
                },
                "results": results,
            }
        ],
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Multi-Cloud Secrets, Vault & KMS Envelope Auditor (MSR001-MSR018)")
    parser.add_argument("--list-rules", action="store_true", help="List all 18 MSR rules")
    parser.add_argument("--audit", type=str, help="Path to JSON configuration bundle")
    parser.add_argument("--format", choices=("json", "sarif"), default="json")
    args = parser.parse_args(argv)

    if args.list_rules:
        print(json.dumps(RULES, indent=2, sort_keys=True))
        return 0
    if not args.audit:
        parser.error("Provide --audit <config.json> or --list-rules")
    with open(args.audit, "r", encoding="utf-8") as fh:
        cfg = json.load(fh)
    report = audit_secrets_kms_config(cfg)
    output = export_sarif(report) if args.format == "sarif" else report
    print(json.dumps(output, indent=2, sort_keys=True))
    return 0 if report["decision"] == "PASS" else 2


if __name__ == "__main__":
    sys.exit(main())
