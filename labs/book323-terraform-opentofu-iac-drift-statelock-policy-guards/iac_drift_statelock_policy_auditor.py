#!/usr/bin/env python3
"""
Book 323 (Lab #114) — Terraform & OpenTofu IaC Drift, State Locking & Policy Guards
Static Configuration & Plan Auditor (18 Rules: IAC001-IAC018) + OASIS SARIF 2.1.0

Zero third-party dependencies (Python 3.11+ stdlib only).
Companion to LS-207 ($29) — Terraform & OpenTofu IaC Drift, StateLock & Policy Guard Pro Kit.
MIT License | Laabe Studio (QuanTong Master Inc.)
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

TOOL_NAME = "Laabe Studio IaC Drift, StateLock & Policy Guard Auditor (Book 323 / Lab #114)"
TOOL_VERSION = "2.26.0"

SEVERITY_WEIGHTS: Dict[str, int] = {
    "CRITICAL": 18,
    "HIGH": 11,
    "MEDIUM": 6,
    "LOW": 3,
}

SARIF_LEVEL_MAP: Dict[str, str] = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
}

PROTECTED_STATEFUL_TYPES = frozenset({
    "aws_db_instance",
    "aws_rds_cluster",
    "aws_s3_bucket",
    "aws_kms_key",
    "aws_vpc",
    "aws_eks_cluster",
    "aws_dynamodb_table",
    "google_sql_database_instance",
    "google_storage_bucket",
    "google_kms_crypto_key",
    "azurerm_mssql_database",
    "azurerm_storage_account",
    "azurerm_key_vault",
})

SECRET_VALUE_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_pat", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b")),
    ("private_key_pem", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("stripe_live_key", re.compile(r"\bsk_live_[0-9a-zA-Z]{16,}\b")),
    ("generic_secret_assign", re.compile(r"(?i)(?:password|secret_key|api_token|client_secret)\s*[:=]\s*['\"][^'\"$\{]{8,}['\"]")),
)

RULE_CATALOG: Dict[str, Dict[str, str]] = {
    "IAC001": {
        "name": "RemoteStateBackendRequired",
        "severity": "CRITICAL",
        "cwe": "CWE-668",
        "short": "Remote state backend mandatory (ban local terraform.tfstate)",
        "remediation": "Configure an encrypted remote backend (s3, gcs, azurerm, or remote) and eliminate local state files.",
    },
    "IAC002": {
        "name": "StateEncryptionAtRestRequired",
        "severity": "CRITICAL",
        "cwe": "CWE-311",
        "short": "State backend KMS encryption or OpenTofu client-side encryption mandatory",
        "remediation": "Enable server-side KMS CMK encryption (encrypt = true, kms_key_id) and/or OpenTofu client-side AES-GCM state encryption.",
    },
    "IAC003": {
        "name": "DistributedStateLockingEnforced",
        "severity": "CRITICAL",
        "cwe": "CWE-362",
        "short": "Distributed state locking required and -lock=false banned",
        "remediation": "Configure DynamoDB lock table or S3 native lockfile (use_lockfile = true) and forbid -lock=false in CI.",
    },
    "IAC004": {
        "name": "StateBucketVersioningAndObjectLock",
        "severity": "HIGH",
        "cwe": "CWE-693",
        "short": "State storage versioning and WORM/MFA delete protection required",
        "remediation": "Enable bucket versioning, object lock or MFA delete, and >= 90-day noncurrent version retention on state storage.",
    },
    "IAC005": {
        "name": "ZeroPlaintextSecretsInStateOrVars",
        "severity": "CRITICAL",
        "cwe": "CWE-798",
        "short": "No hardcoded secrets in HCL/tfvars and sensitive = true on secret vars/outputs",
        "remediation": "Remove hardcoded credentials, mark secret variables/outputs sensitive = true, and fetch secrets via ephemeral blocks or KMS/Secrets Manager.",
    },
    "IAC006": {
        "name": "ProviderAndModuleExactPinning",
        "severity": "HIGH",
        "cwe": "CWE-829",
        "short": "Exact provider/module version pinning and .terraform.lock.hcl SHA-256 verification required",
        "remediation": "Pin exact semantic versions or immutable commit SHAs for modules/providers and commit verified .terraform.lock.hcl hashes.",
    },
    "IAC007": {
        "name": "DestructivePlanBlastRadiusGuard",
        "severity": "CRITICAL",
        "cwe": "CWE-284",
        "short": "Bound destructive plan actions (<= 5) and require dual approval for Tier-0 deletions",
        "remediation": "Gate plans with > 5 deletions/replacements or any Tier-0 stateful resource destruction behind dual-approval break-glass checks.",
    },
    "IAC008": {
        "name": "ContinuousDriftDetectionSLA",
        "severity": "HIGH",
        "cwe": "CWE-1188",
        "short": "Automated drift detection cadence <= 24h and block apply on unresolved critical drift",
        "remediation": "Schedule read-only refresh-only drift checks every <= 24 hours and fail-closed on unresolved critical out-of-band drift.",
    },
    "IAC009": {
        "name": "PlanToApplyCryptographicBinding",
        "severity": "CRITICAL",
        "cwe": "CWE-345",
        "short": "Apply must verify SHA-256 digest of reviewed plan artifact (TTL <= 3600s, ban -auto-approve)",
        "remediation": "Save plan artifacts with SHA-256 attestation, enforce <= 3600s TTL, and ban blind terraform apply -auto-approve on prod.",
    },
    "IAC010": {
        "name": "OidcPlanApplyRoleSeparation",
        "severity": "CRITICAL",
        "cwe": "CWE-269",
        "short": "Separate read-only plan role from protected apply role via short-lived OIDC",
        "remediation": "Use distinct read-only plan and protected-branch apply roles with OIDC federation; eliminate static cloud CI keys.",
    },
    "IAC011": {
        "name": "PolicyAsCodeAdmissionGate",
        "severity": "HIGH",
        "cwe": "CWE-863",
        "short": "Mandatory fail-closed OPA/Rego or Cedar Policy-as-Code evaluation prior to apply",
        "remediation": "Run deterministic OPA/Cedar/native policy checks on plan JSON and fail closed on policy engine errors or violations.",
    },
    "IAC012": {
        "name": "PreventDestroyLifecycleOnStatefulResources",
        "severity": "HIGH",
        "cwe": "CWE-404",
        "short": "Tier-0 stateful resources must declare lifecycle { prevent_destroy = true }",
        "remediation": "Add lifecycle { prevent_destroy = true } to databases, KMS keys, audit buckets, and production VPCs.",
    },
    "IAC013": {
        "name": "EnvironmentStateIsolation",
        "severity": "HIGH",
        "cwe": "CWE-653",
        "short": "Strict per-environment backend isolation (ban shared prod/non-prod state or default workspace)",
        "remediation": "Isolate production state into a dedicated account/bucket/key and ban the default workspace in production pipelines.",
    },
    "IAC014": {
        "name": "BanArbitraryProvisioners",
        "severity": "MEDIUM",
        "cwe": "CWE-78",
        "short": "Ban local-exec/remote-exec shell provisioners and unverified external data sources",
        "remediation": "Replace local-exec/remote-exec provisioners with declarative providers, cloud-init templates, or immutable image builds.",
    },
    "IAC015": {
        "name": "FinOpsPlanCostDeltaGuard",
        "severity": "MEDIUM",
        "cwe": "CWE-770",
        "short": "Enforce monthly FinOps cost-delta ceiling (<= $2,500 or <= 20%) on automated plans",
        "remediation": "Evaluate estimated monthly cost deltas before apply and require FinOps sign-off above $2,500/mo or +20%.",
    },
    "IAC016": {
        "name": "StateStorageLeastPrivilegeAndNetworkGuard",
        "severity": "HIGH",
        "cwe": "CWE-732",
        "short": "Block public access and require TLS-only / VPC endpoint access on state storage",
        "remediation": "Enable Block Public Access, enforce aws:SecureTransport = true, and restrict state bucket policies to CI OIDC roles.",
    },
    "IAC017": {
        "name": "EphemeralAndWriteOnlySecrets",
        "severity": "MEDIUM",
        "cwe": "CWE-312",
        "short": "Use ephemeral resources or write-only attributes for rotated credentials",
        "remediation": "Adopt Terraform 1.10+/OpenTofu 1.8+ ephemeral blocks or write-only attributes so rotated credentials never persist in state.",
    },
    "IAC018": {
        "name": "FailClosedAdmissionAndHmacLedger",
        "severity": "HIGH",
        "cwe": "CWE-778",
        "short": "Fail-closed admission control and HMAC-SHA256 tamper-evident audit ledger required",
        "remediation": "Configure CI admission gates to fail closed on parser/network errors and record every plan/apply in an HMAC-chained ledger.",
    },
}


@dataclass(frozen=True)
class AuditFinding:
    rule_id: str
    severity: str
    cwe: str
    message: str
    location: str
    remediation: str

    def to_dict(self) -> Dict[str, str]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "cwe": self.cwe,
            "message": self.message,
            "location": self.location,
            "remediation": self.remediation,
        }


@dataclass
class AuditReport:
    score: int
    passed: bool
    findings: List[AuditFinding] = field(default_factory=list)
    rules_evaluated: int = 18
    config_fingerprint: str = ""

    def severity_counts(self) -> Dict[str, int]:
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tool": TOOL_NAME,
            "version": TOOL_VERSION,
            "score": self.score,
            "passed": self.passed,
            "rules_evaluated": self.rules_evaluated,
            "config_fingerprint": self.config_fingerprint,
            "severity_counts": self.severity_counts(),
            "findings": [f.to_dict() for f in self.findings],
        }


def _add_finding(findings: List[AuditFinding], rule_id: str, message: str, location: str) -> None:
    meta = RULE_CATALOG[rule_id]
    findings.append(
        AuditFinding(
            rule_id=rule_id,
            severity=meta["severity"],
            cwe=meta["cwe"],
            message=message,
            location=location,
            remediation=meta["remediation"],
        )
    )


def _scan_for_secrets(obj: Any, path: str = "root") -> List[Tuple[str, str]]:
    hits: List[Tuple[str, str]] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            hits.extend(_scan_for_secrets(v, f"{path}.{k}"))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            hits.extend(_scan_for_secrets(item, f"{path}[{idx}]"))
    elif isinstance(obj, str):
        for label, pat in SECRET_VALUE_PATTERNS:
            if pat.search(obj):
                hits.append((label, path))
    return hits


def audit_iac_config(config: Dict[str, Any]) -> AuditReport:
    """
    Evaluate a Terraform/OpenTofu project governance manifest against IAC001-IAC018.
    Fail-closed on non-dict or malformed root payloads.
    """
    if not isinstance(config, dict):
        findings: List[AuditFinding] = []
        _add_finding(findings, "IAC018", "Malformed non-dictionary IaC config rejected fail-closed.", "root")
        return AuditReport(score=0, passed=False, findings=findings, config_fingerprint="invalid")

    canonical = json.dumps(config, sort_keys=True, separators=(",", ":")).encode("utf-8")
    fingerprint = hashlib.sha256(canonical).hexdigest()[:16]
    findings = []

    backend = config.get("backend") if isinstance(config.get("backend"), dict) else {}
    ci = config.get("ci_pipeline") if isinstance(config.get("ci_pipeline"), dict) else {}
    plan = config.get("plan_summary") if isinstance(config.get("plan_summary"), dict) else {}
    drift = config.get("drift_policy") if isinstance(config.get("drift_policy"), dict) else {}
    policy_gate = config.get("policy_gate") if isinstance(config.get("policy_gate"), dict) else {}
    finops = config.get("finops") if isinstance(config.get("finops"), dict) else {}
    audit_cfg = config.get("audit_ledger") if isinstance(config.get("audit_ledger"), dict) else {}

    # IAC001: Remote state backend required
    backend_type = str(backend.get("type", "local")).strip().lower()
    if backend_type not in {"s3", "gcs", "azurerm", "remote", "cos", "oss", "pg"}:
        _add_finding(
            findings,
            "IAC001",
            f"Unsupported or local backend type '{backend_type}' exposes state on developer laptops.",
            "backend.type",
        )

    # IAC002: State encryption at rest (KMS or OpenTofu client-side encryption)
    kms_encrypted = bool(backend.get("encrypt")) and bool(str(backend.get("kms_key_id", "")).strip())
    client_encrypted = bool(backend.get("client_side_encryption")) and str(backend.get("encryption_method", "")).lower() in {
        "aes_gcm",
        "aws_kms_aes_gcm",
        "gcp_kms_aes_gcm",
    }
    if not (kms_encrypted or client_encrypted):
        _add_finding(
            findings,
            "IAC002",
            "Remote state lacks KMS CMK encryption or OpenTofu client-side AES-GCM encryption.",
            "backend.encrypt",
        )

    # IAC003: Distributed state locking enforced
    lock_mechanism = str(backend.get("lock_mechanism", "")).strip().lower()
    allow_lock_bypass = bool(ci.get("allow_lock_false", False))
    if lock_mechanism not in {"dynamodb", "s3_native_lockfile", "gcs_generation", "azure_blob_lease", "postgres_advisory"}:
        _add_finding(
            findings,
            "IAC003",
            f"Distributed state locking missing or invalid ('{lock_mechanism or 'none'}').",
            "backend.lock_mechanism",
        )
    if allow_lock_bypass:
        _add_finding(
            findings,
            "IAC003",
            "CI pipeline permits '-lock=false', risking concurrent state corruption.",
            "ci_pipeline.allow_lock_false",
        )

    # IAC004: State bucket versioning & WORM / MFA delete
    versioning = bool(backend.get("versioning_enabled", False))
    retention_days = int(backend.get("noncurrent_retention_days", 0) or 0)
    tamper_guard = bool(backend.get("object_lock_enabled", False)) or bool(backend.get("mfa_delete_enabled", False))
    if not versioning or retention_days < 90 or not tamper_guard:
        _add_finding(
            findings,
            "IAC004",
            f"State storage rollback guard weak (versioning={versioning}, retention={retention_days}d, tamper_guard={tamper_guard}).",
            "backend.versioning_enabled",
        )

    # IAC005: Zero plaintext secrets & sensitive = true
    secret_hits = _scan_for_secrets(config)
    for label, loc in secret_hits:
        _add_finding(
            findings,
            "IAC005",
            f"Hardcoded secret pattern '{label}' detected in IaC configuration.",
            loc,
        )
    variables = config.get("variables", [])
    if isinstance(variables, list):
        for idx, var in enumerate(variables):
            if isinstance(var, dict):
                vname = str(var.get("name", "")).lower()
                if any(tok in vname for tok in ("secret", "password", "token", "private_key", "api_key")):
                    if not bool(var.get("sensitive", False)):
                        _add_finding(
                            findings,
                            "IAC005",
                            f"Sensitive variable '{var.get('name')}' is missing sensitive = true.",
                            f"variables[{idx}]",
                        )
    outputs = config.get("outputs", [])
    if isinstance(outputs, list):
        for idx, out in enumerate(outputs):
            if isinstance(out, dict):
                oname = str(out.get("name", "")).lower()
                if any(tok in oname for tok in ("secret", "password", "token", "private_key", "connection_string")):
                    if not bool(out.get("sensitive", False)):
                        _add_finding(
                            findings,
                            "IAC005",
                            f"Sensitive output '{out.get('name')}' is missing sensitive = true.",
                            f"outputs[{idx}]",
                        )

    # IAC006: Provider & module pinning + lockfile verification
    lockfile_verified = bool(config.get("lockfile_sha256_verified", False))
    if not lockfile_verified:
        _add_finding(
            findings,
            "IAC006",
            ".terraform.lock.hcl SHA-256 verification is disabled or missing.",
            "lockfile_sha256_verified",
        )
    providers = config.get("providers", [])
    if isinstance(providers, list):
        for idx, prov in enumerate(providers):
            if isinstance(prov, dict):
                constraint = str(prov.get("version", "")).strip()
                if not re.fullmatch(r"(?:=\s*)?\d+\.\d+\.\d+", constraint):
                    _add_finding(
                        findings,
                        "IAC006",
                        f"Provider '{prov.get('name')}' uses floating constraint '{constraint}' instead of exact pin.",
                        f"providers[{idx}].version",
                    )
    modules = config.get("modules", [])
    if isinstance(modules, list):
        for idx, mod in enumerate(modules):
            if isinstance(mod, dict):
                src = str(mod.get("source", ""))
                ver = str(mod.get("version", "")).strip()
                pinned_sha = bool(re.search(r"ref=[0-9a-f]{40}\b", src))
                pinned_semver = bool(re.fullmatch(r"\d+\.\d+\.\d+", ver))
                if not (pinned_sha or pinned_semver):
                    _add_finding(
                        findings,
                        "IAC006",
                        f"Module '{mod.get('name')}' lacks exact semver or 40-char immutable git commit SHA.",
                        f"modules[{idx}]",
                    )

    # IAC007: Destructive plan blast-radius guard
    destroy_count = int(plan.get("destroy_count", 0) or 0)
    replace_count = int(plan.get("replace_count", 0) or 0)
    destructive_total = destroy_count + replace_count
    dual_approved = bool(plan.get("dual_approval_verified", False))
    affected_types = [str(t) for t in plan.get("destructive_resource_types", []) if isinstance(t, str)]
    tier0_hits = [t for t in affected_types if t in PROTECTED_STATEFUL_TYPES]
    if destructive_total > 5 and not dual_approved:
        _add_finding(
            findings,
            "IAC007",
            f"Plan contains {destructive_total} destructive actions (> 5) without verified dual approval.",
            "plan_summary.destroy_count",
        )
    if tier0_hits and not dual_approved:
        _add_finding(
            findings,
            "IAC007",
            f"Plan destroys/replaces protected Tier-0 stateful resource(s) {tier0_hits} without dual approval.",
            "plan_summary.destructive_resource_types",
        )

    # IAC008: Continuous drift detection SLA
    drift_enabled = bool(drift.get("scheduled_enabled", False))
    drift_interval = int(drift.get("interval_hours", 999) or 999)
    unresolved_critical = int(drift.get("unresolved_critical_drifts", 0) or 0)
    block_on_drift = bool(drift.get("block_apply_on_critical_drift", False))
    if not drift_enabled or drift_interval <= 0 or drift_interval > 24:
        _add_finding(
            findings,
            "IAC008",
            f"Scheduled drift detection disabled or exceeds 24h SLA (enabled={drift_enabled}, interval={drift_interval}h).",
            "drift_policy.interval_hours",
        )
    if unresolved_critical > 0 or not block_on_drift:
        _add_finding(
            findings,
            "IAC008",
            f"Unresolved critical drift ({unresolved_critical}) or block_apply_on_critical_drift={block_on_drift}.",
            "drift_policy.block_apply_on_critical_drift",
        )

    # IAC009: Plan-to-Apply cryptographic artifact binding
    plan_digest = str(ci.get("plan_artifact_sha256", "")).strip()
    plan_ttl = int(ci.get("plan_ttl_seconds", 99999) or 99999)
    auto_approve = bool(ci.get("blind_auto_approve", False))
    if not re.fullmatch(r"[0-9a-fA-F]{64}", plan_digest):
        _add_finding(
            findings,
            "IAC009",
            "Apply job is not cryptographically bound to a SHA-256 plan artifact digest.",
            "ci_pipeline.plan_artifact_sha256",
        )
    if plan_ttl <= 0 or plan_ttl > 3600:
        _add_finding(
            findings,
            "IAC009",
            f"Plan artifact TTL {plan_ttl}s exceeds strict 3600s staleness ceiling.",
            "ci_pipeline.plan_ttl_seconds",
        )
    if auto_approve:
        _add_finding(
            findings,
            "IAC009",
            "Blind '-auto-approve' without saved reviewed plan artifact is prohibited.",
            "ci_pipeline.blind_auto_approve",
        )

    # IAC010: Separate OIDC plan vs apply roles
    oidc_enabled = bool(ci.get("oidc_federation_enabled", False))
    static_ci_keys = bool(ci.get("uses_static_cloud_keys", False))
    plan_role = str(ci.get("plan_role_arn", "")).strip()
    apply_role = str(ci.get("apply_role_arn", "")).strip()
    if not oidc_enabled or static_ci_keys:
        _add_finding(
            findings,
            "IAC010",
            f"CI must use short-lived OIDC federation without static cloud keys (oidc={oidc_enabled}, static_keys={static_ci_keys}).",
            "ci_pipeline.oidc_federation_enabled",
        )
    if not plan_role or not apply_role or plan_role == apply_role:
        _add_finding(
            findings,
            "IAC010",
            "CI must enforce distinct read-only plan role and protected apply role.",
            "ci_pipeline.plan_role_arn",
        )

    # IAC011: Policy-as-Code admission gate
    pa_enabled = bool(policy_gate.get("enabled", False))
    pa_engine = str(policy_gate.get("engine", "")).strip().lower()
    pa_fail_closed = bool(policy_gate.get("fail_closed", False))
    pa_violations = int(policy_gate.get("blocking_violations", 0) or 0)
    if not pa_enabled or pa_engine not in {"opa", "rego", "cedar", "sentinel", "native_policy_gate"} or not pa_fail_closed:
        _add_finding(
            findings,
            "IAC011",
            f"Fail-closed Policy-as-Code gate not enforced (enabled={pa_enabled}, engine='{pa_engine}', fail_closed={pa_fail_closed}).",
            "policy_gate.enabled",
        )
    if pa_violations > 0:
        _add_finding(
            findings,
            "IAC011",
            f"Policy-as-Code gate reported {pa_violations} unresolved blocking violation(s).",
            "policy_gate.blocking_violations",
        )

    # IAC012: prevent_destroy on stateful resources
    resources = config.get("stateful_resources", [])
    if isinstance(resources, list):
        for idx, res in enumerate(resources):
            if isinstance(res, dict):
                rtype = str(res.get("type", ""))
                if rtype in PROTECTED_STATEFUL_TYPES and not bool(res.get("prevent_destroy", False)):
                    _add_finding(
                        findings,
                        "IAC012",
                        f"Tier-0 resource '{res.get('address', rtype)}' missing lifecycle prevent_destroy = true.",
                        f"stateful_resources[{idx}]",
                    )

    # IAC013: Environment & workspace state isolation
    env_name = str(config.get("environment", "")).strip().lower()
    workspace = str(config.get("workspace", "default")).strip().lower()
    shared_state = bool(backend.get("shared_across_environments", False))
    if shared_state:
        _add_finding(
            findings,
            "IAC013",
            "State backend is shared across multiple environments (prod/staging/dev blast-radius violation).",
            "backend.shared_across_environments",
        )
    if env_name in {"prod", "production"} and workspace == "default":
        _add_finding(
            findings,
            "IAC013",
            "Production environment must not use the implicit 'default' workspace.",
            "workspace",
        )

    # IAC014: Ban arbitrary shell provisioners & external data sources
    prov_count = int(config.get("shell_provisioner_count", 0) or 0)
    ext_unverified = int(config.get("unverified_external_data_sources", 0) or 0)
    if prov_count > 0 or ext_unverified > 0:
        _add_finding(
            findings,
            "IAC014",
            f"Found {prov_count} local/remote-exec provisioner(s) and {ext_unverified} unverified external data source(s).",
            "shell_provisioner_count",
        )

    # IAC015: FinOps plan cost-delta guard
    monthly_delta = float(finops.get("monthly_cost_delta_usd", 0.0) or 0.0)
    pct_delta = float(finops.get("monthly_cost_delta_pct", 0.0) or 0.0)
    finops_approved = bool(finops.get("finops_approved", False))
    if (monthly_delta > 2500.0 or pct_delta > 20.0) and not finops_approved:
        _add_finding(
            findings,
            "IAC015",
            f"Monthly cost delta (+${monthly_delta:.2f} / +{pct_delta:.1f}%) exceeds FinOps ceiling without sign-off.",
            "finops.monthly_cost_delta_usd",
        )

    # IAC016: State storage least-privilege & network guard
    pub_blocked = bool(backend.get("block_public_access", False))
    tls_only = bool(backend.get("enforce_tls_only", False))
    vpc_restricted = bool(backend.get("vpc_endpoint_restricted", False))
    if not (pub_blocked and tls_only and vpc_restricted):
        _add_finding(
            findings,
            "IAC016",
            f"State storage network/ACL hardening incomplete (public_blocked={pub_blocked}, tls={tls_only}, vpce={vpc_restricted}).",
            "backend.block_public_access",
        )

    # IAC017: Ephemeral values & write-only attributes
    ephemeral_ok = bool(config.get("ephemeral_or_write_only_secrets", False))
    if not ephemeral_ok:
        _add_finding(
            findings,
            "IAC017",
            "Rotated credentials do not use ephemeral resources or write-only attributes.",
            "ephemeral_or_write_only_secrets",
        )

    # IAC018: Fail-closed CI admission & HMAC ledger
    fail_closed_ci = bool(audit_cfg.get("fail_closed_on_error", False))
    hmac_ledger = bool(audit_cfg.get("hmac_ledger_enabled", False))
    if not (fail_closed_ci and hmac_ledger):
        _add_finding(
            findings,
            "IAC018",
            f"Fail-closed admission or HMAC audit ledger disabled (fail_closed={fail_closed_ci}, hmac_ledger={hmac_ledger}).",
            "audit_ledger.hmac_ledger_enabled",
        )

    penalty = sum(SEVERITY_WEIGHTS.get(f.severity, 5) for f in findings)
    score = max(0, 100 - penalty)
    has_blocking = any(f.severity in {"CRITICAL", "HIGH"} for f in findings)
    return AuditReport(
        score=score,
        passed=(not has_blocking and len(findings) == 0),
        findings=findings,
        rules_evaluated=len(RULE_CATALOG),
        config_fingerprint=fingerprint,
    )


def build_sarif_report(report: AuditReport, artifact_uri: str = "iac_governance_manifest.json") -> Dict[str, Any]:
    """Build an OASIS SARIF 2.1.0 compliant JSON object from an AuditReport."""
    rules_meta = []
    for rid in sorted(RULE_CATALOG.keys()):
        meta = RULE_CATALOG[rid]
        rules_meta.append(
            {
                "id": rid,
                "name": meta["name"],
                "shortDescription": {"text": meta["short"]},
                "help": {"text": meta["remediation"]},
                "properties": {
                    "security-severity": "9.5" if meta["severity"] == "CRITICAL" else "7.5" if meta["severity"] == "HIGH" else "5.0",
                    "tags": ["iac", "terraform", "opentofu", "devsecops", meta["cwe"]],
                },
            }
        )

    results = []
    for f in report.findings:
        results.append(
            {
                "ruleId": f.rule_id,
                "level": SARIF_LEVEL_MAP.get(f.severity, "warning"),
                "message": {"text": f"{f.message} Remediation: {f.remediation}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": artifact_uri},
                            "region": {"startLine": 1},
                        },
                        "logicalLocations": [{"fullyQualifiedName": f.location}],
                    }
                ],
                "properties": {"cwe": f.cwe, "severity": f.severity},
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "informationUri": "https://github.com/himanny607-boop/laabe-studio-devsecops-book-labs",
                        "rules": rules_meta,
                    }
                },
                "results": results,
            }
        ],
    }


def sample_hardened_config() -> Dict[str, Any]:
    """Reference 100/100 hardened Terraform/OpenTofu governance manifest."""
    return {
        "environment": "production",
        "workspace": "prod-us-east-1",
        "lockfile_sha256_verified": True,
        "shell_provisioner_count": 0,
        "unverified_external_data_sources": 0,
        "ephemeral_or_write_only_secrets": True,
        "backend": {
            "type": "s3",
            "encrypt": True,
            "kms_key_id": "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab",
            "client_side_encryption": True,
            "encryption_method": "aws_kms_aes_gcm",
            "lock_mechanism": "s3_native_lockfile",
            "versioning_enabled": True,
            "noncurrent_retention_days": 180,
            "object_lock_enabled": True,
            "mfa_delete_enabled": True,
            "shared_across_environments": False,
            "block_public_access": True,
            "enforce_tls_only": True,
            "vpc_endpoint_restricted": True,
        },
        "providers": [
            {"name": "hashicorp/aws", "version": "= 5.82.0"},
            {"name": "hashicorp/random", "version": "= 3.6.3"},
        ],
        "modules": [
            {"name": "vpc_core", "source": "registry.opentofu.org/org/vpc/aws", "version": "4.2.1"},
            {"name": "eks_prod", "source": "git::https://github.com/org/tf-eks.git?ref=0123456789abcdef0123456789abcdef01234567", "version": ""},
        ],
        "variables": [
            {"name": "db_admin_password", "sensitive": True},
            {"name": "region", "sensitive": False},
        ],
        "outputs": [
            {"name": "rds_connection_string", "sensitive": True},
            {"name": "vpc_id", "sensitive": False},
        ],
        "stateful_resources": [
            {"address": "aws_db_instance.primary", "type": "aws_db_instance", "prevent_destroy": True},
            {"address": "aws_kms_key.state_cmk", "type": "aws_kms_key", "prevent_destroy": True},
        ],
        "plan_summary": {
            "create_count": 3,
            "update_count": 2,
            "destroy_count": 0,
            "replace_count": 0,
            "destructive_resource_types": [],
            "dual_approval_verified": False,
        },
        "drift_policy": {
            "scheduled_enabled": True,
            "interval_hours": 6,
            "unresolved_critical_drifts": 0,
            "block_apply_on_critical_drift": True,
        },
        "ci_pipeline": {
            "allow_lock_false": False,
            "plan_artifact_sha256": "a" * 64,
            "plan_ttl_seconds": 1800,
            "blind_auto_approve": False,
            "oidc_federation_enabled": True,
            "uses_static_cloud_keys": False,
            "plan_role_arn": "arn:aws:iam::111122223333:role/iac-ci-readonly-plan",
            "apply_role_arn": "arn:aws:iam::111122223333:role/iac-ci-protected-apply",
        },
        "policy_gate": {
            "enabled": True,
            "engine": "opa",
            "fail_closed": True,
            "blocking_violations": 0,
        },
        "finops": {
            "monthly_cost_delta_usd": 420.0,
            "monthly_cost_delta_pct": 4.2,
            "finops_approved": False,
        },
        "audit_ledger": {
            "fail_closed_on_error": True,
            "hmac_ledger_enabled": True,
        },
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=TOOL_NAME)
    parser.add_argument("--input", type=str, help="Path to JSON IaC governance manifest")
    parser.add_argument("--demo", action="store_true", help="Run built-in hardened baseline demo")
    parser.add_argument("--sarif", type=str, help="Write OASIS SARIF 2.1.0 report to file")
    parser.add_argument("--json", action="store_true", help="Print JSON report to stdout")
    args = parser.parse_args(argv)

    if args.demo:
        cfg = sample_hardened_config()
        uri = "demo_hardened_iac_manifest.json"
    elif args.input:
        p = Path(args.input)
        cfg = json.loads(p.read_text(encoding="utf-8"))
        uri = p.name
    else:
        parser.print_help()
        return 2

    report = audit_iac_config(cfg)
    if args.sarif:
        sarif = build_sarif_report(report, artifact_uri=uri)
        Path(args.sarif).write_text(json.dumps(sarif, indent=2), encoding="utf-8")

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(f"{TOOL_NAME} | Score: {report.score}/100 | Passed: {report.passed} | Findings: {len(report.findings)}")
    return 0 if report.passed else 1


if __name__ == "__main__":
    sys.exit(main())
