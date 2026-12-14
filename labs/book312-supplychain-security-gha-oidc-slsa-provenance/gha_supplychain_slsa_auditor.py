#!/usr/bin/env python3
"""
Book312 Companion Lab (Lab #109) -- Module 1:
GitHub Actions CI/CD, OIDC Federation & SLSA Level 3 Supply-Chain Static Auditor (GSL001-GSL018)
with Readiness Scorecard and OASIS SARIF 2.1.0 Exporter.
Zero third-party dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass
from typing import Any


@dataclass(frozen=True)
class AuditRule:
    rule_id: str
    title: str
    severity: str  # "error" | "warning"
    cwe: str
    slsa_track: str
    remediation: str


@dataclass(frozen=True)
class AuditFinding:
    rule_id: str
    title: str
    severity: str
    line: int
    message: str
    cwe: str
    slsa_track: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


RULES: dict[str, AuditRule] = {
    "GSL001": AuditRule(
        "GSL001",
        "Pin Every GitHub Action to an Immutable 40-Character Hex Commit SHA",
        "error",
        "CWE-829",
        "SLSA-Build-L2",
        "Set pin_actions_40hex_sha = true and never reference mutable tags like @v4 or @main in uses: lines.",
    ),
    "GSL002": AuditRule(
        "GSL002",
        "Enforce Top-Level Least-Privilege Workflow Permissions (contents: read)",
        "error",
        "CWE-250",
        "SLSA-Build-L2",
        'Set default_workflow_permissions = "read-only" and avoid write-all GITHUB_TOKEN scopes.',
    ),
    "GSL003": AuditRule(
        "GSL003",
        "Prohibit Unsafe pull_request_target Checkout of Untrusted Fork Head",
        "error",
        "CWE-94",
        "SLSA-Build-L3",
        "Set allow_pull_request_target_head_checkout = false to eliminate pwn-request credential theft.",
    ),
    "GSL004": AuditRule(
        "GSL004",
        "Eliminate Direct Expression Script Injection in run: Shell Blocks",
        "error",
        "CWE-78",
        "SLSA-Build-L3",
        "Set forbid_untrusted_expression_interpolation = true and pass github.event.* fields strictly via env: variables.",
    ),
    "GSL005": AuditRule(
        "GSL005",
        "Zero Long-Lived Static Cloud Access Keys in Repository Secrets",
        "error",
        "CWE-798",
        "SLSA-Build-L3",
        "Set static_cloud_keys_banned = true and remove literal AKIA*, ghp_*, or static cloud keys in favor of OIDC.",
    ),
    "GSL006": AuditRule(
        "GSL006",
        "Enforce Short-Lived OIDC Federation With Exact sub/aud/job_workflow_ref Claims",
        "error",
        "CWE-287",
        "SLSA-Build-L3",
        "Set oidc_federation_required = true, oidc_token_ttl_seconds <= 600, and oidc_require_job_workflow_ref = true.",
    ),
    "GSL007": AuditRule(
        "GSL007",
        "Disable Git Credential Persistence on actions/checkout (persist-credentials: false)",
        "error",
        "CWE-522",
        "SLSA-Build-L2",
        "Set checkout_persist_credentials = false so downstream build steps cannot abuse cached GITHUB_TOKEN.",
    ),
    "GSL008": AuditRule(
        "GSL008",
        "Pin Container Base Images and Job Containers to @sha256 Immutable Digests",
        "error",
        "CWE-829",
        "SLSA-Build-L3",
        "Set container_digest_sha256_pinning = true and ban floating :latest tags in workflow containers.",
    ),
    "GSL009": AuditRule(
        "GSL009",
        "Require Isolated Ephemeral Runners (No Persistent Shared Self-Hosted Runners)",
        "error",
        "CWE-265",
        "SLSA-Build-L3",
        "Set ephemeral_isolated_runners = true and never run untrusted PRs on persistent shared self-hosted runners.",
    ),
    "GSL010": AuditRule(
        "GSL010",
        "Enforce Runner Egress Firewall Allowlist During Build & Release Jobs",
        "warning",
        "CWE-918",
        "SLSA-Build-L3",
        "Set runner_egress_policy_enforced = true to block covert exfiltration and C2 callbacks from compromised packages.",
    ),
    "GSL011": AuditRule(
        "GSL011",
        "Emit Non-Falsifiable in-toto v1 / SLSA Level 3 Build Provenance",
        "error",
        "CWE-345",
        "SLSA-Build-L3",
        "Set slsa_level3_provenance_enabled = true via a platform-isolated trusted reusable builder workflow.",
    ),
    "GSL012": AuditRule(
        "GSL012",
        "Sign Release Artifacts With Keyless Cosign/DSSE and Transparency Log Inclusion",
        "error",
        "CWE-347",
        "SLSA-Build-L3",
        "Set dsse_keyless_signing_enabled = true and rekor_transparency_log_required = true.",
    ),
    "GSL013": AuditRule(
        "GSL013",
        "Generate Signed CycloneDX 1.5 or SPDX 2.3 SBOM for Every Release Artifact",
        "warning",
        "CWE-1104",
        "SLSA-Deps",
        "Set sbom_attestation_required = true and attach PURL-complete SBOM documents to each release.",
    ),
    "GSL014": AuditRule(
        "GSL014",
        "Verify Lockfile SHA-256 Hashes and Enforce Dependency Cooldown Gate",
        "error",
        "CWE-354",
        "SLSA-Deps",
        "Set lockfile_hash_verification = true and dependency_cooldown_hours >= 72.",
    ),
    "GSL015": AuditRule(
        "GSL015",
        "Require Protected Deployment Environments With Human Reviewers for Production",
        "error",
        "CWE-862",
        "SLSA-Build-L3",
        "Set prod_environment_reviewers_required = true and protect release branches/tags with signed commits.",
    ),
    "GSL016": AuditRule(
        "GSL016",
        "Block Unwaived CISA KEV Vulnerabilities via Fail-Closed OpenVEX Gate",
        "error",
        "CWE-1395",
        "SLSA-Verify",
        "Set cisa_kev_blocking_enabled = true and vex_waiver_max_days <= 30.",
    ),
    "GSL017": AuditRule(
        "GSL017",
        "Bound Job Timeout Minutes and Concurrency Controls Against Pipeline DoS",
        "warning",
        "CWE-400",
        "SLSA-Ops",
        "Set max_job_timeout_minutes <= 60 and enforce workflow concurrency cancellation on non-release refs.",
    ),
    "GSL018": AuditRule(
        "GSL018",
        "Seal Release Attestation Decisions in an HMAC-SHA256 Supply-Chain Ledger",
        "warning",
        "CWE-778",
        "SLSA-Verify",
        "Set hmac_supplychain_ledger_enabled = true for tamper-evident release auditability.",
    ),
}

BAD_ACTION_TAG = re.compile(r"uses\s*:\s*[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@(?!([0-9a-f]{40})\b)[A-Za-z0-9._/-]+")
UNTRUSTED_EXPR = re.compile(
    r"\$\{\{\s*github\.event\.(issue|pull_request|comment|discussion|head_commit)\.(title|body|head\.ref|message)\s*\}\}"
)
STATIC_SECRET = re.compile(r"\b(?:AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|ghs_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9_-]{16,})\b")


def hardened_reference_config() -> str:
    return """# GitHub Actions OIDC & SLSA Level 3 Supply-Chain Reference Policy (2027)
[workflow_hardening]
pin_actions_40hex_sha = true
default_workflow_permissions = "read-only"
allow_pull_request_target_head_checkout = false
forbid_untrusted_expression_interpolation = true
checkout_persist_credentials = false
container_digest_sha256_pinning = true
ephemeral_isolated_runners = true
runner_egress_policy_enforced = true
max_job_timeout_minutes = 30

[oidc_federation]
static_cloud_keys_banned = true
oidc_federation_required = true
oidc_token_ttl_seconds = 300
oidc_require_job_workflow_ref = true
prod_environment_reviewers_required = true

[slsa_and_sbom]
slsa_level3_provenance_enabled = true
dsse_keyless_signing_enabled = true
rekor_transparency_log_required = true
sbom_attestation_required = true
lockfile_hash_verification = true
dependency_cooldown_hours = 72
cisa_kev_blocking_enabled = true
vex_waiver_max_days = 14
hmac_supplychain_ledger_enabled = true
"""


def _parse_kv(text: str) -> tuple[dict[str, tuple[str, int]], list[str]]:
    kv: dict[str, tuple[str, int]] = {}
    lines = text.splitlines()
    for idx, raw in enumerate(lines, 1):
        s = raw.strip()
        if not s or s.startswith("#") or s.startswith("["):
            continue
        if "=" in s:
            k, v = s.split("=", 1)
            kv[k.strip().lower()] = (v.split("#", 1)[0].strip(), idx)
    return kv, lines


def _as_bool(kv: dict[str, tuple[str, int]], key: str) -> tuple[bool | None, int]:
    if key not in kv:
        return None, 1
    raw, ln = kv[key]
    low = raw.strip().strip('"').strip("'").lower()
    if low == "true":
        return True, ln
    if low == "false":
        return False, ln
    return None, ln


def _as_str(kv: dict[str, tuple[str, int]], key: str) -> tuple[str, int]:
    if key not in kv:
        return "", 1
    raw, ln = kv[key]
    return raw.strip().strip('"').strip("'"), ln


def _as_float(kv: dict[str, tuple[str, int]], key: str) -> tuple[float | None, int]:
    if key not in kv:
        return None, 1
    raw, ln = kv[key]
    try:
        return float(raw.strip().strip('"').strip("'")), ln
    except ValueError:
        return None, ln


def _add(findings: list[AuditFinding], rule_id: str, line: int, message: str) -> None:
    r = RULES[rule_id]
    findings.append(
        AuditFinding(
            rule_id=r.rule_id,
            title=r.title,
            severity=r.severity,
            line=max(1, line),
            message=message,
            cwe=r.cwe,
            slsa_track=r.slsa_track,
            remediation=r.remediation,
        )
    )


def audit_gha_slsa_config(config_text: str, source_name: str = "supplychain_policy.toml") -> list[AuditFinding]:
    _ = source_name
    kv, lines = _parse_kv(config_text)
    findings: list[AuditFinding] = []

    # GSL001: 40-char SHA pinning + scan inline mutable uses: tags
    pin_sha, ln_1 = _as_bool(kv, "pin_actions_40hex_sha")
    bad_tag_ln = next((i for i, l in enumerate(lines, 1) if not l.strip().startswith("#") and BAD_ACTION_TAG.search(l)), None)
    if pin_sha is not True or bad_tag_ln is not None:
        _add(findings, "GSL001", bad_tag_ln or ln_1, "Mutable GitHub Action tag or disabled 40-hex SHA pinning detected.")

    # GSL002: Default permissions read-only
    perm, ln_2 = _as_str(kv, "default_workflow_permissions")
    if perm.lower() not in {"read-only", "none"}:
        _add(findings, "GSL002", ln_2, f"default_workflow_permissions={perm!r}; must be 'read-only' or 'none'.")

    # GSL003: Ban pull_request_target head checkout
    prt, ln_3 = _as_bool(kv, "allow_pull_request_target_head_checkout")
    if prt is not False:
        _add(findings, "GSL003", ln_3, "allow_pull_request_target_head_checkout must be false to prevent pwn-request attacks.")

    # GSL004: Ban script injection expressions
    no_inj, ln_4 = _as_bool(kv, "forbid_untrusted_expression_interpolation")
    inj_ln = next((i for i, l in enumerate(lines, 1) if not l.strip().startswith("#") and UNTRUSTED_EXPR.search(l)), None)
    if no_inj is not True or inj_ln is not None:
        _add(findings, "GSL004", inj_ln or ln_4, "Unsafe untrusted GitHub event expression interpolation detected or unblocked.")

    # GSL005: Ban static cloud keys + literal scan
    no_sk, ln_5 = _as_bool(kv, "static_cloud_keys_banned")
    sec_ln = next((i for i, l in enumerate(lines, 1) if not l.strip().startswith("#") and STATIC_SECRET.search(l)), None)
    if no_sk is not True or sec_ln is not None:
        _add(findings, "GSL005", sec_ln or ln_5, "Static cloud credentials or hardcoded token detected; migrate to short-lived OIDC.")

    # GSL006: OIDC federation & TTL <= 600s & job_workflow_ref
    oidc_req, ln_6a = _as_bool(kv, "oidc_federation_required")
    oidc_ttl, ln_6b = _as_float(kv, "oidc_token_ttl_seconds")
    oidc_wf, ln_6c = _as_bool(kv, "oidc_require_job_workflow_ref")
    if oidc_req is not True or oidc_ttl is None or oidc_ttl <= 0 or oidc_ttl > 600 or oidc_wf is not True:
        bad_ln = ln_6a if oidc_req is not True else (ln_6b if (oidc_ttl is None or oidc_ttl <= 0 or oidc_ttl > 600) else ln_6c)
        _add(findings, "GSL006", bad_ln, f"OIDC policy insufficient (required={oidc_req}, ttl={oidc_ttl}, wf_ref={oidc_wf}).")

    # GSL007: persist-credentials: false
    pc, ln_7 = _as_bool(kv, "checkout_persist_credentials")
    if pc is not False:
        _add(findings, "GSL007", ln_7, "checkout_persist_credentials must be false so GITHUB_TOKEN is not cached in .git/config.")

    # GSL008: Container @sha256 pinning
    c_pin, ln_8 = _as_bool(kv, "container_digest_sha256_pinning")
    if c_pin is not True:
        _add(findings, "GSL008", ln_8, "container_digest_sha256_pinning must be true to block mutable :latest images.")

    # GSL009: Ephemeral isolated runners
    eph, ln_9 = _as_bool(kv, "ephemeral_isolated_runners")
    if eph is not True:
        _add(findings, "GSL009", ln_9, "ephemeral_isolated_runners must be true; persistent shared runners break SLSA L3 isolation.")

    # GSL010: Runner egress policy
    egr, ln_10 = _as_bool(kv, "runner_egress_policy_enforced")
    if egr is not True:
        _add(findings, "GSL010", ln_10, "runner_egress_policy_enforced is disabled; build steps can exfiltrate secrets over outbound network.")

    # GSL011: SLSA L3 provenance
    slsa, ln_11 = _as_bool(kv, "slsa_level3_provenance_enabled")
    if slsa is not True:
        _add(findings, "GSL011", ln_11, "SLSA Level 3 isolated build provenance generation is not enabled.")

    # GSL012: Keyless DSSE + Rekor
    dsse, ln_12a = _as_bool(kv, "dsse_keyless_signing_enabled")
    rekor, ln_12b = _as_bool(kv, "rekor_transparency_log_required")
    if dsse is not True or rekor is not True:
        _add(findings, "GSL012", ln_12a if dsse is not True else ln_12b, "Keyless DSSE signing or Rekor transparency log verification is disabled.")

    # GSL013: SBOM attestation
    sbom, ln_13 = _as_bool(kv, "sbom_attestation_required")
    if sbom is not True:
        _add(findings, "GSL013", ln_13, "Signed CycloneDX/SPDX SBOM attestation is not required for releases.")

    # GSL014: Lockfile hash + cooldown >= 72h
    lfh, ln_14a = _as_bool(kv, "lockfile_hash_verification")
    cd, ln_14b = _as_float(kv, "dependency_cooldown_hours")
    if lfh is not True or cd is None or cd < 72:
        _add(findings, "GSL014", ln_14a if lfh is not True else ln_14b, f"Dependency integrity gate weak (lockfile_hash={lfh}, cooldown_hours={cd}).")

    # GSL015: Protected prod environment reviewers
    env_r, ln_15 = _as_bool(kv, "prod_environment_reviewers_required")
    if env_r is not True:
        _add(findings, "GSL015", ln_15, "Production deployment environment lacks required human reviewers.")

    # GSL016: CISA KEV + VEX waiver <= 30d
    kev, ln_16a = _as_bool(kv, "cisa_kev_blocking_enabled")
    vex, ln_16b = _as_float(kv, "vex_waiver_max_days")
    if kev is not True or vex is None or vex <= 0 or vex > 30:
        _add(findings, "GSL016", ln_16a if kev is not True else ln_16b, f"KEV/VEX gate misconfigured (kev_blocking={kev}, vex_waiver_max_days={vex}).")

    # GSL017: Bounded job timeout <= 60 min
    tmo, ln_17 = _as_float(kv, "max_job_timeout_minutes")
    if tmo is None or tmo <= 0 or tmo > 60:
        _add(findings, "GSL017", ln_17, f"max_job_timeout_minutes={tmo}; must be bounded in (0, 60].")

    # GSL018: HMAC supply-chain ledger
    led, ln_18 = _as_bool(kv, "hmac_supplychain_ledger_enabled")
    if led is not True:
        _add(findings, "GSL018", ln_18, "Tamper-evident HMAC-SHA256 supply-chain audit ledger is disabled.")

    return findings


def compute_readiness_score(findings: list[AuditFinding]) -> dict[str, Any]:
    errors = sum(1 for f in findings if f.severity == "error")
    warnings = sum(1 for f in findings if f.severity == "warning")
    score = max(0, 100 - errors * 10 - warnings * 4)
    if errors == 0 and score >= 92:
        grade = "A"
    elif errors <= 1 and score >= 80:
        grade = "B"
    elif score >= 65:
        grade = "C"
    elif score >= 45:
        grade = "D"
    else:
        grade = "F"
    return {
        "score": score,
        "grade": grade,
        "total_findings": len(findings),
        "errors": errors,
        "warnings": warnings,
        "release_blocked": errors > 0,
        "rules_checked": len(RULES),
    }


def export_sarif_210(findings: list[AuditFinding], artifact_uri: str = "supplychain_policy.toml") -> dict[str, Any]:
    rules_meta = [
        {
            "id": r.rule_id,
            "name": r.rule_id,
            "shortDescription": {"text": r.title},
            "fullDescription": {"text": r.remediation},
            "defaultConfiguration": {"level": "error" if r.severity == "error" else "warning"},
            "properties": {"cwe": r.cwe, "slsa_track": r.slsa_track},
        }
        for r in RULES.values()
    ]
    results = [
        {
            "ruleId": f.rule_id,
            "level": "error" if f.severity == "error" else "warning",
            "message": {"text": f.message},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": artifact_uri},
                        "region": {"startLine": f.line},
                    }
                }
            ],
            "properties": {"cwe": f.cwe, "slsa_track": f.slsa_track, "remediation": f.remediation},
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
                        "name": "LaabeStudioGhaOidcSlsaAuditor",
                        "version": "2027.1.0",
                        "informationUri": "https://laabe-studio.pages.dev/",
                        "rules": rules_meta,
                    }
                },
                "results": results,
            }
        ],
    }


if __name__ == "__main__":
    fs = audit_gha_slsa_config(hardened_reference_config())
    print(json.dumps({"scorecard": compute_readiness_score(fs), "sarif_version": export_sarif_210(fs)["version"]}, indent=2))
