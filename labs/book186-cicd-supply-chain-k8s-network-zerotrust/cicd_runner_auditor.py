#!/usr/bin/env python3
"""
cicd_runner_auditor.py — Zero-Dependency CI/CD Supply Chain & GitHub Actions Auditor
Part of Book186_EN: CI/CD Supply Chain & Kubernetes Network Zero-Trust
Ecosystem Alignment: LS-104 (CI/CD GitHubActionsRunnerGuard Pro) / tool_214

Implements 20 deterministic defensive audit rules (CICD-001 through CICD-020)
covering GitHub Actions workflows, OIDC trust policy documents, and self-hosted
runner configurations using strictly Python 3.11+ standard library modules.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any


SEVERITY_PENALTY: dict[str, int] = {
    "CRITICAL": 18,
    "HIGH": 12,
    "MEDIUM": 7,
    "LOW": 3,
}

SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}\b")
UNTRUSTED_EXPR_RE = re.compile(
    r"\$\{\{\s*(?:"
    r"github\.event\.issue\.(?:title|body)"
    r"|github\.event\.pull_request\.(?:title|body|head\.ref|head\.label)"
    r"|github\.event\.comment\.body"
    r"|github\.event\.review\.body"
    r"|github\.event\.review_comment\.body"
    r"|github\.event\.discussion\.(?:title|body)"
    r"|github\.event\.pages\[.*?\]\.page_name"
    r"|github\.event\.commits\[.*?\]\.(?:message|author\.name|author\.email)"
    r"|github\.event\.head_commit\.(?:message|author\.name|author\.email)"
    r"|github\.head_ref"
    r")\s*\}\}",
    re.IGNORECASE,
)

STATIC_CLOUD_KEY_RE = re.compile(
    r"\b(?:AWS_SECRET_ACCESS_KEY|AWS_ACCESS_KEY_ID|GCP_SA_KEY|GOOGLE_CREDENTIALS|"
    r"AZURE_CREDENTIALS|AZURE_CLIENT_SECRET|ARM_CLIENT_SECRET)\b"
)

SECRET_LITERAL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub Classic PAT", re.compile(r"\bghp_[A-Za-z0-9]{20,}\b")),
    ("GitHub Fine-Grained PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("Private Key Header", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("Secret Echo Leak", re.compile(r"\b(?:echo|printf)\s+[^\n]*\$\{\{\s*secrets\.[A-Za-z0-9_]+\s*\}\}")),
)

GITHUB_ENV_PATH_INJECT_RE = re.compile(
    r"\$\{\{\s*(?:github\.event\.|github\.head_ref|inputs\.)[^}]*\}\}.*>>\s*\"?\$(?:GITHUB_ENV|GITHUB_PATH)\b"
)

UNTRUSTED_HEAD_CHECKOUT_RE = re.compile(
    r"ref:\s*['\"]?\$\{\{\s*(?:github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref)\s*\}\}['\"]?",
    re.IGNORECASE,
)

SELF_HOSTED_RE = re.compile(r"\bself-hosted\b", re.IGNORECASE)
EGRESS_GUARD_RE = re.compile(
    r"(?:step-security/harden-runner|egress-policy:\s*block|egress_policy[\"']?\s*[:=]\s*[\"']?block|"
    r"allowed-endpoints:|firewall_policy[\"']?\s*[:=]\s*[\"']?deny)",
    re.IGNORECASE,
)
PROVENANCE_RE = re.compile(
    r"(?:actions/attest-build-provenance|slsa-framework/slsa-github-generator|slsa_provenance|attest-sbom)",
    re.IGNORECASE,
)
SIGNING_RE = re.compile(
    r"(?:sigstore/cosign-installer|\bcosign\s+sign\b|actions/attest-sbom|cosign_sign)",
    re.IGNORECASE,
)
PUBLISH_DEPLOY_RE = re.compile(
    r"\b(?:docker\s+push|docker/build-push-action|helm\s+upgrade|kubectl\s+apply|npm\s+publish|"
    r"twine\s+upload|gh\s+release\s+create|softprops/action-gh-release|deploy|release)\b",
    re.IGNORECASE,
)


RULE_CATALOG: dict[str, dict[str, str]] = {
    "CICD-001": {
        "title": "Third-Party GitHub Action Not Pinned to Full 40-Character Commit SHA",
        "severity": "HIGH",
        "category": "Workflow & Action Pinning",
        "remediation": "Pin every external `uses:` action to an immutable 40-character hexadecimal commit SHA with a version comment.",
    },
    "CICD-002": {
        "title": "Missing Explicit Top-Level GITHUB_TOKEN Permissions Block",
        "severity": "MEDIUM",
        "category": "Workflow & Action Pinning",
        "remediation": "Declare `permissions: {}` or `permissions: { contents: read }` at workflow top level and elevate narrowly per job.",
    },
    "CICD-003": {
        "title": "Overly Permissive GITHUB_TOKEN Write Permissions",
        "severity": "HIGH",
        "category": "Workflow & Action Pinning",
        "remediation": "Remove `permissions: write-all` and restrict write scopes strictly to individual jobs that require them.",
    },
    "CICD-004": {
        "title": "Checkout Step Missing persist-credentials: false",
        "severity": "MEDIUM",
        "category": "Workflow & Action Pinning",
        "remediation": "Set `persist-credentials: false` on `actions/checkout` steps so GITHUB_TOKEN is not left inside `.git/config`.",
    },
    "CICD-005": {
        "title": "Container or Service Image Not Pinned to Immutable SHA256 Digest",
        "severity": "MEDIUM",
        "category": "Workflow & Action Pinning",
        "remediation": "Reference job `container:`, `services:`, and `docker://` actions by `@sha256:<64-hex>` digest.",
    },
    "CICD-006": {
        "title": "Workflow Job Missing Explicit timeout-minutes Safeguard",
        "severity": "LOW",
        "category": "Workflow & Action Pinning",
        "remediation": "Define `timeout-minutes` (e.g., 15-30) on every job to prevent hung or abused runners from persisting.",
    },
    "CICD-007": {
        "title": "Dangerous pull_request_target Trigger with Untrusted Head Checkout",
        "severity": "CRITICAL",
        "category": "Fork-PR & Script Injection Defense",
        "remediation": "Use standard `pull_request` for untrusted code builds, or isolate metadata operations without checking out PR head refs.",
    },
    "CICD-008": {
        "title": "Untrusted Event Expression Interpolated Directly in Shell run: Block",
        "severity": "CRITICAL",
        "category": "Fork-PR & Script Injection Defense",
        "remediation": "Pass `${{ github.event.* }}` values via step `env:` variables and quote them safely inside shell commands.",
    },
    "CICD-009": {
        "title": "Privileged workflow_run Executes Downloaded Artifact Without Integrity Check",
        "severity": "HIGH",
        "category": "Fork-PR & Script Injection Defense",
        "remediation": "Verify artifact SHA256 digests/signatures before parsing and never execute untrusted scripts from `workflow_run` artifacts.",
    },
    "CICD-010": {
        "title": "Reusable Workflow Granted secrets: inherit",
        "severity": "HIGH",
        "category": "Fork-PR & Script Injection Defense",
        "remediation": "Pass only explicitly required secrets to reusable workflows instead of `secrets: inherit`.",
    },
    "CICD-011": {
        "title": "Unsanitized Expression Written to GITHUB_ENV or GITHUB_PATH",
        "severity": "HIGH",
        "category": "Fork-PR & Script Injection Defense",
        "remediation": "Validate and sanitize untrusted inputs before writing to `$GITHUB_ENV` or `$GITHUB_PATH`, using heredoc delimiters.",
    },
    "CICD-012": {
        "title": "Hardcoded Credential Literal or Secret Echo Exposure in Workflow",
        "severity": "CRITICAL",
        "category": "Fork-PR & Script Injection Defense",
        "remediation": "Revoke exposed tokens immediately, remove hardcoded literals, and never echo secret values to runner logs.",
    },
    "CICD-013": {
        "title": "Static Long-Lived Cloud Credentials Used Instead of OIDC Federation",
        "severity": "HIGH",
        "category": "OIDC Federation & Ephemeral Runners",
        "remediation": "Migrate from static cloud keys to short-lived OIDC federation (`id-token: write`) with cloud IAM trust policies.",
    },
    "CICD-014": {
        "title": "Overly Broad or Missing OIDC Federation Subject/Audience Trust Claim",
        "severity": "CRITICAL",
        "category": "OIDC Federation & Ephemeral Runners",
        "remediation": "Bind OIDC trust policies to exact `repo:org/name:ref:refs/heads/main` or `environment:<env>` plus strict `aud` validation.",
    },
    "CICD-015": {
        "title": "Persistent or Untrusted Self-Hosted Runner Exposure",
        "severity": "HIGH",
        "category": "OIDC Federation & Ephemeral Runners",
        "remediation": "Run self-hosted runners ephemerally (e.g., ARC ephemeral scale sets) and isolate them from public fork pull requests.",
    },
    "CICD-016": {
        "title": "Runner Job Missing Outbound Egress Firewall or Endpoint Allowlist",
        "severity": "MEDIUM",
        "category": "OIDC Federation & Ephemeral Runners",
        "remediation": "Enable runner egress filtering (such as `step-security/harden-runner` with `egress-policy: block` or CNI egress allowlists).",
    },
    "CICD-017": {
        "title": "Privileged OIDC or Deployment Job Missing Protected Environment Gate",
        "severity": "MEDIUM",
        "category": "OIDC Federation & Ephemeral Runners",
        "remediation": "Attach a protected GitHub `environment:` with required reviewers and branch protection to deployment and OIDC jobs.",
    },
    "CICD-018": {
        "title": "Build Artifact Upload Missing Short Retention Bound (<= 14 Days)",
        "severity": "LOW",
        "category": "SLSA Level 3 Provenance & Artifact Signing",
        "remediation": "Set explicit `retention-days` (1 to 14 days) on `actions/upload-artifact` to minimize exposure windows.",
    },
    "CICD-019": {
        "title": "Release or Publish Workflow Missing SLSA Level 3 Provenance Attestation",
        "severity": "MEDIUM",
        "category": "SLSA Level 3 Provenance & Artifact Signing",
        "remediation": "Generate signed build provenance using `actions/attest-build-provenance` or `slsa-github-generator`.",
    },
    "CICD-020": {
        "title": "Release or Publish Workflow Missing Keyless Artifact / Image Signing",
        "severity": "MEDIUM",
        "category": "SLSA Level 3 Provenance & Artifact Signing",
        "remediation": "Sign released containers and artifacts via Sigstore Cosign keyless signing (`cosign sign`) and verify at admission.",
    },
}


@dataclass(frozen=True)
class AuditFinding:
    rule_id: str
    pillar: str
    severity: str
    title: str
    message: str
    file_path: str
    line: int
    remediation: str
    category: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class CICDAuditReport:
    target: str
    files_scanned: int
    score: int
    grade: str
    findings: list[AuditFinding] = field(default_factory=list)
    rule_counts: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "pillar": "CICD",
            "tool_id": "LS-104 / tool_214",
            "target": self.target,
            "files_scanned": self.files_scanned,
            "score": self.score,
            "grade": self.grade,
            "total_findings": len(self.findings),
            "rule_counts": dict(sorted(self.rule_counts.items())),
            "findings": [f.to_dict() for f in self.findings],
        }


def compute_score_and_grade(findings: list[AuditFinding]) -> tuple[int, str]:
    """Deterministic 0..100 score using capped per-rule penalties."""
    seen_counts: dict[str, int] = {}
    total_penalty = 0
    for f in findings:
        count = seen_counts.get(f.rule_id, 0) + 1
        seen_counts[f.rule_id] = count
        base = SEVERITY_PENALTY.get(f.severity, 5)
        # First occurrence gets full penalty; repeats of the same rule add diminishing weight (capped at 2 repeats)
        if count == 1:
            total_penalty += base
        elif count <= 3:
            total_penalty += max(1, base // 3)
    score = max(0, 100 - min(100, total_penalty))
    if score >= 90:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 70:
        grade = "C"
    elif score >= 60:
        grade = "D"
    else:
        grade = "F"
    return score, grade


def _make_finding(rule_id: str, file_path: str, line: int, message: str) -> AuditFinding:
    meta = RULE_CATALOG[rule_id]
    return AuditFinding(
        rule_id=rule_id,
        pillar="CICD",
        severity=meta["severity"],
        title=meta["title"],
        message=message,
        file_path=file_path,
        line=max(1, line),
        remediation=meta["remediation"],
        category=meta["category"],
    )


def _strip_comment(line: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx]
    return line


def _extract_jobs(lines: list[str]) -> list[dict[str, Any]]:
    """Lightweight indentation-based job segment extractor for GitHub Actions YAML."""
    jobs: list[dict[str, Any]] = []
    in_jobs = False
    jobs_indent = -1
    current_job: dict[str, Any] | None = None
    job_indent = -1

    for idx, raw in enumerate(lines, start=1):
        clean = _strip_comment(raw).rstrip()
        if not clean.strip():
            continue
        indent = len(clean) - len(clean.lstrip(" "))
        stripped = clean.strip()

        if not in_jobs:
            if indent == 0 and re.match(r"^jobs\s*:\s*$", stripped):
                in_jobs = True
                jobs_indent = 0
            continue

        if indent <= jobs_indent and not stripped.startswith("-"):
            # Left top-level jobs: section
            break

        # Detect job header (direct child of jobs:)
        if job_indent == -1 and indent > jobs_indent and stripped.endswith(":") and not stripped.startswith("-"):
            job_indent = indent
        if indent == job_indent and stripped.endswith(":") and not stripped.startswith("-"):
            if current_job is not None:
                jobs.append(current_job)
            current_job = {
                "name": stripped[:-1].strip(),
                "start_line": idx,
                "lines": [(idx, raw)],
            }
        elif current_job is not None:
            current_job["lines"].append((idx, raw))

    if current_job is not None:
        jobs.append(current_job)
    return jobs


def audit_workflow_text(content: str, file_path: str = "workflow.yml") -> list[AuditFinding]:
    """Audit a single GitHub Actions workflow YAML string against CICD-001..CICD-020."""
    findings: list[AuditFinding] = []
    lines = content.splitlines()
    jobs = _extract_jobs(lines)

    # Detect workflow triggers
    has_pr_target = bool(re.search(r"^\s*pull_request_target\s*:", content, re.MULTILINE)) or bool(
        re.search(r"on\s*:\s*\[[^\]]*\bpull_request_target\b", content)
    )
    has_workflow_run = bool(re.search(r"^\s*workflow_run\s*:", content, re.MULTILINE))
    has_public_pr_trigger = has_pr_target or bool(
        re.search(r"^\s*pull_request\s*:", content, re.MULTILINE)
        or re.search(r"on\s*:\s*\[[^\]]*\bpull_request\b", content)
    )

    # CICD-002: Missing explicit top-level permissions:
    has_top_permissions = any(
        re.match(r"^permissions\s*:", _strip_comment(ln)) for ln in lines
    )
    if not has_top_permissions and jobs:
        findings.append(
            _make_finding(
                "CICD-002",
                file_path,
                1,
                "Workflow lacks an explicit top-level `permissions:` declaration.",
            )
        )

    # CICD-003: Overly permissive permissions
    for idx, raw in enumerate(lines, start=1):
        clean = _strip_comment(raw).strip()
        if re.match(r"^permissions\s*:\s*write-all\b", clean):
            findings.append(
                _make_finding(
                    "CICD-003",
                    file_path,
                    idx,
                    "`permissions: write-all` grants excessive write scopes across the repository.",
                )
            )
        elif re.match(r"^permissions\s*:\s*$", _strip_comment(raw)):
            # Inspect top-level permissions block for broad write scopes
            block_writes: list[str] = []
            for j in range(idx, min(len(lines), idx + 15)):
                sub = _strip_comment(lines[j])
                if sub.strip() and not sub.startswith(" "):
                    break
                m_scope = re.match(r"^\s+([a-z-]+)\s*:\s*write\b", sub)
                if m_scope:
                    block_writes.append(m_scope.group(1))
            if len(block_writes) >= 3 or "actions" in block_writes or "security-events" in block_writes and "contents" in block_writes:
                findings.append(
                    _make_finding(
                        "CICD-003",
                        file_path,
                        idx,
                        f"Top-level permissions block grants broad write scopes ({', '.join(block_writes)}).",
                    )
                )

    # Line-level checks for uses:, docker://, containers, untrusted expressions, env injection, secrets
    for idx, raw in enumerate(lines, start=1):
        clean = _strip_comment(raw)
        stripped = clean.strip()

        # CICD-001 & CICD-005 on uses:
        m_uses = re.match(r"^(?:-\s*)?uses\s*:\s*['\"]?([^'\"\s]+)['\"]?", stripped)
        if m_uses:
            target_ref = m_uses.group(1)
            if target_ref.startswith("docker://"):
                if not DIGEST_RE.search(target_ref):
                    findings.append(
                        _make_finding(
                            "CICD-005",
                            file_path,
                            idx,
                            f"Docker action `{target_ref}` is not pinned by an immutable `@sha256:` digest.",
                        )
                    )
            elif not target_ref.startswith("./") and "@" in target_ref:
                action_name, ref_val = target_ref.rsplit("@", 1)
                if not SHA40_RE.match(ref_val):
                    findings.append(
                        _make_finding(
                            "CICD-001",
                            file_path,
                            idx,
                            f"Action `{action_name}@{ref_val}` is pinned to mutable ref `{ref_val}` instead of a 40-char commit SHA.",
                        )
                    )

        # CICD-005 on container: / image:
        m_img = re.match(r"^(?:-\s*)?image\s*:\s*['\"]?([^'\"\s]+)['\"]?", stripped)
        if m_img:
            img_val = m_img.group(1)
            if not DIGEST_RE.search(img_val) and not img_val.startswith("${{"):
                findings.append(
                    _make_finding(
                        "CICD-005",
                        file_path,
                        idx,
                        f"Container image `{img_val}` lacks an immutable `@sha256:` digest.",
                    )
                )
        m_container = re.match(r"^container\s*:\s*['\"]?([^'\"\s]+)['\"]?$", stripped)
        if m_container:
            c_val = m_container.group(1)
            if not DIGEST_RE.search(c_val) and not c_val.startswith("${{"):
                findings.append(
                    _make_finding(
                        "CICD-005",
                        file_path,
                        idx,
                        f"Job container `{c_val}` lacks an immutable `@sha256:` digest.",
                    )
                )

        # CICD-008: Untrusted expression inside run: or inline shell lines
        if UNTRUSTED_EXPR_RE.search(raw):
            # Safe if assigned under env: key (e.g., `PR_TITLE: ${{ ... }}`), unsafe if in run: or shell command
            if not re.match(r"^\s*[A-Z_][A-Z0-9_]*\s*:\s*['\"]?\$\{\{", raw):
                findings.append(
                    _make_finding(
                        "CICD-008",
                        file_path,
                        idx,
                        "Untrusted GitHub event expression interpolated directly in command context; bind via `env:` first.",
                    )
                )

        # CICD-010: secrets: inherit
        if re.match(r"^secrets\s*:\s*inherit\b", stripped):
            findings.append(
                _make_finding(
                    "CICD-010",
                    file_path,
                    idx,
                    "Reusable workflow uses `secrets: inherit`, exposing all repository/org secrets.",
                )
            )

        # CICD-011: Unsanitized write to GITHUB_ENV / GITHUB_PATH
        if GITHUB_ENV_PATH_INJECT_RE.search(raw):
            findings.append(
                _make_finding(
                    "CICD-011",
                    file_path,
                    idx,
                    "Untrusted expression appended directly to `$GITHUB_ENV` or `$GITHUB_PATH`.",
                )
            )

        # CICD-012: Hardcoded secret literals or secret echoing
        for label, pat in SECRET_LITERAL_PATTERNS:
            if pat.search(raw):
                findings.append(
                    _make_finding(
                        "CICD-012",
                        file_path,
                        idx,
                        f"Detected potential credential exposure ({label}) in workflow file.",
                    )
                )
                break

        # CICD-013: Static cloud keys
        if STATIC_CLOUD_KEY_RE.search(clean):
            findings.append(
                _make_finding(
                    "CICD-013",
                    file_path,
                    idx,
                    "Workflow references static long-lived cloud credentials instead of short-lived OIDC federation.",
                )
            )

    # CICD-004: actions/checkout missing persist-credentials: false
    for idx, raw in enumerate(lines, start=1):
        clean = _strip_comment(raw).strip()
        if re.match(r"^(?:-\s*)?uses\s*:\s*['\"]?actions/checkout@", clean):
            # Look ahead within the same step (until next `- ` at same or lesser indent or job change)
            step_indent = len(raw) - len(raw.lstrip(" "))
            found_persist_false = False
            for j in range(idx, min(len(lines), idx + 20)):
                nxt = _strip_comment(lines[j])
                if not nxt.strip():
                    continue
                nxt_indent = len(nxt) - len(nxt.lstrip(" "))
                if nxt_indent <= step_indent and nxt.strip().startswith("-"):
                    break
                if nxt_indent < step_indent:
                    break
                if re.search(r"\bpersist-credentials\s*:\s*false\b", nxt, re.IGNORECASE):
                    found_persist_false = True
                    break
            if not found_persist_false:
                findings.append(
                    _make_finding(
                        "CICD-004",
                        file_path,
                        idx,
                        "`actions/checkout` does not set `persist-credentials: false`.",
                    )
                )

    # CICD-007: pull_request_target + untrusted head checkout
    if has_pr_target and UNTRUSTED_HEAD_CHECKOUT_RE.search(content):
        m_line = 1
        for idx, raw in enumerate(lines, start=1):
            if UNTRUSTED_HEAD_CHECKOUT_RE.search(raw):
                m_line = idx
                break
        findings.append(
            _make_finding(
                "CICD-007",
                file_path,
                m_line,
                "`pull_request_target` checks out untrusted PR head ref/SHA in a privileged workflow context.",
            )
        )

    # CICD-009: workflow_run + download-artifact without verification
    if has_workflow_run and re.search(r"actions/download-artifact@", content):
        has_verify = bool(
            re.search(r"\b(?:sha256sum\s+-c|shasum\s+-a\s+256\s+-c|cosign\s+verify|gh\s+attestation\s+verify)\b", content)
        )
        if not has_verify:
            dl_line = 1
            for idx, raw in enumerate(lines, start=1):
                if "download-artifact" in raw:
                    dl_line = idx
                    break
            findings.append(
                _make_finding(
                    "CICD-009",
                    file_path,
                    dl_line,
                    "`workflow_run` downloads untrusted artifacts without cryptographic checksum or signature verification.",
                )
            )

    # CICD-018: actions/upload-artifact retention-days > 14 or missing
    for idx, raw in enumerate(lines, start=1):
        clean = _strip_comment(raw).strip()
        if re.match(r"^(?:-\s*)?uses\s*:\s*['\"]?actions/upload-artifact@", clean):
            step_indent = len(raw) - len(raw.lstrip(" "))
            retention_days: int | None = None
            for j in range(idx, min(len(lines), idx + 18)):
                nxt = _strip_comment(lines[j])
                if not nxt.strip():
                    continue
                nxt_indent = len(nxt) - len(nxt.lstrip(" "))
                if nxt_indent <= step_indent and nxt.strip().startswith("-"):
                    break
                if nxt_indent < step_indent:
                    break
                m_ret = re.search(r"\bretention-days\s*:\s*(\d+)", nxt)
                if m_ret:
                    retention_days = int(m_ret.group(1))
                    break
            if retention_days is None or retention_days > 14:
                findings.append(
                    _make_finding(
                        "CICD-018",
                        file_path,
                        idx,
                        f"`actions/upload-artifact` retention-days is {retention_days if retention_days is not None else 'unset (defaults to 90)'}; must be <= 14.",
                    )
                )

    # Job-level checks: CICD-006, CICD-015, CICD-016, CICD-017
    for job in jobs:
        job_text = "\n".join(raw for _, raw in job["lines"])
        job_start = job["start_line"]
        job_name = job["name"]

        # Skip reusable workflow caller jobs for timeout-minutes / harden-runner if they only delegate via uses:
        is_reusable_caller = bool(re.search(r"^\s+uses\s*:\s*", job_text, re.MULTILINE)) and not bool(
            re.search(r"^\s+steps\s*:", job_text, re.MULTILINE)
        )

        # CICD-006: timeout-minutes
        if not is_reusable_caller and not re.search(r"^\s+timeout-minutes\s*:\s*\d+", job_text, re.MULTILINE):
            findings.append(
                _make_finding(
                    "CICD-006",
                    file_path,
                    job_start,
                    f"Job `{job_name}` omits `timeout-minutes`, defaulting to 360 minutes.",
                )
            )

        # CICD-015: Self-hosted runner on PR trigger or non-ephemeral runner label
        if SELF_HOSTED_RE.search(job_text):
            ephemeral_hint = bool(re.search(r"\b(?:ephemeral|arc-ephemeral|isolated-ephemeral)\b", job_text, re.IGNORECASE))
            if has_public_pr_trigger or not ephemeral_hint:
                findings.append(
                    _make_finding(
                        "CICD-015",
                        file_path,
                        job_start,
                        f"Job `{job_name}` runs on `self-hosted` runner without ephemeral isolation or on untrusted PR trigger.",
                    )
                )

        # CICD-016: Missing egress firewall / harden-runner
        if not is_reusable_caller and not EGRESS_GUARD_RE.search(job_text):
            findings.append(
                _make_finding(
                    "CICD-016",
                    file_path,
                    job_start,
                    f"Job `{job_name}` lacks runner outbound egress firewalling (`egress-policy: block` or allowlist).",
                )
            )

        # CICD-017: Privileged OIDC (`id-token: write`) or deploy job missing protected `environment:`
        has_oidc_write = bool(re.search(r"\bid-token\s*:\s*write\b", job_text)) or bool(
            re.search(r"\bid-token\s*:\s*write\b", content) and PUBLISH_DEPLOY_RE.search(job_text)
        )
        has_env_gate = bool(re.search(r"^\s+environment\s*:", job_text, re.MULTILINE))
        if (has_oidc_write or PUBLISH_DEPLOY_RE.search(job_text)) and not has_env_gate:
            findings.append(
                _make_finding(
                    "CICD-017",
                    file_path,
                    job_start,
                    f"Privileged OIDC/deployment job `{job_name}` is not bound to a protected GitHub `environment:`.",
                )
            )

    # Workflow-level release / publish checks: CICD-019 (SLSA provenance) & CICD-020 (Cosign signing)
    if PUBLISH_DEPLOY_RE.search(content):
        if not PROVENANCE_RE.search(content):
            findings.append(
                _make_finding(
                    "CICD-019",
                    file_path,
                    1,
                    "Build/release workflow publishes artifacts or deploys workloads without SLSA Level 3 provenance attestation.",
                )
            )
        if not SIGNING_RE.search(content):
            findings.append(
                _make_finding(
                    "CICD-020",
                    file_path,
                    1,
                    "Build/release workflow publishes artifacts or containers without Sigstore Cosign signing.",
                )
            )

    return findings


def audit_oidc_trust_policy(data: dict[str, Any], file_path: str = "oidc-trust-policy.json") -> list[AuditFinding]:
    """Audit AWS/GCP/Azure OIDC IAM trust policy JSON documents against CICD-014."""
    findings: list[AuditFinding] = []
    statements = data.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]

    if not statements and "attribute_condition" in data:
        # GCP Workload Identity Federation pool provider config
        cond = str(data.get("attribute_condition", ""))
        if not cond or ("repository" not in cond and "repository_owner" not in cond):
            findings.append(
                _make_finding(
                    "CICD-014",
                    file_path,
                    1,
                    "GCP Workload Identity Provider lacks strict `attribute_condition` repository/ref binding.",
                )
            )
        elif "ref" not in cond and "environment" not in cond and "job_workflow_ref" not in cond:
            findings.append(
                _make_finding(
                    "CICD-014",
                    file_path,
                    1,
                    "GCP Workload Identity Provider `attribute_condition` does not restrict branch `ref` or `environment`.",
                )
            )
        return findings

    for idx, stmt in enumerate(statements, start=1):
        if not isinstance(stmt, dict):
            continue
        effect = str(stmt.get("Effect", "")).lower()
        if effect != "allow":
            continue
        cond = stmt.get("Condition", {})
        if not isinstance(cond, dict) or not cond:
            findings.append(
                _make_finding(
                    "CICD-014",
                    file_path,
                    idx,
                    "OIDC trust statement allows AssumeRoleWithWebIdentity with no `Condition` block.",
                )
            )
            continue

        # Collect sub and aud claims across StringEquals / StringLike
        sub_claims: list[str] = []
        aud_claims: list[str] = []
        used_string_like_for_sub = False

        for op_name, op_body in cond.items():
            if not isinstance(op_body, dict):
                continue
            for claim_key, claim_val in op_body.items():
                vals = claim_val if isinstance(claim_val, list) else [claim_val]
                str_vals = [str(v) for v in vals]
                if claim_key.endswith(":sub") or claim_key == "sub":
                    sub_claims.extend(str_vals)
                    if op_name == "StringLike":
                        used_string_like_for_sub = True
                if claim_key.endswith(":aud") or claim_key == "aud":
                    aud_claims.extend(str_vals)

        if not aud_claims:
            findings.append(
                _make_finding(
                    "CICD-014",
                    file_path,
                    idx,
                    "OIDC trust policy omits strict audience (`:aud`) validation (e.g., `sts.amazonaws.com`).",
                )
            )

        if not sub_claims:
            findings.append(
                _make_finding(
                    "CICD-014",
                    file_path,
                    idx,
                    "OIDC trust policy omits subject (`:sub`) claim restriction, permitting any GitHub repository.",
                )
            )
            continue

        for sub in sub_claims:
            if "*" in sub or (used_string_like_for_sub and ":ref:" not in sub and ":environment:" not in sub):
                findings.append(
                    _make_finding(
                        "CICD-014",
                        file_path,
                        idx,
                        f"Over-broad OIDC `:sub` claim `{sub}` uses wildcard or lacks exact branch/environment binding.",
                    )
                )
            elif ":ref:" not in sub and ":environment:" not in sub:
                findings.append(
                    _make_finding(
                        "CICD-014",
                        file_path,
                        idx,
                        f"OIDC `:sub` claim `{sub}` must scope to a specific `:ref:refs/heads/...` or `:environment:...`.",
                    )
                )

    return findings


def audit_runner_config(data: dict[str, Any], file_path: str = "runner-config.json") -> list[AuditFinding]:
    """Audit self-hosted runner configuration (JSON/YAML-like dict) for CICD-015 & CICD-016."""
    findings: list[AuditFinding] = []
    ephemeral = data.get("ephemeral")
    if ephemeral is False or (ephemeral is None and data.get("runner_mode") == "persistent"):
        findings.append(
            _make_finding(
                "CICD-015",
                file_path,
                1,
                "Self-hosted runner configuration is persistent (`ephemeral: false`); enable ephemeral single-use runners.",
            )
        )
    egress = str(data.get("egress_policy", data.get("egressPolicy", ""))).lower()
    if egress not in {"block", "deny", "allowlist"}:
        findings.append(
            _make_finding(
                "CICD-016",
                file_path,
                1,
                "Self-hosted runner configuration lacks restrictive `egress_policy` (`block`/`allowlist`).",
            )
        )
    return findings


def _is_oidc_or_runner_json(data: Any) -> str | None:
    if not isinstance(data, dict):
        return None
    if "Statement" in data or "attribute_condition" in data:
        return "oidc"
    if any(k in data for k in ("ephemeral", "runner_mode", "egress_policy", "egressPolicy", "runner_group")):
        return "runner"
    return None


def audit_cicd_path(path: str | Path) -> CICDAuditReport:
    """Audit a single file or directory tree of workflows, OIDC policies, and runner configs."""
    target = Path(path)
    if not target.exists():
        raise FileNotFoundError(f"CI/CD audit target does not exist: {target}")

    files: list[Path] = []
    if target.is_file():
        files = [target]
    else:
        for p in sorted(target.rglob("*")):
            if not p.is_file():
                continue
            if p.suffix.lower() in {".yml", ".yaml", ".json"}:
                files.append(p)

    findings: list[AuditFinding] = []
    scanned = 0

    for fp in files:
        text = fp.read_text(encoding="utf-8", errors="replace")
        rel = str(fp)
        if fp.suffix.lower() == ".json":
            try:
                parsed = json.loads(text)
            except json.JSONDecodeError:
                continue
            kind = _is_oidc_or_runner_json(parsed)
            if kind == "oidc":
                scanned += 1
                findings.extend(audit_oidc_trust_policy(parsed, rel))
            elif kind == "runner":
                scanned += 1
                findings.extend(audit_runner_config(parsed, rel))
        else:
            # Inspect YAML files that look like GitHub Actions workflows
            if re.search(r"^jobs\s*:", text, re.MULTILINE) or re.search(r"^on\s*:", text, re.MULTILINE):
                scanned += 1
                findings.extend(audit_workflow_text(text, rel))

    score, grade = compute_score_and_grade(findings)
    counts: dict[str, int] = {}
    for f in findings:
        counts[f.rule_id] = counts.get(f.rule_id, 0) + 1

    return CICDAuditReport(
        target=str(target),
        files_scanned=scanned,
        score=score,
        grade=grade,
        findings=findings,
        rule_counts=counts,
    )


if __name__ == "__main__":
    import sys

    if len(sys.argv) < 2:
        print("Usage: python3 cicd_runner_auditor.py <workflow_or_dir>", file=sys.stderr)
        sys.exit(1)
    report = audit_cicd_path(sys.argv[1])
    print(json.dumps(report.to_dict(), indent=2))
