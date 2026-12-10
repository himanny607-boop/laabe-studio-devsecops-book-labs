#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Zero-Dependency GitHub Actions Workflow & CI/CD Supply-Chain Security Auditor.
Companion engine to LS-65 / tool_110 and Book134 DevSecOps Handbook.
Implements rules GHA-001 through GHA-020 using Python 3.11+ standard library only.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any, Dict, List, Tuple


UNTRUSTED_EXPRESSION_RE = re.compile(
    r"\$\{\{\s*github\.event\.(?:"
    r"issue\.title|issue\.body|comment\.body|pull_request\.title|pull_request\.body|"
    r"pull_request\.head\.ref|pull_request\.head\.label|head_commit\.message|"
    r"commits\[[^\]]+\]\.message|discussion\.title|discussion\.body|review\.body"
    r")\s*\}\}|"
    r"\$\{\{\s*github\.head_ref\s*\}\}"
)

SHA40_RE = re.compile(r"@[0-9a-f]{40}\b")
WORKFLOW_SECRET_RE = re.compile(
    r"(?:\bgh[pousr]_[A-Za-z0-9_]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b|\bAKIA[0-9A-Z]{16}\b|\bsk-[A-Za-z0-9]{20,}\b)"
)


@dataclass
class GHAFinding:
    rule_id: str
    severity: str
    domain: str
    title: str
    message: str
    location: str
    remediation: str
    resource: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _extract_triggers(text: str) -> List[str]:
    """Extract top-level 'on:' trigger names from workflow YAML without PyYAML."""
    triggers: List[str] = []
    lines = text.splitlines()
    for i, line in enumerate(lines):
        m_inline = re.match(r"^on\s*:\s*\[([^\]]+)\]", line)
        if m_inline:
            triggers.extend(t.strip().strip("'\"") for t in m_inline.group(1).split(",") if t.strip())
            break
        m_single = re.match(r"^on\s*:\s*([A-Za-z0-9_-]+)\s*$", line)
        if m_single:
            triggers.append(m_single.group(1))
            break
        if re.match(r"^on\s*:\s*$", line):
            for nxt in lines[i + 1 :]:
                if not nxt.strip() or nxt.strip().startswith("#"):
                    continue
                if not nxt.startswith(" "):
                    break
                m_sub = re.match(r"^  ([A-Za-z0-9_-]+)\s*:", nxt)
                if m_sub:
                    triggers.append(m_sub.group(1))
            break
    return triggers


def _extract_jobs(text: str) -> Dict[str, Tuple[int, str]]:
    """Split top-level jobs section into {job_name: (start_line, block_text)}."""
    lines = text.splitlines()
    jobs_start = None
    for idx, line in enumerate(lines):
        if re.match(r"^jobs\s*:\s*$", line):
            jobs_start = idx + 1
            break
    if jobs_start is None:
        return {}

    jobs: Dict[str, Tuple[int, str]] = {}
    cur_job = None
    cur_line = 0
    cur_buf: List[str] = []

    for idx in range(jobs_start, len(lines)):
        line = lines[idx]
        if line and not line.startswith(" ") and not line.startswith("#"):
            break
        m_job = re.match(r"^  ([A-Za-z0-9_-]+)\s*:\s*$", line)
        if m_job:
            if cur_job is not None:
                jobs[cur_job] = (cur_line, "\n".join(cur_buf))
            cur_job = m_job.group(1)
            cur_line = idx + 1
            cur_buf = [line]
        elif cur_job is not None:
            cur_buf.append(line)

    if cur_job is not None:
        jobs[cur_job] = (cur_line, "\n".join(cur_buf))
    return jobs


def audit_workflow_yaml(text: str, source_name: str = "ci.yml") -> List[GHAFinding]:
    findings: List[GHAFinding] = []
    lines = text.splitlines()
    triggers = _extract_triggers(text)
    jobs = _extract_jobs(text)

    has_top_permissions = bool(re.search(r"^permissions\s*:", text, re.MULTILINE))
    has_write_all = bool(re.search(r"permissions\s*:\s*write-all\b", text))
    has_concurrency = bool(re.search(r"^concurrency\s*:", text, re.MULTILINE))

    # GHA-004: Missing explicit permissions or write-all
    if has_write_all:
        findings.append(
            GHAFinding(
                rule_id="GHA-004",
                severity="CRITICAL",
                domain="github_actions",
                title="Overly Permissive GITHUB_TOKEN (write-all)",
                message="Workflow explicitly sets permissions: write-all.",
                location=f"{source_name}:1",
                remediation="Set top-level permissions: {} (or contents: read) and grant minimal scopes per job.",
                resource=source_name,
            )
        )
    elif not has_top_permissions:
        findings.append(
            GHAFinding(
                rule_id="GHA-004",
                severity="HIGH",
                domain="github_actions",
                title="Missing Explicit Top-Level Permissions Block",
                message="Workflow omits an explicit top-level 'permissions:' block, relying on repository defaults.",
                location=f"{source_name}:1",
                remediation="Declare explicit least-privilege 'permissions: { contents: read }' at workflow root.",
                resource=source_name,
            )
        )

    # GHA-005: id-token: write combined with contents/packages write on PR trigger
    pr_triggers = {"pull_request", "pull_request_target", "issue_comment"}
    if set(triggers) & pr_triggers:
        if "id-token: write" in text and ("contents: write" in text or "packages: write" in text):
            findings.append(
                GHAFinding(
                    rule_id="GHA-005",
                    severity="CRITICAL",
                    domain="github_actions",
                    title="OIDC id-token:write Combined with Write Scopes on PR Trigger",
                    message=f"Workflow triggered by {triggers} grants both id-token: write and contents/packages write.",
                    location=f"{source_name}:1",
                    remediation="Separate untrusted PR checks from privileged OIDC deployment workflows.",
                    resource=source_name,
                )
            )

    # GHA-014: Broad workflow_run trigger without branch/actor guard
    if "workflow_run" in triggers:
        if not re.search(r"github\.event\.workflow_run\.head_branch\s*==|github\.event\.workflow_run\.conclusion\s*==\s*'success'", text):
            findings.append(
                GHAFinding(
                    rule_id="GHA-014",
                    severity="HIGH",
                    domain="github_actions",
                    title="Unconstrained workflow_run Privileged Trigger",
                    message="workflow_run trigger executes without verifying conclusion == 'success' and trusted head_branch.",
                    location=f"{source_name}:1",
                    remediation="Restrict workflow_run jobs with explicit if-guards verifying head_repository and conclusion.",
                    resource=source_name,
                )
            )

    # Line-by-line scans
    in_run_block = False
    run_indent = 0
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        loc = f"{source_name}:{idx}"
        if stripped.startswith("#"):
            continue

        # Track multiline run: | blocks
        m_run_start = re.match(r"^(\s*)(?:-\s*)?run\s*:\s*(.*)$", line)
        if m_run_start:
            run_indent = len(m_run_start.group(1))
            val = m_run_start.group(2).strip()
            in_run_block = val in ("|", ">", "|-", ">-")
            # Single-line run check
            if val and not in_run_block:
                if UNTRUSTED_EXPRESSION_RE.search(val):
                    findings.append(
                        GHAFinding(
                            rule_id="GHA-003",
                            severity="CRITICAL",
                            domain="github_actions",
                            title="Script Injection via Untrusted GitHub Expression",
                            message=f"Untrusted expression interpolated directly inside run step: {val[:90]}",
                            location=loc,
                            remediation="Pass untrusted fields via step env: variables and double-quote \"$VAR\" in shell.",
                        )
                    )
                if re.search(r"curl\b[^|\n]+\|\s*(?:sh|bash)\b|>>\s*\"?\$GITHUB_(?:ENV|PATH)\"?", val):
                    findings.append(
                        GHAFinding(
                            rule_id="GHA-009",
                            severity="HIGH",
                            domain="github_actions",
                            title="Unsafe Pipe-to-Shell or GITHUB_ENV/PATH Injection",
                            message="Step pipes remote script directly to shell or writes unsanitized input to GITHUB_ENV/PATH.",
                            location=loc,
                            remediation="Download artifacts with SHA-256 checksum verification and validate all GITHUB_ENV writes.",
                        )
                    )
                if re.search(r"\beval\s+", val):
                    findings.append(
                        GHAFinding(
                            rule_id="GHA-016",
                            severity="HIGH",
                            domain="github_actions",
                            title="Dynamic Shell eval Execution in Workflow",
                            message="Use of 'eval' inside GitHub Actions run step enables arbitrary command injection.",
                            location=loc,
                            remediation="Eliminate eval and use parameterized arrays or Python helper scripts.",
                        )
                    )
        elif in_run_block:
            cur_indent = len(line) - len(line.lstrip(" "))
            if stripped and cur_indent <= run_indent:
                in_run_block = False
            else:
                if UNTRUSTED_EXPRESSION_RE.search(line):
                    findings.append(
                        GHAFinding(
                            rule_id="GHA-003",
                            severity="CRITICAL",
                            domain="github_actions",
                            title="Script Injection via Untrusted GitHub Expression",
                            message=f"Untrusted expression interpolated in multiline run block: {stripped[:90]}",
                            location=loc,
                            remediation="Bind expressions to step-level env: keys rather than raw ${{ ... }} shell interpolation.",
                        )
                    )
                if re.search(r"curl\b[^|\n]+\|\s*(?:sh|bash)\b|>>\s*\"?\$GITHUB_(?:ENV|PATH)\"?", line):
                    findings.append(
                        GHAFinding(
                            rule_id="GHA-009",
                            severity="HIGH",
                            domain="github_actions",
                            title="Unsafe Pipe-to-Shell or GITHUB_ENV/PATH Injection",
                            message=f"Detected unsafe remote shell pipe or GITHUB_ENV/PATH write: {stripped[:80]}",
                            location=loc,
                            remediation="Verify cryptographic hashes before executing scripts and sanitize environment writes.",
                        )
                    )
                if re.search(r"\beval\s+", line):
                    findings.append(
                        GHAFinding(
                            rule_id="GHA-016",
                            severity="HIGH",
                            domain="github_actions",
                            title="Dynamic Shell eval Execution in Workflow",
                            message=f"Detected shell eval in run block: {stripped[:80]}",
                            location=loc,
                            remediation="Replace eval with safe parameter expansion or direct executable invocation.",
                        )
                    )
                if re.search(r"pip3?\s+install\s+(?!.*--require-hashes)(?!-e\s)(?!.*-r\s+requirements-lock)", line) or re.search(r"\bnpm\s+install\b(?!\s+--ignore-scripts)", line):
                    findings.append(
                        GHAFinding(
                            rule_id="GHA-019",
                            severity="MEDIUM",
                            domain="github_actions",
                            title="Unverified Package Installation Without Lockfile Hashes",
                            message=f"Package install command lacks hash/lockfile pinning: {stripped[:80]}",
                            location=loc,
                            remediation="Use 'pip install --require-hashes' or 'npm ci --ignore-scripts' in CI pipelines.",
                        )
                    )

        # GHA-001: Unpinned third-party uses:
        m_uses = re.match(r"^\s*(?:-\s*)?uses\s*:\s*['\"]?([^'\"#\s]+)['\"]?", line)
        if m_uses:
            target = m_uses.group(1)
            if not target.startswith("./") and not target.startswith("docker://"):
                if not SHA40_RE.search(target):
                    findings.append(
                        GHAFinding(
                            rule_id="GHA-001",
                            severity="HIGH",
                            domain="github_actions",
                            title="Third-Party Action Not Pinned to Full Commit SHA",
                            message=f"Action '{target}' uses a mutable tag/branch instead of a 40-char commit SHA.",
                            location=loc,
                            remediation="Pin all third-party actions to full 40-character commit SHAs with version comments.",
                            resource=target,
                        )
                    )

        # GHA-008: secrets: inherit or toJSON(secrets)
        if re.search(r"secrets\s*:\s*inherit\b|toJSON\(\s*secrets\s*\)", line, re.IGNORECASE):
            findings.append(
                GHAFinding(
                    rule_id="GHA-008",
                    severity="HIGH",
                    domain="github_actions",
                    title="Unscoped Secret Inheritance or Serialization",
                    message=f"Detected overly broad secret exposure: {stripped}",
                    location=loc,
                    remediation="Pass only explicitly required secrets to reusable workflows and never dump toJSON(secrets).",
                )
            )

        # GHA-010: Deprecated ::set-output or ::save-state
        if "::set-output" in line or "::save-state" in line:
            findings.append(
                GHAFinding(
                    rule_id="GHA-010",
                    severity="MEDIUM",
                    domain="github_actions",
                    title="Deprecated Insecure Workflow Command",
                    message="Workflow uses deprecated ::set-output or ::save-state stdout command.",
                    location=loc,
                    remediation="Migrate to $GITHUB_OUTPUT and $GITHUB_STATE environment files.",
                )
            )

        # GHA-012: Unpinned container image
        m_img = re.match(r"^\s*image\s*:\s*['\"]?([^'\"#\s]+)['\"]?", line)
        if m_img:
            img = m_img.group(1)
            if "@sha256:" not in img:
                findings.append(
                    GHAFinding(
                        rule_id="GHA-012",
                        severity="MEDIUM",
                        domain="github_actions",
                        title="Container Image Not Pinned by SHA-256 Digest",
                        message=f"Container image '{img}' lacks an immutable @sha256: digest.",
                        location=loc,
                        remediation="Pin container images with '@sha256:<64-hex-digest>'.",
                        resource=img,
                    )
                )

        # GHA-015: Static AWS long-lived keys in workflow env
        if re.search(r"AWS_SECRET_ACCESS_KEY\s*:", line):
            findings.append(
                GHAFinding(
                    rule_id="GHA-015",
                    severity="HIGH",
                    domain="github_actions",
                    title="Static Long-Lived Cloud Credentials Instead of OIDC",
                    message="Workflow references static AWS_SECRET_ACCESS_KEY instead of short-lived OIDC federation.",
                    location=loc,
                    remediation="Use aws-actions/configure-aws-credentials pinned by SHA with role-to-assume via OIDC.",
                )
            )

        # GHA-020: Hardcoded token literal in workflow
        if WORKFLOW_SECRET_RE.search(line):
            findings.append(
                GHAFinding(
                    rule_id="GHA-020",
                    severity="CRITICAL",
                    domain="github_actions",
                    title="Hardcoded API or GitHub Token in Workflow YAML",
                    message="Detected plaintext credential literal inside workflow definition.",
                    location=loc,
                    remediation="Revoke exposed token immediately and move secret to encrypted GitHub Environment Secrets.",
                )
            )

    # Job-level checks
    for job_name, (jline, jbody) in jobs.items():
        jloc = f"{source_name}:{jline}"

        # GHA-002: pull_request_target + checkout of PR head
        if "pull_request_target" in triggers and "actions/checkout" in jbody:
            if re.search(r"ref\s*:\s*\$\{\{\s*github\.event\.pull_request\.head\.(?:sha|ref)", jbody):
                findings.append(
                    GHAFinding(
                        rule_id="GHA-002",
                        severity="CRITICAL",
                        domain="github_actions",
                        title="Dangerous pull_request_target Checkout of Untrusted PR Head",
                        message=f"Job '{job_name}' runs on pull_request_target and checks out untrusted PR head code.",
                        location=jloc,
                        remediation="Never check out PR head code under pull_request_target; use standard pull_request without secrets.",
                        resource=job_name,
                    )
                )

        # GHA-006: actions/checkout without persist-credentials: false
        if "actions/checkout" in jbody and "persist-credentials: false" not in jbody:
            findings.append(
                GHAFinding(
                    rule_id="GHA-006",
                    severity="MEDIUM",
                    domain="github_actions",
                    title="Checkout Persists GITHUB_TOKEN in .git/config",
                    message=f"Job '{job_name}' uses actions/checkout without persist-credentials: false.",
                    location=jloc,
                    remediation="Set 'with: { persist-credentials: false }' on all actions/checkout steps.",
                    resource=job_name,
                )
            )

        # GHA-007: Self-hosted runner on untrusted PR trigger
        if (set(triggers) & pr_triggers) and re.search(r"runs-on\s*:.*self-hosted", jbody):
            findings.append(
                GHAFinding(
                    rule_id="GHA-007",
                    severity="CRITICAL",
                    domain="github_actions",
                    title="Self-Hosted Runner Exposed to Untrusted Pull Requests",
                    message=f"Job '{job_name}' schedules untrusted PR trigger on a self-hosted runner.",
                    location=jloc,
                    remediation="Run public/fork PR workflows strictly on ephemeral GitHub-hosted runners or isolated microVMs.",
                    resource=job_name,
                )
            )

        # GHA-011: Missing timeout-minutes
        if "timeout-minutes:" not in jbody:
            findings.append(
                GHAFinding(
                    rule_id="GHA-011",
                    severity="LOW",
                    domain="github_actions",
                    title="Job Missing Explicit timeout-minutes",
                    message=f"Job '{job_name}' relies on the 360-minute default timeout.",
                    location=jloc,
                    remediation="Set explicit 'timeout-minutes: 15' (or tailored cap) on every job.",
                    resource=job_name,
                )
            )

        # GHA-013: Artifact download in workflow_run without checksum validation
        if "workflow_run" in triggers and "download-artifact" in jbody and not re.search(r"sha256sum|shasum\s+-a\s+256", jbody):
            findings.append(
                GHAFinding(
                    rule_id="GHA-013",
                    severity="HIGH",
                    domain="github_actions",
                    title="Unverified Artifact Consumption in workflow_run",
                    message=f"Job '{job_name}' downloads untrusted artifact in workflow_run without SHA-256 verification.",
                    location=jloc,
                    remediation="Treat workflow_run artifacts as untrusted data; verify signed provenance or digests before use.",
                    resource=job_name,
                )
            )

        # GHA-017 & GHA-018: Deployment job missing concurrency & environment protection
        is_deploy_job = bool(re.search(r"(?:deploy|apply|release|prod)", job_name, re.IGNORECASE) or "terraform apply" in jbody)
        if is_deploy_job:
            if not has_concurrency and "concurrency:" not in jbody:
                findings.append(
                    GHAFinding(
                        rule_id="GHA-017",
                        severity="MEDIUM",
                        domain="github_actions",
                        title="Deployment Workflow Lacks Concurrency Lock",
                        message=f"Deployment job '{job_name}' lacks concurrency serialization, risking overlapping applies.",
                        location=jloc,
                        remediation="Add 'concurrency: { group: deploy-prod, cancel-in-progress: false }'.",
                        resource=job_name,
                    )
                )
            if "environment:" not in jbody:
                findings.append(
                    GHAFinding(
                        rule_id="GHA-018",
                        severity="HIGH",
                        domain="github_actions",
                        title="Production Deployment Job Lacks GitHub Environment Protection",
                        message=f"Deployment job '{job_name}' omits an 'environment:' declaration for required reviewers.",
                        location=jloc,
                        remediation="Bind deployment jobs to a protected GitHub Environment with required human reviewers.",
                        resource=job_name,
                    )
                )

    return findings


def audit_workflow_path(path: Path) -> List[GHAFinding]:
    return audit_workflow_yaml(path.read_text(encoding="utf-8"), source_name=path.name)
