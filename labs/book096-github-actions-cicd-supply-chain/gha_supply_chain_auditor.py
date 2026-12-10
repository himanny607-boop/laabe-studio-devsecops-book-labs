"""Zero-dependency GitHub Actions CI/CD Supply-Chain Static Auditor (24 Rules).

Implements 24 production security rules (GHA-001 through GHA-024) on top of
`gha_yaml_parser.py` using only the Python 3.11+ standard library.

Outputs deterministic 0-100 security scores, A+ to F grades, JSON, GitHub PR
Markdown review tables, and SARIF 2.1.0 reports with 0/1/2 CLI exit codes.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass, field
from datetime import date
import json
from pathlib import Path
import re
import sys
from typing import Any

from gha_yaml_parser import (
    LineNode,
    ParsedDocument,
    SuppressionDirective,
    YAMLParseError,
    parse_yaml,
    parse_yaml_file,
)


SEVERITY_ORDER: dict[str, int] = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}

SEVERITY_DEDUCTION: dict[str, int] = {
    "CRITICAL": 18,
    "HIGH": 10,
    "MEDIUM": 5,
    "LOW": 2,
}

SARIF_LEVEL: dict[str, str] = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
}


@dataclass(frozen=True)
class RuleSpec:
    """Metadata specification for one of the 24 audit rules."""

    rule_id: str
    title: str
    severity: str
    category: str
    description: str
    remediation: str


RULE_CATALOG: dict[str, RuleSpec] = {
    "GHA-001": RuleSpec(
        rule_id="GHA-001",
        title="Floating Branch or Latest Action Reference",
        severity="CRITICAL",
        category="Action Pinning",
        description="Remote GitHub Action references a mutable branch or moving pointer (@main, @master, @latest, @HEAD, @develop).",
        remediation="Pin the action to an immutable 40-character full Git commit SHA with a version comment (e.g., uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2).",
    ),
    "GHA-002": RuleSpec(
        rule_id="GHA-002",
        title="Unpinned Mutable Tag on Remote Action",
        severity="HIGH",
        category="Action Pinning",
        description="Remote GitHub Action is pinned to a mutable tag (e.g., @v4) instead of a 40-character hexadecimal Git commit SHA.",
        remediation="Resolve the tag to its full 40-hex commit SHA and keep the semver tag as an inline comment for Dependabot/Renovate updates.",
    ),
    "GHA-003": RuleSpec(
        rule_id="GHA-003",
        title="Unpinned Docker Image Missing Digest",
        severity="HIGH",
        category="Action Pinning",
        description="A docker:// action, job container, or service container uses a mutable image tag without an immutable @sha256:<64-hex> digest.",
        remediation="Pin container references to their immutable SHA-256 manifest digest (e.g., image:tag@sha256:...).",
    ),
    "GHA-004": RuleSpec(
        rule_id="GHA-004",
        title="Unpinned Remote Reusable Workflow",
        severity="MEDIUM",
        category="Action Pinning",
        description="A remote reusable workflow call (`jobs.<id>.uses`) is not pinned to a full 40-character commit SHA.",
        remediation="Pin external reusable workflows to a verified 40-hex commit SHA or move shared workflows into the same repository under `./.github/workflows/`.",
    ),
    "GHA-005": RuleSpec(
        rule_id="GHA-005",
        title="Missing Explicit Top-Level Permissions Block",
        severity="HIGH",
        category="Token Governance",
        description="Workflow omits a top-level `permissions:` declaration, inheriting repository default GITHUB_TOKEN scopes.",
        remediation="Declare `permissions: {}` or `permissions: { contents: read }` at workflow top level and grant write scopes only to specific jobs.",
    ),
    "GHA-006": RuleSpec(
        rule_id="GHA-006",
        title="Overly Broad `permissions: write-all`",
        severity="CRITICAL",
        category="Token Governance",
        description="Workflow or job grants `permissions: write-all`, enabling write access across every repository API scope.",
        remediation="Replace `write-all` with least-privilege explicit scopes (e.g., `contents: read`).",
    ),
    "GHA-007": RuleSpec(
        rule_id="GHA-007",
        title="High-Privilege Write Scope Broadly Granted",
        severity="HIGH",
        category="Token Governance",
        description="Sensitive write permissions (`contents`, `packages`, `security-events`, `actions`, `deployments`) are granted at workflow top level or combined across PR workflows.",
        remediation="Keep top-level permissions read-only (`contents: read` or `{}`) and isolate sensitive write scopes to dedicated single-purpose jobs.",
    ),
    "GHA-008": RuleSpec(
        rule_id="GHA-008",
        title="Pwn Request: `pull_request_target` Checks Out Untrusted PR Head",
        severity="CRITICAL",
        category="Trigger Isolation",
        description="A `pull_request_target` workflow checks out the untrusted pull request head ref/SHA inside a privileged base-repository context.",
        remediation="Never check out untrusted PR head code under `pull_request_target`. Split untrusted build steps into `pull_request` and privileged commentary into a separate verified workflow.",
    ),
    "GHA-009": RuleSpec(
        rule_id="GHA-009",
        title="Untrusted Checkout or Artifact Execution in `workflow_run`",
        severity="CRITICAL",
        category="Trigger Isolation",
        description="A privileged `workflow_run` workflow checks out the triggering head ref/SHA or executes downloaded artifacts from an untrusted run.",
        remediation="Treat `workflow_run` inputs and downloaded artifacts as untrusted data; validate metadata strictly and never execute downloaded scripts or build files.",
    ),
    "GHA-010": RuleSpec(
        rule_id="GHA-010",
        title="Unrestricted `pull_request_target` Workflow",
        severity="HIGH",
        category="Trigger Isolation",
        description="Workflow uses `pull_request_target` with shell execution or write permissions without a repository/maintainer guard condition.",
        remediation="Use standard `pull_request` whenever write secrets are unnecessary, or enforce strict `if:` guards and read-only base execution.",
    ),
    "GHA-011": RuleSpec(
        rule_id="GHA-011",
        title="Expression Injection in `run:` Shell Block",
        severity="CRITICAL",
        category="Script Injection",
        description="An untrusted GitHub event expression (`${{ github.event.* }}` or `${{ github.head_ref }}`) is interpolated directly into a `run:` shell script.",
        remediation="Pass untrusted expressions through step `env:` variables and reference them with double quotes inside the shell (e.g., `\"$ISSUE_TITLE\"`).",
    ),
    "GHA-012": RuleSpec(
        rule_id="GHA-012",
        title="Expression Injection in `actions/github-script` Inline Script",
        severity="CRITICAL",
        category="Script Injection",
        description="An untrusted GitHub expression is interpolated directly into `with.script` of `actions/github-script`.",
        remediation="Read untrusted values via `context.payload.*` or `process.env.*` inside JavaScript instead of `${{ ... }}` template interpolation.",
    ),
    "GHA-013": RuleSpec(
        rule_id="GHA-013",
        title="Untrusted Data Written to `GITHUB_ENV` or `GITHUB_PATH`",
        severity="HIGH",
        category="Script Injection",
        description="Shell step writes untrusted expressions or unsanitized variables directly into `$GITHUB_ENV` or `$GITHUB_PATH`.",
        remediation="Never write untrusted PR/issue data into `$GITHUB_PATH`; when writing to `$GITHUB_ENV`, use randomized heredoc delimiters and strict allowlist validation.",
    ),
    "GHA-014": RuleSpec(
        rule_id="GHA-014",
        title="Long-Lived Static Cloud Credentials Detected",
        severity="HIGH",
        category="OIDC & Secrets",
        description="Workflow configures long-lived static cloud credentials (`AWS_ACCESS_KEY_ID`, `GCP_SA_KEY`, `AZURE_CREDENTIALS`, etc.) instead of short-lived OIDC federation.",
        remediation="Adopt GitHub OIDC (`id-token: write`) with cloud IAM Workload Identity Federation and remove static long-lived secrets.",
    ),
    "GHA-015": RuleSpec(
        rule_id="GHA-015",
        title="Workflow-Wide `id-token: write` Scope",
        severity="HIGH",
        category="OIDC & Secrets",
        description="`id-token: write` is declared at the workflow top level, allowing every job and third-party action to mint OIDC federation JWTs.",
        remediation="Remove `id-token: write` from top-level permissions and declare it only on the single cloud authentication/deployment job.",
    ),
    "GHA-016": RuleSpec(
        rule_id="GHA-016",
        title="OIDC Deployment Job Missing Environment Protection Gate",
        severity="MEDIUM",
        category="OIDC & Secrets",
        description="A job requesting `id-token: write` or cloud OIDC authentication omits a GitHub `environment:` protection rule (and/or explicit OIDC `audience`).",
        remediation="Bind OIDC jobs to a protected `environment:` (with branch/reviewer rules) and verify the `sub` and `aud` claims in cloud trust policies.",
    ),
    "GHA-017": RuleSpec(
        rule_id="GHA-017",
        title="Wholesale Secrets Exposure (`toJSON(secrets)` or External `secrets: inherit`)",
        severity="CRITICAL",
        category="OIDC & Secrets",
        description="Workflow serializes the entire `secrets` context via `toJSON(secrets)` or forwards all secrets via `secrets: inherit` to an external reusable workflow.",
        remediation="Pass only explicitly named individual secrets required by each step or trusted reusable workflow.",
    ),
    "GHA-018": RuleSpec(
        rule_id="GHA-018",
        title="Self-Hosted Runner Exposed to Untrusted Triggers",
        severity="HIGH",
        category="Runner Hardening",
        description="A `self-hosted` runner is targeted by a workflow triggered on `pull_request`, `pull_request_target`, `issues`, or `issue_comment`.",
        remediation="Use ephemeral GitHub-hosted runners for public/PR workflows, or strictly isolate ephemeral single-use self-hosted runners behind approval gates.",
    ),
    "GHA-019": RuleSpec(
        rule_id="GHA-019",
        title="`actions/checkout` Missing `persist-credentials: false`",
        severity="MEDIUM",
        category="Runner Hardening",
        description="`actions/checkout` does not explicitly set `persist-credentials: false`, leaving the GITHUB_TOKEN persisted inside `.git/config`.",
        remediation="Add `persist-credentials: false` under `with:` on every `actions/checkout` step unless an explicit authenticated push follows.",
    ),
    "GHA-020": RuleSpec(
        rule_id="GHA-020",
        title="Unverified Remote Script Piped to Shell",
        severity="HIGH",
        category="Pipeline Integrity",
        description="Shell step pipes a remote download directly into a shell interpreter (`curl | sh`, `wget | bash`) without cryptographic checksum verification.",
        remediation="Download pinned release binaries, verify their SHA-256 digest against a committed checksum file, or install via a locked package manager.",
    ),
    "GHA-021": RuleSpec(
        rule_id="GHA-021",
        title="Sensitive or Overly Broad Artifact Upload Path",
        severity="MEDIUM",
        category="Pipeline Integrity",
        description="`actions/upload-artifact` uploads sensitive paths (`.`, `.git`, `.env`, `~/.ssh`) or sets `include-hidden-files: true` on a broad workspace root.",
        remediation="Upload only explicit build output directories (e.g., `dist/`) and avoid including `.git` or hidden credential files.",
    ),
    "GHA-022": RuleSpec(
        rule_id="GHA-022",
        title="Job Missing `timeout-minutes` Safeguard",
        severity="LOW",
        category="Runner Hardening",
        description="Job omits `timeout-minutes`, defaulting to 360 minutes (6 hours) and exposing runner compute to hung processes or resource abuse.",
        remediation="Set a tight explicit `timeout-minutes:` value appropriate for the job (typically 10-30 minutes).",
    ),
    "GHA-023": RuleSpec(
        rule_id="GHA-023",
        title="Deployment or Write Workflow Missing `concurrency:` Control",
        severity="LOW",
        category="Pipeline Integrity",
        description="A deployment or write-privileged workflow lacks a `concurrency:` group, risking overlapping race conditions during releases.",
        remediation="Define a `concurrency:` group (with `cancel-in-progress: false` for deployments) to serialize state-mutating runs.",
    ),
    "GHA-024": RuleSpec(
        rule_id="GHA-024",
        title="Expired or Incomplete Inline Suppression Directive",
        severity="MEDIUM",
        category="Governance",
        description="An `# actionshield:ignore` suppression directive is expired, uses an invalid date, or lacks mandatory `reason=` and `expires=YYYY-MM-DD` metadata.",
        remediation="Remediate the underlying finding or renew the time-boxed exception with a valid justification and future ISO-8601 expiration date.",
    ),
}


@dataclass
class Finding:
    """Single security finding emitted by the static auditor."""

    rule_id: str
    title: str
    severity: str
    category: str
    file: str
    line: int
    end_line: int
    message: str
    remediation: str
    job: str = ""
    step: str = ""
    evidence: str = ""
    suppressed: bool = False
    suppression_reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AuditReport:
    """Complete deterministic audit report for one or more workflow files."""

    files_scanned: list[str]
    score: int
    grade: str
    findings: list[Finding] = field(default_factory=list)
    suppressed_findings: list[Finding] = field(default_factory=list)
    summary: dict[str, int] = field(default_factory=dict)
    rule_count: int = len(RULE_CATALOG)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": "gha-supply-chain-auditor",
            "version": "1.0.0",
            "rule_count": self.rule_count,
            "files_scanned": self.files_scanned,
            "score": self.score,
            "grade": self.grade,
            "summary": self.summary,
            "findings": [f.to_dict() for f in self.findings],
            "suppressed_findings": [f.to_dict() for f in self.suppressed_findings],
        }


_HEX_SHA_40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_DOCKER_DIGEST_RE = re.compile(r"@sha256:[0-9a-fA-F]{64}$")
_FLOATING_REFS = {"main", "master", "head", "latest", "develop", "dev", "trunk", "next", "edge"}
_HIGH_RISK_WRITE_SCOPES = {
    "contents",
    "packages",
    "security-events",
    "actions",
    "deployments",
    "statuses",
    "checks",
    "pull-requests",
}
_EXPR_RE = re.compile(r"\$\{\{\s*(.*?)\s*\}\}", re.DOTALL)

_UNTRUSTED_CONTEXT_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bgithub\.event\.issue\.(?:title|body)\b"),
    re.compile(r"\bgithub\.event\.pull_request\.(?:title|body|head\.ref|head\.label|head\.repo\.default_branch)\b"),
    re.compile(r"\bgithub\.event\.comment\.body\b"),
    re.compile(r"\bgithub\.event\.review\.body\b"),
    re.compile(r"\bgithub\.event\.review_comment\.body\b"),
    re.compile(r"\bgithub\.event\.discussion\.(?:title|body)\b"),
    re.compile(r"\bgithub\.event\.pages(?:\[[^\]]+\]|\.\*)\.page_name\b"),
    re.compile(r"\bgithub\.event\.commits(?:\[[^\]]+\]|\.\*)\.(?:message|author\.name|author\.email)\b"),
    re.compile(r"\bgithub\.event\.head_commit\.(?:message|author\.name|author\.email)\b"),
    re.compile(r"\bgithub\.event\.workflow_run\.(?:head_branch|head_commit\.message|head_commit\.author\.name)\b"),
    re.compile(r"\bgithub\.head_ref\b"),
)

_PR_HEAD_CHECKOUT_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"github\.event\.pull_request\.head\.(?:sha|ref)"),
    re.compile(r"refs/pull/\$\{\{.*?\}\}/(?:head|merge)"),
    re.compile(r"github\.head_ref"),
)

_WORKFLOW_RUN_HEAD_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"github\.event\.workflow_run\.head_(?:sha|branch)"),
)

_STATIC_CLOUD_CRED_KEYS = {
    "aws_access_key_id",
    "aws_secret_access_key",
    "aws_session_token",
    "aws-access-key-id",
    "aws-secret-access-key",
    "gcp_sa_key",
    "google_credentials",
    "credentials_json",
    "azure_credentials",
    "arm_client_secret",
    "creds",
}

_STATIC_CLOUD_SECRET_RE = re.compile(
    r"secrets\.(?:AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|GCP_SA_KEY|GOOGLE_CREDENTIALS|AZURE_CREDENTIALS|ARM_CLIENT_SECRET)",
    re.IGNORECASE,
)

_PIPE_TO_SHELL_RE = re.compile(
    r"(?:(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|da|z|k)?sh\b|\b(?:ba|da|z)?sh\s+<\(\s*(?:curl|wget)\b)",
    re.IGNORECASE,
)

_GITHUB_ENV_PATH_RE = re.compile(r">>\s*\"?\$\{?GITHUB_(?:ENV|PATH)\}?\"?")
_TOJSON_SECRETS_RE = re.compile(r"\btojson\s*\(\s*secrets\s*\)", re.IGNORECASE)
_ISO_DATE_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})$")

_OIDC_CLOUD_ACTIONS = (
    "aws-actions/configure-aws-credentials",
    "google-github-actions/auth",
    "azure/login",
)

_UNTRUSTED_PR_TRIGGERS = {
    "pull_request",
    "pull_request_target",
    "issues",
    "issue_comment",
    "discussion",
    "discussion_comment",
}

_SENSITIVE_ARTIFACT_PATHS = {".", "./", "/", "*", ".git", ".env", "~/.ssh", "$HOME/.ssh"}


def _compute_grade(score: int) -> str:
    if score >= 95:
        return "A+"
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def _extract_triggers(on_node: LineNode | None) -> set[str]:
    if on_node is None:
        return set()
    val = on_node.unwrap()
    if isinstance(val, str):
        return {val}
    if isinstance(val, list):
        return {str(item) for item in val if isinstance(item, str)}
    if isinstance(val, dict):
        return {str(k) for k in val.keys()}
    return set()


def _parse_iso_date(raw: str | None) -> date | None:
    if not raw:
        return None
    m = _ISO_DATE_RE.match(raw.strip())
    if not m:
        return None
    try:
        return date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
    except ValueError:
        return None


def _find_untrusted_expressions(text: str) -> list[str]:
    matches: list[str] = []
    for expr_match in _EXPR_RE.finditer(text):
        inner = expr_match.group(1)
        for pat in _UNTRUSTED_CONTEXT_PATTERNS:
            if pat.search(inner):
                matches.append(expr_match.group(0))
                break
    return matches


def _line_offset_in_node(node: LineNode, snippet: str) -> int:
    """Compute exact source line number of a matching snippet inside a block scalar."""
    if not isinstance(node.value, str):
        return node.line
    start = node.content_start_line or node.line
    for idx, ln in enumerate(node.value.splitlines()):
        if snippet in ln:
            return start + idx
    return node.line


def _normalize_action_name(uses_str: str) -> str:
    return uses_str.split("@", 1)[0].strip().lower()


def _has_fork_guard(condition: Any) -> bool:
    if not isinstance(condition, str):
        return False
    low = condition.lower()
    guard_markers = (
        "head.repo.full_name == github.repository",
        "head.repo.fork == false",
        "author_association",
        "contains(github.event.pull_request.labels",
        "github.actor ==",
    )
    return any(marker in low for marker in guard_markers)


class WorkflowAuditor:
    """Stateless 24-rule GitHub Actions supply-chain auditor."""

    def __init__(self, as_of: date | None = None) -> None:
        self.as_of = as_of or date.today()

    def audit_text(self, yaml_text: str, source: str = "<memory>") -> AuditReport:
        doc = parse_yaml(yaml_text, source=source)
        return self.audit_document(doc)

    def audit_file(self, path: str | Path) -> AuditReport:
        doc = parse_yaml_file(path)
        return self.audit_document(doc)

    def audit_paths(self, paths: list[Path]) -> AuditReport:
        all_findings: list[Finding] = []
        all_suppressed: list[Finding] = []
        scanned: list[str] = []
        for path in paths:
            report = self.audit_file(path)
            scanned.extend(report.files_scanned)
            all_findings.extend(report.findings)
            all_suppressed.extend(report.suppressed_findings)
        return self._build_report(scanned, all_findings, all_suppressed)

    def audit_document(self, doc: ParsedDocument) -> AuditReport:
        raw_findings: list[Finding] = []
        root = doc.root
        file_name = doc.source

        # Evaluate suppression directives first (GHA-024) and separate valid ones.
        valid_suppressions: list[SuppressionDirective] = []
        for directive in doc.suppressions:
            exp_date = _parse_iso_date(directive.expires)
            if not directive.reason:
                raw_findings.append(
                    self._make_finding(
                        "GHA-024",
                        file_name,
                        directive.line,
                        directive.line,
                        f"Inline suppression for {','.join(directive.rule_ids)} is missing required `reason=\"...\"` justification.",
                        evidence=directive.raw,
                    )
                )
            elif exp_date is None:
                raw_findings.append(
                    self._make_finding(
                        "GHA-024",
                        file_name,
                        directive.line,
                        directive.line,
                        f"Inline suppression for {','.join(directive.rule_ids)} has missing or invalid `expires=YYYY-MM-DD` date ({directive.expires!r}).",
                        evidence=directive.raw,
                    )
                )
            elif exp_date < self.as_of:
                raw_findings.append(
                    self._make_finding(
                        "GHA-024",
                        file_name,
                        directive.line,
                        directive.line,
                        f"Inline suppression for {','.join(directive.rule_ids)} expired on {directive.expires} (audit date: {self.as_of.isoformat()}).",
                        evidence=directive.raw,
                    )
                )
            else:
                valid_suppressions.append(directive)

        if not isinstance(root.value, dict):
            return self._finalize_document(file_name, raw_findings, valid_suppressions)

        on_node = root.get_node("on")
        triggers = _extract_triggers(on_node)
        top_perms_node = root.get_node("permissions")
        top_concurrency = root.get_node("concurrency")
        top_env_node = root.get_node("env")
        jobs_node = root.get_node("jobs")

        # Rule GHA-005 / GHA-006 / GHA-007 / GHA-015 at workflow top level.
        top_has_write = False
        if top_perms_node is None:
            raw_findings.append(
                self._make_finding(
                    "GHA-005",
                    file_name,
                    root.line,
                    root.line,
                    "Workflow lacks a top-level `permissions:` declaration; default GITHUB_TOKEN scopes may be overly permissive.",
                )
            )
        else:
            top_has_write = self._check_permissions_node(
                top_perms_node,
                file_name=file_name,
                is_top_level=True,
                job_id="",
                triggers=triggers,
                findings=raw_findings,
            )

        # Check top-level env for static cloud credentials & toJSON(secrets).
        if top_env_node is not None:
            self._check_env_mapping(top_env_node, file_name, job_id="", step_label="", findings=raw_findings)

        has_deploy_or_write_job = top_has_write
        any_job_has_concurrency = False

        if jobs_node is not None and isinstance(jobs_node.value, dict):
            for job_id, job_node in jobs_node.iter_mapping():
                if not isinstance(job_node.value, dict):
                    continue
                job_is_write_or_deploy, job_has_conc = self._audit_job(
                    job_id=job_id,
                    job_node=job_node,
                    file_name=file_name,
                    triggers=triggers,
                    top_perms_node=top_perms_node,
                    top_has_write=top_has_write,
                    findings=raw_findings,
                )
                if job_is_write_or_deploy:
                    has_deploy_or_write_job = True
                if job_has_conc:
                    any_job_has_concurrency = True

        # Rule GHA-023: Deployment or write-privileged workflow missing concurrency control.
        if has_deploy_or_write_job and top_concurrency is None and not any_job_has_concurrency:
            anchor_line = root.line
            if on_node is not None:
                anchor_line = on_node.line
            raw_findings.append(
                self._make_finding(
                    "GHA-023",
                    file_name,
                    anchor_line,
                    anchor_line,
                    "Deployment or write-privileged workflow does not configure a `concurrency:` group to prevent overlapping release race conditions.",
                )
            )

        return self._finalize_document(file_name, raw_findings, valid_suppressions)

    def _audit_job(
        self,
        job_id: str,
        job_node: LineNode,
        file_name: str,
        triggers: set[str],
        top_perms_node: LineNode | None,
        top_has_write: bool,
        findings: list[Finding],
    ) -> tuple[bool, bool]:
        job_perms_node = job_node.get_node("permissions")
        job_env_node = job_node.get_node("env")
        job_environment_node = job_node.get_node("environment")
        job_concurrency_node = job_node.get_node("concurrency")
        job_uses_node = job_node.get_node("uses")
        job_secrets_node = job_node.get_node("secrets")
        job_runs_on_node = job_node.get_node("runs-on")
        job_timeout_node = job_node.get_node("timeout-minutes")
        job_if_val = job_node.get("if")
        job_container_node = job_node.get_node("container")
        job_services_node = job_node.get_node("services")
        steps_node = job_node.get_node("steps")

        job_has_write = False
        job_has_id_token_write = False

        if job_perms_node is not None:
            job_has_write = self._check_permissions_node(
                job_perms_node,
                file_name=file_name,
                is_top_level=False,
                job_id=job_id,
                triggers=triggers,
                findings=findings,
            )
            if isinstance(job_perms_node.value, dict):
                id_tok = job_perms_node.get("id-token")
                if isinstance(id_tok, str) and id_tok.lower() == "write":
                    job_has_id_token_write = True
            elif isinstance(job_perms_node.value, str) and job_perms_node.value.lower() == "write-all":
                job_has_id_token_write = True

        # Rule GHA-004: Reusable workflow call pinning + GHA-017 secrets: inherit.
        if job_uses_node is not None and isinstance(job_uses_node.value, str):
            uses_val = job_uses_node.value.strip()
            is_local_wf = uses_val.startswith("./")
            if not is_local_wf:
                if "@" not in uses_val or not _HEX_SHA_40_RE.match(uses_val.rsplit("@", 1)[1]):
                    findings.append(
                        self._make_finding(
                            "GHA-004",
                            file_name,
                            job_uses_node.line,
                            job_uses_node.end_line or job_uses_node.line,
                            f"Reusable workflow `{uses_val}` is not pinned to a 40-character commit SHA.",
                            job=job_id,
                            evidence=uses_val,
                        )
                    )
                if job_secrets_node is not None and str(job_secrets_node.unwrap()).strip().lower() == "inherit":
                    findings.append(
                        self._make_finding(
                            "GHA-017",
                            file_name,
                            job_secrets_node.line,
                            job_secrets_node.line,
                            f"Job `{job_id}` passes `secrets: inherit` to external reusable workflow `{uses_val}`.",
                            job=job_id,
                            evidence="secrets: inherit",
                        )
                    )

        # Rule GHA-003 on job container and services.
        if job_container_node is not None:
            self._check_container_node(job_container_node, file_name, job_id, "container", findings)
        if job_services_node is not None and isinstance(job_services_node.value, dict):
            for svc_name, svc_node in job_services_node.iter_mapping():
                self._check_container_node(svc_node, file_name, job_id, f"services.{svc_name}", findings)

        # Rule GHA-018: Self-hosted runner exposed to untrusted PR/issue triggers.
        if job_runs_on_node is not None and (triggers & _UNTRUSTED_PR_TRIGGERS):
            if self._uses_self_hosted(job_runs_on_node.unwrap()):
                findings.append(
                    self._make_finding(
                        "GHA-018",
                        file_name,
                        job_runs_on_node.line,
                        job_runs_on_node.end_line or job_runs_on_node.line,
                        f"Job `{job_id}` targets a `self-hosted` runner on untrusted trigger(s): {', '.join(sorted(triggers & _UNTRUSTED_PR_TRIGGERS))}.",
                        job=job_id,
                        evidence=str(job_runs_on_node.unwrap()),
                    )
                )

        # Rule GHA-022: Missing timeout-minutes on standard jobs (non-reusable).
        if job_uses_node is None and steps_node is not None and job_timeout_node is None:
            findings.append(
                self._make_finding(
                    "GHA-022",
                    file_name,
                    job_node.line,
                    job_node.line,
                    f"Job `{job_id}` omits `timeout-minutes` (defaults to 360 minutes).",
                    job=job_id,
                )
            )

        # Check job-level env.
        if job_env_node is not None:
            self._check_env_mapping(job_env_node, file_name, job_id=job_id, step_label="", findings=findings)

        # Inspect steps.
        has_shell_run = False
        checked_out_pr_head = False
        downloaded_artifact = False
        executed_untrusted_run_artifact = False
        uses_oidc_cloud_action = False
        oidc_action_line = job_node.line
        has_explicit_audience = False

        if steps_node is not None and isinstance(steps_node.value, list):
            for idx, step_node in enumerate(steps_node.iter_sequence(), start=1):
                if not isinstance(step_node.value, dict):
                    continue
                step_name = step_node.get("name") or f"step #{idx}"
                step_uses_node = step_node.get_node("uses")
                step_with_node = step_node.get_node("with")
                step_run_node = step_node.get_node("run")
                step_env_node = step_node.get_node("env")

                if step_env_node is not None:
                    self._check_env_mapping(step_env_node, file_name, job_id=job_id, step_label=str(step_name), findings=findings)

                if step_uses_node is not None and isinstance(step_uses_node.value, str):
                    uses_val = step_uses_node.value.strip()
                    self._check_action_pinning(uses_val, step_uses_node, file_name, job_id, str(step_name), findings)

                    action_base = _normalize_action_name(uses_val)
                    if action_base == "actions/checkout":
                        pr_head_hit = self._check_checkout_step(
                            step_node=step_node,
                            step_with_node=step_with_node,
                            file_name=file_name,
                            job_id=job_id,
                            step_name=str(step_name),
                            triggers=triggers,
                            findings=findings,
                        )
                        if pr_head_hit:
                            checked_out_pr_head = True

                    elif action_base == "actions/github-script":
                        self._check_github_script_step(
                            step_with_node=step_with_node,
                            file_name=file_name,
                            job_id=job_id,
                            step_name=str(step_name),
                            findings=findings,
                        )

                    elif action_base == "actions/upload-artifact":
                        self._check_upload_artifact_step(
                            step_with_node=step_with_node,
                            step_line=step_node.line,
                            file_name=file_name,
                            job_id=job_id,
                            step_name=str(step_name),
                            findings=findings,
                        )

                    elif action_base in ("actions/download-artifact", "dawidd6/action-download-artifact"):
                        downloaded_artifact = True

                    elif any(action_base.startswith(prefix) for prefix in _OIDC_CLOUD_ACTIONS):
                        uses_oidc_cloud_action = True
                        oidc_action_line = step_uses_node.line
                        if step_with_node is not None and isinstance(step_with_node.value, dict):
                            if step_with_node.get_node("audience") is not None:
                                has_explicit_audience = True

                # Check `with:` for static cloud creds & toJSON(secrets).
                if step_with_node is not None:
                    self._check_with_mapping(step_with_node, file_name, job_id=job_id, step_label=str(step_name), findings=findings)

                # Inspect `run:` block.
                if step_run_node is not None and isinstance(step_run_node.value, str):
                    has_shell_run = True
                    run_text = step_run_node.value
                    self._check_run_script(
                        run_node=step_run_node,
                        run_text=run_text,
                        file_name=file_name,
                        job_id=job_id,
                        step_name=str(step_name),
                        findings=findings,
                    )
                    if "workflow_run" in triggers and downloaded_artifact:
                        executed_untrusted_run_artifact = True

        # Rule GHA-009: workflow_run downloading artifact and executing shell steps.
        if "workflow_run" in triggers and executed_untrusted_run_artifact:
            findings.append(
                self._make_finding(
                    "GHA-009",
                    file_name,
                    job_node.line,
                    job_node.line,
                    f"Job `{job_id}` under `workflow_run` downloads artifacts from a triggering run and executes shell commands in the same privileged context.",
                    job=job_id,
                )
            )

        # Rule GHA-010: Unrestricted pull_request_target workflow (when not already caught by GHA-008 checkout).
        if "pull_request_target" in triggers and not checked_out_pr_head:
            effective_write = job_has_write or (job_perms_node is None and (top_has_write or top_perms_node is None))
            if (effective_write or has_shell_run) and not _has_fork_guard(job_if_val):
                findings.append(
                    self._make_finding(
                        "GHA-010",
                        file_name,
                        job_node.line,
                        job_node.line,
                        f"Job `{job_id}` runs under privileged `pull_request_target` without a fork/maintainer `if:` guard.",
                        job=job_id,
                    )
                )

        # Rule GHA-016: OIDC deployment job missing environment protection gate (or explicit audience when custom).
        if (job_has_id_token_write or uses_oidc_cloud_action) and job_environment_node is None:
            anchor = job_perms_node.line if job_perms_node is not None else oidc_action_line
            extra = "" if has_explicit_audience else " and does not set an explicit OIDC `audience`"
            findings.append(
                self._make_finding(
                    "GHA-016",
                    file_name,
                    anchor,
                    anchor,
                    f"OIDC job `{job_id}` lacks a protected GitHub `environment:` gate{extra}.",
                    job=job_id,
                )
            )

        is_deploy_or_write = job_has_write or job_has_id_token_write or (job_environment_node is not None)
        return is_deploy_or_write, (job_concurrency_node is not None)

    def _check_permissions_node(
        self,
        perms_node: LineNode,
        file_name: str,
        is_top_level: bool,
        job_id: str,
        triggers: set[str],
        findings: list[Finding],
    ) -> bool:
        val = perms_node.value
        if isinstance(val, str):
            low = val.strip().lower()
            if low == "write-all":
                findings.append(
                    self._make_finding(
                        "GHA-006",
                        file_name,
                        perms_node.line,
                        perms_node.line,
                        f"{'Top-level' if is_top_level else f'Job `{job_id}`'} grants `permissions: write-all`.",
                        job=job_id,
                        evidence="permissions: write-all",
                    )
                )
                return True
            return False

        if not isinstance(val, dict):
            return False

        has_any_write = False
        high_risk_writes: list[tuple[str, LineNode]] = []
        for scope, scope_node in perms_node.iter_mapping():
            scope_val = str(scope_node.unwrap()).strip().lower()
            if scope_val == "write":
                has_any_write = True
                if scope == "id-token" and is_top_level:
                    findings.append(
                        self._make_finding(
                            "GHA-015",
                            file_name,
                            scope_node.line,
                            scope_node.line,
                            "Top-level `permissions:` grants `id-token: write` to every job in the workflow.",
                            evidence="id-token: write",
                        )
                    )
                elif scope in _HIGH_RISK_WRITE_SCOPES:
                    high_risk_writes.append((scope, scope_node))

        if is_top_level and high_risk_writes:
            scopes_str = ", ".join(f"{s}: write" for s, _ in high_risk_writes)
            first_node = high_risk_writes[0][1]
            findings.append(
                self._make_finding(
                    "GHA-007",
                    file_name,
                    first_node.line,
                    first_node.line,
                    f"Workflow top-level `permissions:` grants sensitive write scope(s): {scopes_str}. Scope writes to specific jobs instead.",
                    evidence=scopes_str,
                )
            )
        elif not is_top_level and high_risk_writes:
            pr_triggered = bool(triggers & {"pull_request", "pull_request_target"})
            if len(high_risk_writes) >= 2 or (
                pr_triggered and any(s in {"contents", "packages", "security-events"} for s, _ in high_risk_writes)
            ):
                scopes_str = ", ".join(f"{s}: write" for s, _ in high_risk_writes)
                first_node = high_risk_writes[0][1]
                findings.append(
                    self._make_finding(
                        "GHA-007",
                        file_name,
                        first_node.line,
                        first_node.line,
                        f"Job `{job_id}` declares broad high-risk write scope(s): {scopes_str}.",
                        job=job_id,
                        evidence=scopes_str,
                    )
                )

        return has_any_write

    def _check_action_pinning(
        self,
        uses_val: str,
        node: LineNode,
        file_name: str,
        job_id: str,
        step_name: str,
        findings: list[Finding],
    ) -> None:
        # Local composite actions are pinned to the checked-out commit.
        if uses_val.startswith("./") or uses_val.startswith(".\\"):
            return

        if uses_val.startswith("docker://"):
            if not _DOCKER_DIGEST_RE.search(uses_val):
                findings.append(
                    self._make_finding(
                        "GHA-003",
                        file_name,
                        node.line,
                        node.line,
                        f"Docker action `{uses_val}` is missing an immutable `@sha256:<64-hex>` digest.",
                        job=job_id,
                        step=step_name,
                        evidence=uses_val,
                    )
                )
            return

        if "@" not in uses_val:
            findings.append(
                self._make_finding(
                    "GHA-001",
                    file_name,
                    node.line,
                    node.line,
                    f"Action `{uses_val}` omits an explicit version ref or commit SHA.",
                    job=job_id,
                    step=step_name,
                    evidence=uses_val,
                )
            )
            return

        ref = uses_val.rsplit("@", 1)[1].strip()
        if ref.lower() in _FLOATING_REFS:
            findings.append(
                self._make_finding(
                    "GHA-001",
                    file_name,
                    node.line,
                    node.line,
                    f"Action `{uses_val}` references mutable floating branch/tag `@{ref}`.",
                    job=job_id,
                    step=step_name,
                    evidence=uses_val,
                )
            )
            return

        if not _HEX_SHA_40_RE.match(ref):
            findings.append(
                self._make_finding(
                    "GHA-002",
                    file_name,
                    node.line,
                    node.line,
                    f"Action `{uses_val}` is pinned to mutable tag `@{ref}` instead of a 40-character Git commit SHA.",
                    job=job_id,
                    step=step_name,
                    evidence=uses_val,
                )
            )

    def _check_container_node(
        self,
        node: LineNode,
        file_name: str,
        job_id: str,
        label: str,
        findings: list[Finding],
    ) -> None:
        image_node: LineNode | None = None
        if isinstance(node.value, str):
            image_node = node
        elif isinstance(node.value, dict):
            image_node = node.get_node("image")
        if image_node is None or not isinstance(image_node.value, str):
            return
        image = image_node.value.strip()
        if image and not _DOCKER_DIGEST_RE.search(image):
            findings.append(
                self._make_finding(
                    "GHA-003",
                    file_name,
                    image_node.line,
                    image_node.line,
                    f"Job `{job_id}` {label} image `{image}` is not pinned with an `@sha256:<64-hex>` digest.",
                    job=job_id,
                    evidence=image,
                )
            )

    def _check_checkout_step(
        self,
        step_node: LineNode,
        step_with_node: LineNode | None,
        file_name: str,
        job_id: str,
        step_name: str,
        triggers: set[str],
        findings: list[Finding],
    ) -> bool:
        checked_out_pr_head = False
        persist_val: Any = None
        ref_node: LineNode | None = None

        if step_with_node is not None and isinstance(step_with_node.value, dict):
            persist_val = step_with_node.get("persist-credentials")
            ref_node = step_with_node.get_node("ref")

        # Rule GHA-019: persist-credentials: false must be explicitly set.
        if persist_val is not False:
            findings.append(
                self._make_finding(
                    "GHA-019",
                    file_name,
                    step_node.line,
                    step_node.line,
                    f"`actions/checkout` in step `{step_name}` does not explicitly set `persist-credentials: false`.",
                    job=job_id,
                    step=step_name,
                )
            )

        if ref_node is not None and isinstance(ref_node.value, str):
            ref_val = ref_node.value
            if "pull_request_target" in triggers and any(p.search(ref_val) for p in _PR_HEAD_CHECKOUT_PATTERNS):
                checked_out_pr_head = True
                findings.append(
                    self._make_finding(
                        "GHA-008",
                        file_name,
                        ref_node.line,
                        ref_node.line,
                        f"`actions/checkout` checks out untrusted PR head `{ref_val}` inside a `pull_request_target` workflow.",
                        job=job_id,
                        step=step_name,
                        evidence=ref_val,
                    )
                )
            if "workflow_run" in triggers and any(p.search(ref_val) for p in _WORKFLOW_RUN_HEAD_PATTERNS):
                findings.append(
                    self._make_finding(
                        "GHA-009",
                        file_name,
                        ref_node.line,
                        ref_node.line,
                        f"`actions/checkout` checks out untrusted triggering ref `{ref_val}` inside a `workflow_run` workflow.",
                        job=job_id,
                        step=step_name,
                        evidence=ref_val,
                    )
                )

        return checked_out_pr_head

    def _check_github_script_step(
        self,
        step_with_node: LineNode | None,
        file_name: str,
        job_id: str,
        step_name: str,
        findings: list[Finding],
    ) -> None:
        if step_with_node is None or not isinstance(step_with_node.value, dict):
            return
        script_node = step_with_node.get_node("script")
        if script_node is None or not isinstance(script_node.value, str):
            return
        untrusted = _find_untrusted_expressions(script_node.value)
        for expr in untrusted:
            hit_line = _line_offset_in_node(script_node, expr)
            findings.append(
                self._make_finding(
                    "GHA-012",
                    file_name,
                    hit_line,
                    hit_line,
                    f"Untrusted expression `{expr}` is interpolated directly inside `actions/github-script` `script:` block.",
                    job=job_id,
                    step=step_name,
                    evidence=expr,
                )
            )

    def _check_run_script(
        self,
        run_node: LineNode,
        run_text: str,
        file_name: str,
        job_id: str,
        step_name: str,
        findings: list[Finding],
    ) -> None:
        # Rule GHA-011: Untrusted expression directly interpolated in run:.
        for expr in _find_untrusted_expressions(run_text):
            hit_line = _line_offset_in_node(run_node, expr)
            findings.append(
                self._make_finding(
                    "GHA-011",
                    file_name,
                    hit_line,
                    hit_line,
                    f"Untrusted expression `{expr}` is directly interpolated inside `run:` shell script.",
                    job=job_id,
                    step=step_name,
                    evidence=expr,
                )
            )

        # Rule GHA-017: toJSON(secrets) inside run:.
        if _TOJSON_SECRETS_RE.search(run_text):
            m = _TOJSON_SECRETS_RE.search(run_text)
            snippet = m.group(0) if m else "toJSON(secrets)"
            hit_line = _line_offset_in_node(run_node, snippet)
            findings.append(
                self._make_finding(
                    "GHA-017",
                    file_name,
                    hit_line,
                    hit_line,
                    "Workflow serializes the entire `secrets` context with `toJSON(secrets)` inside a shell step.",
                    job=job_id,
                    step=step_name,
                    evidence=snippet,
                )
            )

        # Rule GHA-013: Untrusted expression written to GITHUB_ENV or GITHUB_PATH.
        start_line = run_node.content_start_line or run_node.line
        for offset, line_str in enumerate(run_text.splitlines()):
            if _GITHUB_ENV_PATH_RE.search(line_str):
                if _find_untrusted_expressions(line_str) or "GITHUB_PATH" in line_str and ("$" in line_str.split(">>")[0]):
                    findings.append(
                        self._make_finding(
                            "GHA-013",
                            file_name,
                            start_line + offset,
                            start_line + offset,
                            "Shell command writes untrusted or dynamic data directly into `$GITHUB_ENV` / `$GITHUB_PATH`.",
                            job=job_id,
                            step=step_name,
                            evidence=line_str.strip(),
                        )
                    )

            # Rule GHA-020: Unverified remote script piped to shell.
            if _PIPE_TO_SHELL_RE.search(line_str):
                findings.append(
                    self._make_finding(
                        "GHA-020",
                        file_name,
                        start_line + offset,
                        start_line + offset,
                        "Remote script is piped directly into a shell interpreter without checksum verification.",
                        job=job_id,
                        step=step_name,
                        evidence=line_str.strip(),
                    )
                )

    def _check_env_mapping(
        self,
        env_node: LineNode,
        file_name: str,
        job_id: str,
        step_label: str,
        findings: list[Finding],
    ) -> None:
        if not isinstance(env_node.value, dict):
            return
        for key, val_node in env_node.iter_mapping():
            val_str = str(val_node.unwrap() or "")
            if _TOJSON_SECRETS_RE.search(val_str):
                findings.append(
                    self._make_finding(
                        "GHA-017",
                        file_name,
                        val_node.line,
                        val_node.line,
                        f"Environment variable `{key}` serializes all repository secrets via `toJSON(secrets)`.",
                        job=job_id,
                        step=step_label,
                        evidence=f"{key}: {val_str}",
                    )
                )
            if key.lower() in _STATIC_CLOUD_CRED_KEYS or _STATIC_CLOUD_SECRET_RE.search(val_str):
                findings.append(
                    self._make_finding(
                        "GHA-014",
                        file_name,
                        val_node.line,
                        val_node.line,
                        f"Static long-lived cloud credential `{key}` configured in `env:`. Migrate to short-lived OIDC federation.",
                        job=job_id,
                        step=step_label,
                        evidence=f"{key}: {val_str}",
                    )
                )

    def _check_with_mapping(
        self,
        with_node: LineNode,
        file_name: str,
        job_id: str,
        step_label: str,
        findings: list[Finding],
    ) -> None:
        if not isinstance(with_node.value, dict):
            return
        for key, val_node in with_node.iter_mapping():
            val_str = str(val_node.unwrap() or "")
            if _TOJSON_SECRETS_RE.search(val_str):
                findings.append(
                    self._make_finding(
                        "GHA-017",
                        file_name,
                        val_node.line,
                        val_node.line,
                        f"Action input `{key}` exposes the entire `secrets` context via `toJSON(secrets)`.",
                        job=job_id,
                        step=step_label,
                        evidence=f"{key}: {val_str}",
                    )
                )
            if key.lower() in _STATIC_CLOUD_CRED_KEYS and ("secrets." in val_str or val_str.strip()):
                findings.append(
                    self._make_finding(
                        "GHA-014",
                        file_name,
                        val_node.line,
                        val_node.line,
                        f"Action input `{key}` supplies static cloud credentials instead of OIDC Workload Identity Federation.",
                        job=job_id,
                        step=step_label,
                        evidence=f"{key}: {val_str}",
                    )
                )

    def _check_upload_artifact_step(
        self,
        step_with_node: LineNode | None,
        step_line: int,
        file_name: str,
        job_id: str,
        step_name: str,
        findings: list[Finding],
    ) -> None:
        if step_with_node is None or not isinstance(step_with_node.value, dict):
            return
        path_node = step_with_node.get_node("path")
        include_hidden = step_with_node.get("include-hidden-files")
        if path_node is not None and isinstance(path_node.value, str):
            raw_paths = [p.strip() for p in path_node.value.splitlines() if p.strip()]
            for p in raw_paths:
                norm = p.rstrip("/") if p not in ("/", "./") else p
                if (
                    p in _SENSITIVE_ARTIFACT_PATHS
                    or norm in _SENSITIVE_ARTIFACT_PATHS
                    or ".git" in p
                    or ".env" in p
                    or ".ssh" in p
                ):
                    findings.append(
                        self._make_finding(
                            "GHA-021",
                            file_name,
                            path_node.line,
                            path_node.end_line or path_node.line,
                            f"`actions/upload-artifact` uploads sensitive or overly broad path `{p}`.",
                            job=job_id,
                            step=step_name,
                            evidence=p,
                        )
                    )
                    return
        if include_hidden is True:
            findings.append(
                self._make_finding(
                    "GHA-021",
                    file_name,
                    step_with_node.line if step_with_node else step_line,
                    step_with_node.line if step_with_node else step_line,
                    "`actions/upload-artifact` enables `include-hidden-files: true`, risking leakage of `.git/config` or `.env` files.",
                    job=job_id,
                    step=step_name,
                    evidence="include-hidden-files: true",
                )
            )

    def _uses_self_hosted(self, runs_on: Any) -> bool:
        if isinstance(runs_on, str):
            return "self-hosted" in runs_on.lower()
        if isinstance(runs_on, list):
            return any(isinstance(x, str) and "self-hosted" in x.lower() for x in runs_on)
        if isinstance(runs_on, dict):
            labels = runs_on.get("labels")
            group = runs_on.get("group")
            return self._uses_self_hosted(labels) or (isinstance(group, str) and "self-hosted" in group.lower())
        return False

    def _make_finding(
        self,
        rule_id: str,
        file_name: str,
        line: int,
        end_line: int,
        message: str,
        job: str = "",
        step: str = "",
        evidence: str = "",
    ) -> Finding:
        spec = RULE_CATALOG[rule_id]
        return Finding(
            rule_id=rule_id,
            title=spec.title,
            severity=spec.severity,
            category=spec.category,
            file=file_name,
            line=line,
            end_line=end_line,
            message=message,
            remediation=spec.remediation,
            job=job,
            step=step,
            evidence=evidence,
        )

    def _finalize_document(
        self,
        file_name: str,
        raw_findings: list[Finding],
        valid_suppressions: list[SuppressionDirective],
    ) -> AuditReport:
        active: list[Finding] = []
        suppressed: list[Finding] = []
        for f in raw_findings:
            matched_dir: SuppressionDirective | None = None
            if f.rule_id != "GHA-024":
                for directive in valid_suppressions:
                    if f.rule_id in directive.rule_ids and directive.applies_to_line(f.line, f.end_line):
                        matched_dir = directive
                        break
            if matched_dir is not None:
                f.suppressed = True
                f.suppression_reason = f"{matched_dir.reason} (expires {matched_dir.expires})"
                suppressed.append(f)
            else:
                active.append(f)
        return self._build_report([file_name], active, suppressed)

    def _build_report(
        self,
        files_scanned: list[str],
        active: list[Finding],
        suppressed: list[Finding],
    ) -> AuditReport:
        active.sort(key=lambda f: (-SEVERITY_ORDER[f.severity], f.file, f.line, f.rule_id))
        summary = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "SUPPRESSED": len(suppressed)}
        total_deduction = 0
        for f in active:
            summary[f.severity] += 1
            total_deduction += SEVERITY_DEDUCTION[f.severity]

        score = max(0, 100 - total_deduction)
        if summary["CRITICAL"] > 0:
            score = min(score, 59)
        grade = _compute_grade(score)
        return AuditReport(
            files_scanned=files_scanned,
            score=score,
            grade=grade,
            findings=active,
            suppressed_findings=suppressed,
            summary=summary,
        )


def format_text(report: AuditReport) -> str:
    """Format an AuditReport as concise terminal output."""
    lines = [
        f"GitHub Actions Supply-Chain Audit | Score: {report.score}/100 (Grade {report.grade})",
        f"Files scanned: {len(report.files_scanned)} | "
        f"CRITICAL: {report.summary.get('CRITICAL', 0)} | "
        f"HIGH: {report.summary.get('HIGH', 0)} | "
        f"MEDIUM: {report.summary.get('MEDIUM', 0)} | "
        f"LOW: {report.summary.get('LOW', 0)} | "
        f"SUPPRESSED: {report.summary.get('SUPPRESSED', 0)}",
    ]
    if not report.findings:
        lines.append("PASS: No active supply-chain findings detected.")
        return "\n".join(lines)
    lines.append("")
    for f in report.findings:
        loc = f"{f.file}:{f.line}"
        lines.append(f"[{f.severity:<8}] {f.rule_id} {loc} - {f.message}")
        lines.append(f"           Fix: {f.remediation}")
    return "\n".join(lines)


def format_markdown(report: AuditReport) -> str:
    """Format an AuditReport as a GitHub Pull Request Markdown review table."""
    lines = [
        "## GitHub Actions Supply-Chain Audit Report",
        "",
        f"**Security Score:** `{report.score}/100` (**Grade {report.grade}**) | "
        f"**Critical:** `{report.summary.get('CRITICAL', 0)}` | "
        f"**High:** `{report.summary.get('HIGH', 0)}` | "
        f"**Medium:** `{report.summary.get('MEDIUM', 0)}` | "
        f"**Low:** `{report.summary.get('LOW', 0)}` | "
        f"**Suppressed:** `{report.summary.get('SUPPRESSED', 0)}`",
        "",
    ]
    if not report.findings:
        lines.append("All scanned workflow files passed the 24-rule supply-chain hardening check.")
        return "\n".join(lines)

    lines.append("| Severity | Rule | Location | Finding | Remediation |")
    lines.append("| :--- | :--- | :--- | :--- | :--- |")
    for f in report.findings:
        msg = f.message.replace("|", "\\|")
        rem = f.remediation.replace("|", "\\|")
        loc = f"`{f.file}:{f.line}`"
        lines.append(f"| **{f.severity}** | `{f.rule_id}` | {loc} | {msg} | {rem} |")
    return "\n".join(lines)


def format_sarif(report: AuditReport) -> str:
    """Format an AuditReport as a compliant SARIF 2.1.0 JSON document."""
    rules_payload = []
    for spec in RULE_CATALOG.values():
        rules_payload.append(
            {
                "id": spec.rule_id,
                "name": spec.title,
                "shortDescription": {"text": spec.title},
                "fullDescription": {"text": spec.description},
                "help": {"text": spec.remediation},
                "defaultConfiguration": {"level": SARIF_LEVEL[spec.severity]},
                "properties": {
                    "category": spec.category,
                    "severity": spec.severity,
                    "tags": ["security", "github-actions", "supply-chain"],
                },
            }
        )

    results_payload = []
    for f in report.findings:
        results_payload.append(
            {
                "ruleId": f.rule_id,
                "level": SARIF_LEVEL[f.severity],
                "message": {"text": f.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file},
                            "region": {
                                "startLine": max(1, f.line),
                                "endLine": max(1, f.end_line),
                            },
                        }
                    }
                ],
                "properties": {
                    "severity": f.severity,
                    "job": f.job,
                    "step": f.step,
                    "remediation": f.remediation,
                },
            }
        )

    sarif_doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "gha-supply-chain-auditor",
                        "version": "1.0.0",
                        "informationUri": "https://laabe-studio.pages.dev/tools/",
                        "rules": rules_payload,
                    }
                },
                "results": results_payload,
                "properties": {
                    "score": report.score,
                    "grade": report.grade,
                    "summary": report.summary,
                },
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2)


def discover_workflow_files(targets: list[str]) -> list[Path]:
    """Resolve CLI file/directory arguments into sorted workflow YAML paths."""
    collected: list[Path] = []
    for raw in targets:
        p = Path(raw)
        if not p.exists():
            raise FileNotFoundError(f"Target path does not exist: {raw}")
        if p.is_file():
            collected.append(p)
        elif p.is_dir():
            for ext in ("*.yml", "*.yaml"):
                collected.extend(sorted(p.rglob(ext)))
    seen: set[Path] = set()
    unique: list[Path] = []
    for item in collected:
        resolved = item.resolve()
        if resolved not in seen:
            seen.add(resolved)
            unique.append(item)
    return unique


def evaluate_gate(report: AuditReport, fail_on: str = "HIGH", min_score: int = 0) -> int:
    """Return 0 if gate passes, 1 if findings exceed threshold or score < min_score."""
    threshold = SEVERITY_ORDER.get(fail_on.upper(), 3)
    if report.score < min_score:
        return 1
    for f in report.findings:
        if SEVERITY_ORDER[f.severity] >= threshold:
            return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    """CLI entry point returning 0 (pass), 1 (policy fail), or 2 (error)."""
    parser = argparse.ArgumentParser(
        prog="gha_supply_chain_auditor",
        description="Zero-dependency 24-rule GitHub Actions CI/CD supply-chain auditor.",
    )
    parser.add_argument(
        "targets",
        nargs="+",
        help="Workflow YAML file(s) or directory(ies) to audit.",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json", "markdown", "sarif"),
        default="text",
        help="Output format (default: text).",
    )
    parser.add_argument(
        "--fail-on",
        choices=("LOW", "MEDIUM", "HIGH", "CRITICAL", "NONE"),
        default="HIGH",
        help="Minimum severity that triggers exit code 1 (default: HIGH).",
    )
    parser.add_argument(
        "--min-score",
        type=int,
        default=0,
        help="Minimum required security score 0-100 (default: 0).",
    )
    parser.add_argument(
        "--as-of",
        default=None,
        help="Override audit date (YYYY-MM-DD) for deterministic expiration checks.",
    )
    parser.add_argument(
        "--output",
        default=None,
        help="Optional file path to write the rendered report.",
    )

    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    as_of_date: date | None = None
    if args.as_of is not None:
        as_of_date = _parse_iso_date(args.as_of)
        if as_of_date is None:
            print(f"Error: Invalid --as-of date {args.as_of!r}; expected YYYY-MM-DD.", file=sys.stderr)
            return 2

    try:
        files = discover_workflow_files(args.targets)
        if not files:
            print("Error: No .yml or .yaml workflow files found.", file=sys.stderr)
            return 2
        auditor = WorkflowAuditor(as_of=as_of_date)
        report = auditor.audit_paths(files)
    except (FileNotFoundError, OSError, YAMLParseError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        rendered = json.dumps(report.to_dict(), indent=2)
    elif args.format == "markdown":
        rendered = format_markdown(report)
    elif args.format == "sarif":
        rendered = format_sarif(report)
    else:
        rendered = format_text(report)

    if args.output:
        Path(args.output).write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)

    if args.fail_on == "NONE":
        return 0 if report.score >= args.min_score else 1
    return evaluate_gate(report, fail_on=args.fail_on, min_score=args.min_score)


if __name__ == "__main__":
    raise SystemExit(main())
