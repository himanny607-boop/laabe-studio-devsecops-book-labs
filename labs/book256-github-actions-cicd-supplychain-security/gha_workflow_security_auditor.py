#!/usr/bin/env python3
"""
Book256 Zero-Dependency Lab — Module 1:
GitHub Actions CI/CD Workflow & Composite Action Static Security Auditor (GHA001-GHA018).

Zero external dependencies (Python 3.11+ stdlib only). Supports JSON and OASIS SARIF 2.1.0 export.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class AuditRule:
    rule_id: str
    severity: str
    cwe: str
    title: str
    remediation: str


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    cwe: str
    line: int
    file: str
    message: str
    remediation: str


RULES: dict[str, AuditRule] = {
    "GHA001": AuditRule(
        "GHA001", "CRITICAL", "CWE-829",
        "Unpinned third-party action (mutable tag or branch instead of 40-char commit SHA)",
        "Pin every external `uses: owner/repo@<40-hex-sha>` with a trailing version comment.",
    ),
    "GHA002": AuditRule(
        "GHA002", "CRITICAL", "CWE-269",
        "Dangerous pull_request_target combined with untrusted PR head checkout (Pwn Request)",
        "Never checkout `github.event.pull_request.head.sha` or `head.ref` inside a `pull_request_target` workflow.",
    ),
    "GHA003": AuditRule(
        "GHA003", "CRITICAL", "CWE-78",
        "GitHub expression script injection via untrusted event context in shell run block",
        "Pass untrusted values (`github.event.issue.title`, `pull_request.title`, `comment.body`, `head_ref`) via step `env:` variables and double-quote `$VAR`.",
    ),
    "GHA004": AuditRule(
        "GHA004", "HIGH", "CWE-250",
        "Over-privileged workflow permissions (`write-all` or missing explicit least-privilege `permissions:` block)",
        "Declare top-level `permissions: {}` or `permissions: { contents: read }` and grant minimal job-level scopes only.",
    ),
    "GHA005": AuditRule(
        "GHA005", "HIGH", "CWE-522",
        "actions/checkout missing `persist-credentials: false`",
        "Set `with: persist-credentials: false` on `actions/checkout` so GITHUB_TOKEN is not stored in `.git/config`.",
    ),
    "GHA006": AuditRule(
        "GHA006", "HIGH", "CWE-798",
        "Hardcoded static cloud credential or API secret pattern inside workflow YAML",
        "Remove plaintext secrets immediately and migrate to GitHub OIDC federation (`id-token: write`) or encrypted environment secrets.",
    ),
    "GHA007": AuditRule(
        "GHA007", "CRITICAL", "CWE-284",
        "Self-hosted runner exposed to untrusted pull_request / fork execution",
        "Restrict `runs-on: self-hosted` exclusively to protected branches or ephemeral single-use runners isolated from public PRs.",
    ),
    "GHA008": AuditRule(
        "GHA008", "HIGH", "CWE-829",
        "Unverified remote script execution (`curl | bash` or `wget | sh`) in CI step",
        "Download versioned artifacts with pinned SHA-256 checksum verification before execution.",
    ),
    "GHA009": AuditRule(
        "GHA009", "MEDIUM", "CWE-400",
        "Job missing explicit `timeout-minutes` ceiling (default 360-minute runaway risk)",
        "Set an explicit `timeout-minutes` (e.g., 15-30) on every job to stop hung runners and CI credit drain.",
    ),
    "GHA010": AuditRule(
        "GHA010", "HIGH", "CWE-829",
        "Mutable container image tag (`:latest` or untagged without `@sha256:` digest)",
        "Pin job `container:` and `services:` images to immutable `@sha256:<64-hex>` digests.",
    ),
    "GHA011": AuditRule(
        "GHA011", "HIGH", "CWE-532",
        "Potential secret exfiltration or echo/print of `${{ secrets.* }}` in shell run block",
        "Never echo, curl, or serialize `${{ secrets.* }}` to stdout, logs, or external URLs.",
    ),
    "GHA012": AuditRule(
        "GHA012", "HIGH", "CWE-285",
        "Production deployment job missing protected `environment:` approval gate",
        "Attach `environment: production` with required reviewers and branch deployment policies to every deploy job.",
    ),
    "GHA013": AuditRule(
        "GHA013", "HIGH", "CWE-494",
        "Untrusted artifact download inside privileged `workflow_run` trigger (Artifact Poisoning)",
        "Treat artifacts from `workflow_run` as untrusted data; verify digests and never execute downloaded scripts directly.",
    ),
    "GHA014": AuditRule(
        "GHA014", "MEDIUM", "CWE-345",
        "Unsafe cache sharing or unpinned cache key risk across untrusted PR and release branches",
        "Scope cache keys with `hashFiles(...)` lockfile digests and avoid restoring mutable PR caches inside release jobs.",
    ),
    "GHA015": AuditRule(
        "GHA015", "HIGH", "CWE-250",
        "OIDC `id-token: write` granted at top-level workflow scope instead of narrowly on deploy job",
        "Move `id-token: write` to the specific cloud-federation job only; keep top-level `permissions: read-all` or `{}`.",
    ),
    "GHA016": AuditRule(
        "GHA016", "MEDIUM", "CWE-662",
        "Workflow missing `concurrency:` group with `cancel-in-progress` hygiene",
        "Define `concurrency: { group: ..., cancel-in-progress: true }` on PR workflows (and `false` on production deploys).",
    ),
    "GHA017": AuditRule(
        "GHA017", "HIGH", "CWE-20",
        "Unsafe `GITHUB_ENV` / `GITHUB_PATH` write using untrusted event expression",
        "Sanitize or avoid writing untrusted PR/issue metadata into `$GITHUB_ENV` or `$GITHUB_PATH`.",
    ),
    "GHA018": AuditRule(
        "GHA018", "MEDIUM", "CWE-345",
        "Release or publish job missing artifact attestation / SBOM provenance step",
        "Add `actions/attest-build-provenance` (pinned by SHA) or CycloneDX/SPDX SBOM attestation prior to publishing.",
    ),
}

SEVERITY_WEIGHTS = {"CRITICAL": 30, "HIGH": 15, "MEDIUM": 6, "LOW": 2}
SARIF_LEVELS = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}

UNTRUSTED_EXPR_RE = re.compile(
    r"\$\{\{\s*github\.("
    r"event\.issue\.(title|body)|"
    r"event\.pull_request\.(title|body|head\.ref|head\.label)|"
    r"event\.comment\.body|"
    r"event\.review\.body|"
    r"event\.discussion\.(title|body)|"
    r"event\.head_commit\.(message|author\.name|author\.email)|"
    r"event\.commits\[[^\]]*\]\.message|"
    r"head_ref"
    r")\s*\}\}",
    re.IGNORECASE,
)

SHA40_RE = re.compile(r"@[0-9a-fA-F]{40}(?:\s|$|#)")
USES_RE = re.compile(r"^\s*-?\s*uses:\s*['\"]?([^'\"\s#]+)['\"]?")
IMAGE_RE = re.compile(r"^\s*image:\s*['\"]?([^'\"\s#]+)['\"]?")
SECRET_LITERAL_RE = re.compile(
    r"(AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|"
    r"glpat-[A-Za-z0-9\-_]{20,}|sk_live_[A-Za-z0-9]{16,}|"
    r"AIza[0-9A-Za-z\-_]{30,}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)"
)
CURL_PIPE_RE = re.compile(r"\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(ba|z|da|a)?sh\b", re.IGNORECASE)
SECRET_ECHO_RE = re.compile(
    r"(echo|printf|curl|wget|nc|python3?|node)\b[^\n]*\$\{\{\s*secrets\.[A-Za-z0-9_]+\s*\}\}",
    re.IGNORECASE,
)
DEPLOY_NAME_RE = re.compile(r"(?:^|[_\-\s])(deploy|prod|production|release|publish)(?:$|[_\-\s])", re.IGNORECASE)
PUBLISH_NAME_RE = re.compile(r"(?:^|[_\-\s])(release|publish|docker[-_ ]?push|npm[-_ ]?publish|pypi)(?:$|[_\-\s])", re.IGNORECASE)


def _strip_comment(line: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            return line[:idx]
    return line


def _extract_jobs(lines: list[str]) -> list[dict[str, Any]]:
    jobs: list[dict[str, Any]] = []
    in_jobs = False
    jobs_indent = -1
    cur_job: dict[str, Any] | None = None
    job_indent = -1

    for idx, raw in enumerate(lines, 1):
        clean = _strip_comment(raw)
        if not clean.strip():
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        stripped = clean.strip()

        if indent == 0 and stripped.startswith("jobs:"):
            in_jobs = True
            jobs_indent = indent
            continue
        if in_jobs and indent == 0 and not stripped.startswith("-"):
            in_jobs = False
            if cur_job is not None:
                cur_job["end_line"] = idx - 1
                jobs.append(cur_job)
                cur_job = None
            continue
        if not in_jobs:
            continue

        if cur_job is None or indent <= job_indent:
            m_job = re.match(r"^([A-Za-z0-9_\-]+):\s*$", stripped)
            if m_job and indent > jobs_indent:
                if cur_job is not None:
                    cur_job["end_line"] = idx - 1
                    jobs.append(cur_job)
                job_indent = indent
                cur_job = {
                    "name": m_job.group(1),
                    "start_line": idx,
                    "end_line": len(lines),
                    "lines": [(idx, raw)],
                }
                continue
        if cur_job is not None:
            cur_job["lines"].append((idx, raw))

    if cur_job is not None:
        cur_job["end_line"] = len(lines)
        jobs.append(cur_job)
    return jobs


def audit_workflow_text(text: str, filename: str = "workflow.yml") -> list[Finding]:
    lines = text.splitlines()
    findings: list[Finding] = []

    def add(rule_id: str, line_no: int, detail: str) -> None:
        r = RULES[rule_id]
        findings.append(
            Finding(
                rule_id=r.rule_id,
                severity=r.severity,
                cwe=r.cwe,
                line=line_no,
                file=filename,
                message=f"{r.title}: {detail}",
                remediation=r.remediation,
            )
        )

    # Trigger detection (inspect top-level `on:` trigger block only)
    on_lines: list[str] = []
    in_on = False
    for raw in lines:
        c = _strip_comment(raw)
        if not c.strip():
            continue
        ind = len(raw) - len(raw.lstrip(" "))
        st = c.strip()
        if ind == 0:
            if re.match(r"^['\"]?on['\"]?:", st):
                in_on = True
                on_lines.append(st)
            else:
                in_on = False
        elif in_on:
            on_lines.append(st)
    on_text = "\n".join(on_lines)
    has_pr_target = bool(re.search(r"\bpull_request_target\b", on_text))
    has_pr = bool(re.search(r"\bpull_request\b", on_text))
    has_workflow_run = bool(re.search(r"\bworkflow_run\b", on_text))

    # Top-level permissions & concurrency & top-level id-token
    has_top_permissions = False
    has_top_concurrency = False
    in_top_perms = False
    top_perms_line = 1

    for idx, raw in enumerate(lines, 1):
        clean = _strip_comment(raw)
        stripped = clean.strip()
        if not stripped:
            continue
        indent = len(raw) - len(raw.lstrip(" "))

        if indent == 0:
            in_top_perms = False
            if stripped.startswith("permissions:"):
                has_top_permissions = True
                top_perms_line = idx
                val = stripped.split(":", 1)[1].strip()
                if val == "write-all":
                    add("GHA004", idx, "top-level `permissions: write-all` grants excessive repository scopes.")
                elif not val:
                    in_top_perms = True
            elif stripped.startswith("concurrency:"):
                has_top_concurrency = True
        elif in_top_perms and re.match(r"^id-token:\s*write\b", stripped):
            add("GHA015", idx, "top-level `id-token: write` exposes OIDC token minting to every job.")

    if not has_top_permissions:
        add("GHA004", 1, "missing explicit top-level `permissions:` declaration (defaults to permissive token).")

    if not has_top_concurrency:
        add("GHA016", 1, "workflow lacks a `concurrency:` block to govern overlapping runs.")

    # Line-by-line & block checks across whole workflow
    in_run_block = False
    run_indent = -1
    checkout_blocks: list[tuple[int, int, str]] = []  # (line, indent, raw_uses)

    for idx, raw in enumerate(lines, 1):
        clean = _strip_comment(raw)
        stripped = clean.strip()
        indent = len(raw) - len(raw.lstrip(" "))

        # GHA006: Hardcoded secret patterns
        if SECRET_LITERAL_RE.search(raw):
            add("GHA006", idx, "detected hardcoded cloud/API credential or private key literal.")

        # GHA001: Action pinning
        m_uses = USES_RE.match(raw)
        if m_uses:
            target = m_uses.group(1)
            if not target.startswith("./") and not target.startswith("docker://"):
                if not SHA40_RE.search(raw):
                    add("GHA001", idx, f"action `{target}` is not pinned to a full 40-character commit SHA.")
            if target.startswith("docker://") and "@sha256:" not in target:
                add("GHA010", idx, f"docker action `{target}` is missing an immutable `@sha256:` digest.")
            if "actions/checkout@" in target:
                checkout_blocks.append((idx, indent, target))

        # GHA010: container/service images
        m_img = IMAGE_RE.match(raw)
        if m_img:
            img = m_img.group(1)
            if "@sha256:" not in img and (img.endswith(":latest") or ":" not in img):
                add("GHA010", idx, f"container image `{img}` uses mutable tag instead of `@sha256:` digest.")

        # Track run: blocks (single-line and multi-line)
        if re.match(r"^\s*-?\s*run:\s*", clean):
            after = re.sub(r"^\s*-?\s*run:\s*", "", clean).strip()
            if after in ("|", "|-", "|+", ">", ">-", ">+"):
                in_run_block = True
                run_indent = indent
            else:
                in_run_block = False
                if UNTRUSTED_EXPR_RE.search(after):
                    add("GHA003", idx, "untrusted GitHub event expression interpolated directly into shell `run:`.")
                if CURL_PIPE_RE.search(after):
                    add("GHA008", idx, "pipes remote curl/wget payload directly into shell interpreter.")
                if SECRET_ECHO_RE.search(after):
                    add("GHA011", idx, "shell command passes `${{ secrets.* }}` directly to echo/network sink.")
                if ("GITHUB_ENV" in after or "GITHUB_PATH" in after) and UNTRUSTED_EXPR_RE.search(after):
                    add("GHA017", idx, "writes untrusted event expression into GITHUB_ENV or GITHUB_PATH.")
            continue

        if in_run_block:
            if stripped and indent <= run_indent:
                in_run_block = False
            else:
                if UNTRUSTED_EXPR_RE.search(raw):
                    add("GHA003", idx, "untrusted GitHub event expression interpolated inside multi-line `run:` block.")
                if CURL_PIPE_RE.search(raw):
                    add("GHA008", idx, "pipes remote curl/wget script directly into shell inside `run:` block.")
                if SECRET_ECHO_RE.search(raw):
                    add("GHA011", idx, "multi-line `run:` interpolates `${{ secrets.* }}` into echo/network command.")
                if ("GITHUB_ENV" in raw or "GITHUB_PATH" in raw) and UNTRUSTED_EXPR_RE.search(raw):
                    add("GHA017", idx, "writes untrusted event expression into GITHUB_ENV or GITHUB_PATH.")

    # Check checkout blocks for persist-credentials: false and pull_request_target head checkout
    for chk_line, chk_indent, _ in checkout_blocks:
        block_lines: list[tuple[int, str]] = []
        for j in range(chk_line, len(lines)):
            nxt = lines[j]
            if not nxt.strip():
                continue
            n_ind = len(nxt) - len(nxt.lstrip(" "))
            if n_ind <= chk_indent and re.match(r"^\s*-\s+", nxt):
                break
            if n_ind < chk_indent:
                break
            block_lines.append((j + 1, nxt))
        block_txt = "\n".join(x[1] for x in block_lines)
        if not re.search(r"persist-credentials:\s*false\b", block_txt, re.IGNORECASE):
            add("GHA005", chk_line, "`actions/checkout` does not explicitly set `persist-credentials: false`.")
        if has_pr_target and re.search(
            r"ref:\s*['\"]?\$\{\{\s*github\.event\.pull_request\.head\.(sha|ref)", block_txt, re.IGNORECASE
        ):
            add("GHA002", chk_line, "checks out untrusted PR head inside `pull_request_target` workflow.")

    # Job-level checks
    jobs = _extract_jobs(lines)
    for job in jobs:
        j_name = job["name"]
        j_start = job["start_line"]
        j_text = "\n".join(ln for _, ln in job["lines"])

        if re.search(r"permissions:\s*write-all\b", j_text):
            add("GHA004", j_start, f"job `{j_name}` declares `permissions: write-all`.")

        if not re.search(r"\btimeout-minutes:\s*\d+", j_text):
            add("GHA009", j_start, f"job `{j_name}` is missing explicit `timeout-minutes`.")

        if (has_pr or has_pr_target) and re.search(r"runs-on:.*self-hosted", j_text, re.IGNORECASE):
            add("GHA007", j_start, f"job `{j_name}` runs on `self-hosted` runner during pull request trigger.")

        if DEPLOY_NAME_RE.search(j_name) and not re.search(r"^\s+environment:", j_text, re.MULTILINE):
            add("GHA012", j_start, f"deployment job `{j_name}` lacks protected `environment:` approval gate.")

        if has_workflow_run and re.search(r"actions/download-artifact@", j_text):
            if not re.search(r"sha256sum|verify|attest", j_text, re.IGNORECASE):
                add("GHA013", j_start, f"job `{j_name}` downloads workflow_run artifact without digest verification.")

        if re.search(r"actions/cache@", j_text) and not re.search(r"hashFiles\(", j_text):
            add("GHA014", j_start, f"job `{j_name}` uses `actions/cache` without lockfile `hashFiles(...)` key pinning.")

        if PUBLISH_NAME_RE.search(j_name):
            if not re.search(r"attest-build-provenance|cyclonedx|spdx|sbom|cosign", j_text, re.IGNORECASE):
                add("GHA018", j_start, f"release/publish job `{j_name}` has no SBOM or SLSA build provenance attestation.")

    findings.sort(key=lambda f: (f.line, f.rule_id))
    return findings


def compute_blast_radius(findings: list[Finding]) -> dict[str, Any]:
    score = sum(SEVERITY_WEIGHTS.get(f.severity, 1) for f in findings)
    counts = {sev: 0 for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    if counts["CRITICAL"] > 0 or score >= 60:
        grade = "F"
    elif counts["HIGH"] > 0 or score >= 30:
        grade = "D"
    elif counts["MEDIUM"] > 0 or score >= 12:
        grade = "C"
    elif score > 0:
        grade = "B"
    else:
        grade = "A"
    return {"risk_score": score, "grade": grade, "counts": counts, "total_findings": len(findings)}


def to_sarif(findings: list[Finding], tool_version: str = "2.9.0") -> dict[str, Any]:
    sarif_rules = [
        {
            "id": r.rule_id,
            "name": r.rule_id,
            "shortDescription": {"text": r.title},
            "fullDescription": {"text": r.remediation},
            "properties": {"cwe": r.cwe, "severity": r.severity},
        }
        for r in RULES.values()
    ]
    results = [
        {
            "ruleId": f.rule_id,
            "level": SARIF_LEVELS.get(f.severity, "warning"),
            "message": {"text": f.message},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.file},
                        "region": {"startLine": max(1, f.line)},
                    }
                }
            ],
            "properties": {"cwe": f.cwe, "severity": f.severity, "remediation": f.remediation},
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
                        "name": "laabe-gha-supplychain-auditor",
                        "version": tool_version,
                        "informationUri": "https://github.com/himanny607-boop/laabe-studio-devsecops-book-labs",
                        "rules": sarif_rules,
                    }
                },
                "results": results,
            }
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="GitHub Actions CI/CD Security Auditor (GHA001-GHA018)")
    parser.add_argument("files", nargs="*", help="Workflow YAML files to audit")
    parser.add_argument("--list-rules", action="store_true", help="Print all 18 audit rules and exit")
    parser.add_argument("--sarif", action="store_true", help="Output OASIS SARIF 2.1.0 JSON")
    parser.add_argument("--fail-on", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"], default="HIGH")
    args = parser.parse_args(argv)

    if args.list_rules:
        print(json.dumps([asdict(r) for r in RULES.values()], indent=2))
        return 0

    all_findings: list[Finding] = []
    for fpath in args.files:
        p = Path(fpath)
        all_findings.extend(audit_workflow_text(p.read_text(encoding="utf-8"), filename=p.name))

    if args.sarif:
        print(json.dumps(to_sarif(all_findings), indent=2))
    else:
        print(
            json.dumps(
                {
                    "summary": compute_blast_radius(all_findings),
                    "findings": [asdict(f) for f in all_findings],
                },
                indent=2,
            )
        )

    order = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "NONE": 99}
    threshold = order[args.fail_on]
    if any(order.get(f.severity, 0) >= threshold for f in all_findings):
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
