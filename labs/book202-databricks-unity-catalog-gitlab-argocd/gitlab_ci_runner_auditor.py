#!/usr/bin/env python3
"""
GitLab CI Runner & Pipeline Supply-Chain Auditor (Pillar II: GLCI-001 .. GLCI-015)
==================================================================================
Zero-dependency Python 3.11+ static security analyzer for GitLab CI/CD pipelines
and Runner fleet configurations aligned with LS-117 and tool_246.

Supported inputs:
  - Normalized JSON snapshots (.json)
  - Native GitLab CI YAML pipelines (.gitlab-ci.yml / *.yml / *.yaml)
  - Native GitLab Runner TOML configs (config.toml / *.toml) via stdlib tomllib

Usage:
  PYTHONDONTWRITEBYTECODE=1 python3 -B gitlab_ci_runner_auditor.py \
      --target ./ci_configs --json findings.json
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tomllib
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

PILLAR = "gitlab_ci_runner"
TOOL_TAG = "tool_246"
PRODUCT_LINE = "LS-117"

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}

SHA40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
DIGEST_RE = re.compile(r"@sha256:[0-9a-fA-F]{64}$")

STATIC_SECRET_PATTERNS = (
    "AWS_SECRET_ACCESS_KEY",
    "AWS_ACCESS_KEY_ID",
    "DATABRICKS_TOKEN",
    "GCP_SA_KEY",
    "GOOGLE_CREDENTIALS",
    "AZURE_CLIENT_SECRET",
    "KUBE_TOKEN",
    "KUBECONFIG_B64",
    "GITLAB_PAT",
    "GL_PAT",
    "ARGOCD_AUTH_TOKEN",
)

SENSITIVE_ARTIFACT_PATTERNS = (
    ".env",
    ".pem",
    ".key",
    ".p12",
    "terraform.tfstate",
    "kubeconfig",
    "id_rsa",
    "credentials.json",
)


@dataclass(frozen=True)
class RuleMeta:
    rule_id: str
    title: str
    severity: str
    cwe: str
    compliance: tuple[str, ...]
    remediation: str


RULES: dict[str, RuleMeta] = {
    "GLCI-001": RuleMeta(
        rule_id="GLCI-001",
        title="Privileged Docker-in-Docker (privileged=true / docker:dind) enables container escape",
        severity="CRITICAL",
        cwe="CWE-250",
        compliance=("SOC 2 CC6.1", "ISO 27001:2022 A.8.9", "SLSA Level 3", "NIST SP 800-204D"),
        remediation=(
            "Set privileged = false on all GitLab Runners and replace docker:dind with "
            "rootless Kaniko, Buildah, or BuildKit daemonless builders."
        ),
    ),
    "GLCI-002": RuleMeta(
        rule_id="GLCI-002",
        title="GitLab Runner lacks non-root user, cap_drop=ALL, or seccomp isolation",
        severity="HIGH",
        cwe="CWE-250",
        compliance=("SOC 2 CC6.1", "ISO 27001:2022 A.8.9", "NIST SP 800-204D"),
        remediation=(
            "Configure Kubernetes/Docker runner pod_security_context with run_as_non_root=true, "
            "allow_privilege_escalation=false, cap_drop=['ALL'], and RuntimeDefault seccomp."
        ),
    ),
    "GLCI-003": RuleMeta(
        rule_id="GLCI-003",
        title="Pipeline relies on static long-lived Cloud/PAT secrets instead of GitLab OIDC id_tokens",
        severity="CRITICAL",
        cwe="CWE-798",
        compliance=("SOC 2 CC6.1", "SLSA Level 3", "NIST SP 800-204D", "PCI-DSS 4.0 Req 6.3"),
        remediation=(
            "Migrate cloud, Databricks, and Kubernetes authentication to short-lived GitLab CI "
            "id_tokens (OIDC JWT federation) with narrow aud/sub claims."
        ),
    ),
    "GLCI-004": RuleMeta(
        rule_id="GLCI-004",
        title="Sensitive CI/CD variable is not both masked and protected",
        severity="HIGH",
        cwe="CWE-532",
        compliance=("SOC 2 CC6.1", "ISO 27001:2022 A.8.12", "PCI-DSS 4.0 Req 6.3"),
        remediation=(
            "Mark all secret CI/CD variables as masked=true and protected=true, and scope "
            "environment_scope to specific deployment tiers."
        ),
    ),
    "GLCI-005": RuleMeta(
        rule_id="GLCI-005",
        title="Mutable GitLab CI include: template reference not pinned to 40-char commit SHA",
        severity="CRITICAL",
        cwe="CWE-829",
        compliance=("SOC 2 CC8.1", "SLSA Level 3", "NIST SP 800-204D", "PCI-DSS 4.0 Req 6.3"),
        remediation=(
            "Pin every project/remote/component include: ref to an immutable 40-character "
            "hexadecimal Git commit SHA and verify upstream provenance."
        ),
    ),
    "GLCI-006": RuleMeta(
        rule_id="GLCI-006",
        title="Pipeline container image uses mutable :latest or unpinned tag without @sha256 digest",
        severity="HIGH",
        cwe="CWE-494",
        compliance=("SOC 2 CC8.1", "SLSA Level 3", "NIST SP 800-204D"),
        remediation=(
            "Pin all job and service container images by immutable SHA-256 digest "
            "(registry/image:tag@sha256:...) mirrored in a verified internal registry."
        ),
    ),
    "GLCI-007": RuleMeta(
        rule_id="GLCI-007",
        title="Production deployment job lacks protected branch/tag guardrails",
        severity="HIGH",
        cwe="CWE-284",
        compliance=("SOC 2 CC8.1", "ISO 27001:2022 A.8.32", "PCI-DSS 4.0 Req 6.5"),
        remediation=(
            "Gate production deploy jobs with rules: if: '$CI_COMMIT_REF_PROTECTED == \"true\"' "
            "and require protected environments with mandatory approval."
        ),
    ),
    "GLCI-008": RuleMeta(
        rule_id="GLCI-008",
        title="GitLab Runner accepts untagged jobs (run_untagged=true) allowing workload hijacking",
        severity="HIGH",
        cwe="CWE-284",
        compliance=("SOC 2 CC6.1", "ISO 27001:2022 A.8.22"),
        remediation=(
            "Set run_untagged = false on privileged/private runners and require explicit "
            "job tags matching isolated runner pools."
        ),
    ),
    "GLCI-009": RuleMeta(
        rule_id="GLCI-009",
        title="Cross-branch writable CI cache exposes protected builds to cache poisoning",
        severity="MEDIUM",
        cwe="CWE-345",
        compliance=("SOC 2 CC8.1", "SLSA Level 3", "NIST SP 800-204D"),
        remediation=(
            "Partition cache keys by $CI_COMMIT_REF_PROTECTED, enable separate caches for "
            "protected branches, and set policy: pull on untrusted MR pipelines."
        ),
    ),
    "GLCI-010": RuleMeta(
        rule_id="GLCI-010",
        title="Unverified remote script piped directly to shell (curl | sh / wget | bash)",
        severity="CRITICAL",
        cwe="CWE-494",
        compliance=("SOC 2 CC8.1", "SLSA Level 3", "PCI-DSS 4.0 Req 6.3"),
        remediation=(
            "Pre-bake audited binaries into digest-pinned builder images or verify cryptographic "
            "SHA-256 checksums and Cosign signatures before execution."
        ),
    ),
    "GLCI-011": RuleMeta(
        rule_id="GLCI-011",
        title="Job artifacts lack expire_in retention limit or expose sensitive secret files",
        severity="MEDIUM",
        cwe="CWE-200",
        compliance=("SOC 2 CC6.1", "ISO 27001:2022 A.8.10"),
        remediation=(
            "Set explicit short expire_in (e.g., 7 days) on all job artifacts and exclude "
            ".env, private keys, kubeconfig, and terraform.tfstate files."
        ),
    ),
    "GLCI-012": RuleMeta(
        rule_id="GLCI-012",
        title="Release pipeline lacks SBOM generation and Cosign/Sigstore signature verification gate",
        severity="HIGH",
        cwe="CWE-345",
        compliance=("SLSA Level 3", "NIST SP 800-204D", "PCI-DSS 4.0 Req 6.3"),
        remediation=(
            "Generate CycloneDX/SPDX SBOMs and sign + verify container/package artifacts with "
            "Cosign keyless OIDC before promotion to GitOps repositories."
        ),
    ),
    "GLCI-013": RuleMeta(
        rule_id="GLCI-013",
        title="Shared instance runner permitted to execute production deployment jobs",
        severity="HIGH",
        cwe="CWE-668",
        compliance=("SOC 2 CC6.1", "ISO 27001:2022 A.8.22", "NIST SP 800-204D"),
        remediation=(
            "Disable shared_runners_enabled on production projects and route deploy jobs "
            "exclusively to dedicated, ephemeral, VPC-isolated runners."
        ),
    ),
    "GLCI-014": RuleMeta(
        rule_id="GLCI-014",
        title="GitLab Runner missing concurrency, memory, CPU, or job timeout ceilings",
        severity="MEDIUM",
        cwe="CWE-770",
        compliance=("SOC 2 A1.2", "ISO 27001:2022 A.8.6"),
        remediation=(
            "Enforce bounded concurrent limits, Kubernetes pod memory/CPU requests & limits, "
            "and finite job timeout ceilings to prevent noisy-neighbor DoS."
        ),
    ),
    "GLCI-015": RuleMeta(
        rule_id="GLCI-015",
        title="CI Audit Event Streaming disabled or security scan gate allows bypass (allow_failure)",
        severity="MEDIUM",
        cwe="CWE-778",
        compliance=("SOC 2 CC7.2", "ISO 27001:2022 A.8.15", "PCI-DSS 4.0 Req 10.2"),
        remediation=(
            "Enable GitLab Audit Event Streaming to immutable SIEM storage and enforce "
            "allow_failure: false on mandatory security/SARIF gates."
        ),
    ),
}


@dataclass
class Finding:
    rule_id: str
    pillar: str
    title: str
    severity: str
    resource: str
    file_path: str
    line: int
    evidence: str
    remediation: str
    cwe: str
    compliance: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _make_finding(
    rule_id: str,
    resource: str,
    file_path: str,
    line: int,
    evidence: str,
    metadata: dict[str, Any] | None = None,
) -> Finding:
    meta = RULES[rule_id]
    return Finding(
        rule_id=rule_id,
        pillar=PILLAR,
        title=meta.title,
        severity=meta.severity,
        resource=resource,
        file_path=file_path,
        line=line,
        evidence=evidence,
        remediation=meta.remediation,
        cwe=meta.cwe,
        compliance=list(meta.compliance),
        metadata=metadata or {"tool": TOOL_TAG, "product_line": PRODUCT_LINE},
    )


def _is_image_pinned(img: str) -> bool:
    img = img.strip().strip("'\"")
    if not img or img.startswith("$"):
        return True
    if ":latest" in img.lower():
        return False
    return bool(DIGEST_RE.search(img))


def _contains_curl_pipe_sh(cmd: str) -> bool:
    return bool(
        re.search(
            r"\b(curl|wget)\b[^|\n]*\|\s*(sudo\s+)?(ba|z|da|a)?sh\b",
            cmd,
            re.IGNORECASE,
        )
    )


# ---------------------------------------------------------------------------
# JSON Snapshot Auditor
# ---------------------------------------------------------------------------
def audit_gitlab_ci_json(data: dict[str, Any], file_path: str = "<memory.json>") -> list[Finding]:
    """Audit a normalized GitLab CI/Runner security snapshot JSON."""
    findings: list[Finding] = []

    # Runners section
    for runner in data.get("runners", []):
        rname = str(runner.get("name", "unnamed_runner"))
        line = int(runner.get("line", 1))
        if runner.get("privileged") is True:
            findings.append(
                _make_finding(
                    "GLCI-001",
                    f"runner:{rname}",
                    file_path,
                    line,
                    f"Runner '{rname}' sets privileged=true",
                )
            )
        run_as_user = runner.get("run_as_user")
        cap_drop = [str(c).upper() for c in runner.get("cap_drop", [])]
        seccomp = runner.get("seccomp_profile")
        if run_as_user == 0 or runner.get("run_as_non_root") is False or (
            runner.get("executor") in ("kubernetes", "docker")
            and ("ALL" not in cap_drop or not seccomp)
        ):
            findings.append(
                _make_finding(
                    "GLCI-002",
                    f"runner:{rname}",
                    file_path,
                    line,
                    f"Runner '{rname}' lacks non-root/cap_drop=ALL/seccomp isolation",
                )
            )
        if runner.get("run_untagged") is True:
            findings.append(
                _make_finding(
                    "GLCI-008",
                    f"runner:{rname}",
                    file_path,
                    line,
                    f"Runner '{rname}' sets run_untagged=true allowing arbitrary job scheduling",
                )
            )
        concurrent = runner.get("concurrent")
        mem_limit = runner.get("memory_limit")
        cpu_limit = runner.get("cpu_limit")
        if (concurrent is not None and (int(concurrent) <= 0 or int(concurrent) > 50)) or (
            "memory_limit" in runner and not mem_limit
        ) or ("cpu_limit" in runner and not cpu_limit):
            findings.append(
                _make_finding(
                    "GLCI-014",
                    f"runner:{rname}",
                    file_path,
                    line,
                    f"Runner '{rname}' has unbounded concurrency ({concurrent}) or missing CPU/memory limits",
                )
            )

    # Variables section
    for var in data.get("variables", []):
        key = str(var.get("key", ""))
        sensitive = var.get("sensitive") or any(
            tok in key.upper() for tok in ("TOKEN", "SECRET", "KEY", "PASSWORD", "CREDENTIAL", "PAT")
        )
        if sensitive and (var.get("masked") is False or var.get("protected") is False):
            findings.append(
                _make_finding(
                    "GLCI-004",
                    f"variable:{key}",
                    file_path,
                    int(var.get("line", 1)),
                    f"Sensitive CI variable '{key}' has masked={var.get('masked')}, protected={var.get('protected')}",
                )
            )
        if key.upper() in STATIC_SECRET_PATTERNS and not data.get("oidc_id_tokens_enabled"):
            findings.append(
                _make_finding(
                    "GLCI-003",
                    f"variable:{key}",
                    file_path,
                    int(var.get("line", 1)),
                    f"Static secret '{key}' used without GitLab OIDC id_tokens federation",
                )
            )

    # Includes section
    for inc in data.get("includes", []):
        ref = str(inc.get("ref", ""))
        remote = str(inc.get("remote", ""))
        src = str(inc.get("project", remote or inc.get("template", "unknown")))
        if remote and not SHA40_RE.search(remote):
            findings.append(
                _make_finding(
                    "GLCI-005",
                    f"include:{src}",
                    file_path,
                    int(inc.get("line", 1)),
                    f"Remote include '{remote}' is not pinned to a 40-char commit SHA",
                )
            )
        elif ref and not SHA40_RE.match(ref):
            findings.append(
                _make_finding(
                    "GLCI-005",
                    f"include:{src}",
                    file_path,
                    int(inc.get("line", 1)),
                    f"Project include '{src}' uses mutable ref='{ref}' instead of 40-char Git SHA",
                )
            )

    # Project settings
    project = data.get("project", {})
    if isinstance(project, dict):
        pname = str(project.get("name", "project"))
        if project.get("shared_runners_enabled") is True and project.get("environment", "prod").lower() in ("prod", "production"):
            findings.append(
                _make_finding(
                    "GLCI-013",
                    f"project:{pname}",
                    file_path,
                    1,
                    f"Production project '{pname}' permits shared instance runners",
                )
            )
        if project.get("audit_streaming_enabled") is False:
            findings.append(
                _make_finding(
                    "GLCI-015",
                    f"project:{pname}",
                    file_path,
                    1,
                    f"Project '{pname}' has GitLab CI Audit Event Streaming disabled",
                )
            )
        if project.get("separate_cache_protected_branches") is False:
            findings.append(
                _make_finding(
                    "GLCI-009",
                    f"project:{pname}",
                    file_path,
                    1,
                    f"Project '{pname}' shares writable CI cache across protected and unprotected branches",
                )
            )

    # Jobs section
    jobs = data.get("jobs", [])
    has_release_or_build = False
    has_sbom_or_sign = bool(data.get("sbom_and_cosign_gate_enabled", False))
    for job in jobs:
        jname = str(job.get("name", "unnamed_job"))
        line = int(job.get("line", 1))
        services = [str(s) for s in job.get("services", [])]
        image = str(job.get("image", ""))
        scripts = [str(s) for s in job.get("script", [])]
        env_name = str(job.get("environment", "")).lower()
        tags = job.get("tags", [])

        if any("dind" in s.lower() and "rootless" not in s.lower() for s in services):
            findings.append(
                _make_finding(
                    "GLCI-001",
                    f"job:{jname}",
                    file_path,
                    line,
                    f"Job '{jname}' mounts privileged docker:dind service ({services})",
                )
            )
        if image and not _is_image_pinned(image):
            findings.append(
                _make_finding(
                    "GLCI-006",
                    f"job:{jname}",
                    file_path,
                    line,
                    f"Job '{jname}' uses unpinned container image '{image}'",
                )
            )
        if any(tok in ("build", "release", "publish", "deploy") for tok in jname.lower().split("_")) or env_name in ("prod", "production"):
            has_release_or_build = True
        joined_script = "\n".join(scripts)
        if any(k in joined_script.lower() for k in ("cosign", "cyclonedx", "syft", "sbom", "attest")):
            has_sbom_or_sign = True
        for cmd in scripts:
            if _contains_curl_pipe_sh(cmd):
                findings.append(
                    _make_finding(
                        "GLCI-010",
                        f"job:{jname}",
                        file_path,
                        line,
                        f"Job '{jname}' executes remote unverified script: {cmd[:100]}",
                    )
                )
        if env_name in ("prod", "production") or "prod" in jname.lower():
            if not job.get("protected_ref_only"):
                findings.append(
                    _make_finding(
                        "GLCI-007",
                        f"job:{jname}",
                        file_path,
                        line,
                        f"Production job '{jname}' lacks $CI_COMMIT_REF_PROTECTED guard",
                    )
                )
            if job.get("uses_shared_runner") is True or not tags:
                findings.append(
                    _make_finding(
                        "GLCI-013",
                        f"job:{jname}",
                        file_path,
                        line,
                        f"Production job '{jname}' lacks dedicated private runner tags",
                    )
                )
            if not job.get("id_tokens") and job.get("uses_static_secrets"):
                findings.append(
                    _make_finding(
                        "GLCI-003",
                        f"job:{jname}",
                        file_path,
                        line,
                        f"Production job '{jname}' authenticates with static secrets instead of OIDC id_tokens",
                    )
                )

        cache = job.get("cache")
        if isinstance(cache, dict):
            ckey = str(cache.get("key", ""))
            cpol = str(cache.get("policy", "pull-push")).lower()
            if cpol == "pull-push" and "CI_COMMIT_REF_PROTECTED" not in ckey and not job.get("protected_ref_only"):
                findings.append(
                    _make_finding(
                        "GLCI-009",
                        f"job:{jname}",
                        file_path,
                        line,
                        f"Job '{jname}' uses shared writable cache (key='{ckey}', policy='{cpol}') across branches",
                    )
                )

        artifacts = job.get("artifacts")
        if isinstance(artifacts, dict):
            apaths = [str(p) for p in artifacts.get("paths", [])]
            has_sens = any(any(tok in p.lower() for tok in SENSITIVE_ARTIFACT_PATTERNS) for p in apaths)
            if not artifacts.get("expire_in") or has_sens:
                findings.append(
                    _make_finding(
                        "GLCI-011",
                        f"job:{jname}",
                        file_path,
                        line,
                        f"Job '{jname}' artifacts missing expire_in or expose sensitive paths ({apaths})",
                    )
                )

        if any(tok in jname.lower() for tok in ("security", "sast", "scan", "sarif", "audit", "gate")):
            if job.get("allow_failure") is True:
                findings.append(
                    _make_finding(
                        "GLCI-015",
                        f"job:{jname}",
                        file_path,
                        line,
                        f"Security gate job '{jname}' sets allow_failure=true enabling policy bypass",
                    )
                )

    if has_release_or_build and not has_sbom_or_sign and jobs:
        findings.append(
            _make_finding(
                "GLCI-012",
                "pipeline:release_gate",
                file_path,
                1,
                "Pipeline defines build/release jobs without SBOM generation or Cosign signature verification",
            )
        )

    return findings


# ---------------------------------------------------------------------------
# Native Runner config.toml Auditor (.toml) via stdlib tomllib
# ---------------------------------------------------------------------------
def audit_runner_toml(toml_text: str, file_path: str = "<config.toml>") -> list[Finding]:
    """Audit native GitLab Runner config.toml using Python 3.11+ stdlib tomllib."""
    findings: list[Finding] = []
    parsed = tomllib.loads(toml_text)

    concurrent = parsed.get("concurrent")
    if concurrent is None or int(concurrent) <= 0 or int(concurrent) > 50:
        findings.append(
            _make_finding(
                "GLCI-014",
                "runner:global_concurrent",
                file_path,
                1,
                f"Global Runner concurrent setting is unbounded or excessive ({concurrent})",
            )
        )

    for idx, runner in enumerate(parsed.get("runners", []), start=1):
        rname = str(runner.get("name", f"runner_{idx}"))
        executor = str(runner.get("executor", "")).lower()
        docker_cfg = runner.get("docker", {}) or {}
        k8s_cfg = runner.get("kubernetes", {}) or {}

        # GLCI-001: privileged = true
        if docker_cfg.get("privileged") is True or k8s_cfg.get("privileged") is True or runner.get("privileged") is True:
            findings.append(
                _make_finding(
                    "GLCI-001",
                    f"runner:{rname}",
                    file_path,
                    1,
                    f"Runner '{rname}' ({executor}) configures privileged = true",
                )
            )

        # GLCI-002: non-root / cap_drop / seccomp
        if executor == "docker":
            cap_drop = [str(c).upper() for c in docker_cfg.get("cap_drop", [])]
            sec_opt = [str(s).lower() for s in docker_cfg.get("security_opt", [])]
            if "ALL" not in cap_drop or not any("no-new-privileges" in s or "seccomp" in s for s in sec_opt):
                findings.append(
                    _make_finding(
                        "GLCI-002",
                        f"runner:{rname}",
                        file_path,
                        1,
                        f"Docker runner '{rname}' lacks cap_drop=['ALL'] or seccomp/no-new-privileges security_opt",
                    )
                )
        elif executor == "kubernetes":
            psc = k8s_cfg.get("pod_security_context", {}) or {}
            csc = k8s_cfg.get("build_container_security_context", {}) or {}
            caps = (csc.get("capabilities", {}) or {}).get("drop", [])
            if psc.get("run_as_non_root") is not True or csc.get("allow_privilege_escalation") is not False or "ALL" not in [str(c).upper() for c in caps]:
                findings.append(
                    _make_finding(
                        "GLCI-002",
                        f"runner:{rname}",
                        file_path,
                        1,
                        f"Kubernetes runner '{rname}' missing run_as_non_root, allow_privilege_escalation=false, or cap_drop=ALL",
                    )
                )

        # GLCI-008: run_untagged
        if runner.get("run_untagged") is True:
            findings.append(
                _make_finding(
                    "GLCI-008",
                    f"runner:{rname}",
                    file_path,
                    1,
                    f"Runner '{rname}' enables run_untagged = true",
                )
            )

        # GLCI-014: resource limits
        if executor == "kubernetes":
            if not k8s_cfg.get("memory_limit") or not k8s_cfg.get("cpu_limit"):
                findings.append(
                    _make_finding(
                        "GLCI-014",
                        f"runner:{rname}",
                        file_path,
                        1,
                        f"Kubernetes runner '{rname}' omits memory_limit or cpu_limit",
                    )
                )
        elif executor == "docker":
            if not docker_cfg.get("memory") or not docker_cfg.get("cpus"):
                findings.append(
                    _make_finding(
                        "GLCI-014",
                        f"runner:{rname}",
                        file_path,
                        1,
                        f"Docker runner '{rname}' omits memory or cpus resource ceiling",
                    )
                )

    return findings


# ---------------------------------------------------------------------------
# Native .gitlab-ci.yml Auditor (Zero-dependency structured YAML scanner)
# ---------------------------------------------------------------------------
def audit_gitlab_ci_yaml(yaml_text: str, file_path: str = "<.gitlab-ci.yml>") -> list[Finding]:
    """Audit native .gitlab-ci.yml without third-party PyYAML dependencies."""
    findings: list[Finding] = []
    lines = yaml_text.splitlines()

    # Global checks across lines
    has_id_tokens = bool(re.search(r"^\s*id_tokens\s*:", yaml_text, re.MULTILINE))
    has_sbom_or_cosign = bool(re.search(r"\b(cosign|cyclonedx|syft|sbom|slsa-provenance)\b", yaml_text, re.IGNORECASE))
    has_deploy_or_release = bool(re.search(r"^\s*(deploy|release|publish)[a-zA-Z0-9_-]*\s*:", yaml_text, re.MULTILINE))

    in_include = False
    in_variables = False
    in_artifacts = False
    artifacts_start_line = 1
    artifacts_has_expire = False
    artifacts_paths: list[str] = []
    current_job = "global"
    job_blocks: dict[str, tuple[int, str]] = {}

    # Split top-level keys into blocks
    cur_key: str | None = None
    cur_start = 1
    cur_lines: list[str] = []
    reserved_top = {"stages", "variables", "include", "default", "workflow", "image", "services", "cache", "before_script", "after_script"}
    for idx, line in enumerate(lines, start=1):
        m_top = re.match(r"^([A-Za-z0-9_.\-]+)\s*:", line)
        if m_top and not line.startswith(" "):
            if cur_key is not None:
                job_blocks[cur_key] = (cur_start, "\n".join(cur_lines))
            cur_key = m_top.group(1)
            cur_start = idx
            cur_lines = [line]
        else:
            cur_lines.append(line)
    if cur_key is not None:
        job_blocks[cur_key] = (cur_start, "\n".join(cur_lines))

    # Check include: block (GLCI-005)
    if "include" in job_blocks:
        inc_line, inc_body = job_blocks["include"]
        for m_ref in re.finditer(r"^\s*(?:-\s*)?ref\s*:\s*['\"]?([^'\"\s#]+)['\"]?", inc_body, re.MULTILINE):
            ref_val = m_ref.group(1)
            if not SHA40_RE.match(ref_val):
                findings.append(
                    _make_finding(
                        "GLCI-005",
                        "include:ref",
                        file_path,
                        inc_line,
                        f"GitLab CI include uses mutable ref '{ref_val}' instead of 40-char Git SHA",
                    )
                )
        for m_rem in re.finditer(r"^\s*(?:-\s*)?remote\s*:\s*['\"]?(https?://[^'\"\s#]+)['\"]?", inc_body, re.MULTILINE):
            rem_url = m_rem.group(1)
            if not re.search(r"[0-9a-fA-F]{40}", rem_url):
                findings.append(
                    _make_finding(
                        "GLCI-005",
                        "include:remote",
                        file_path,
                        inc_line,
                        f"Remote include URL '{rem_url}' is not pinned to a 40-char commit SHA",
                    )
                )

    # Check static secrets in variables: or scripts without id_tokens (GLCI-003)
    for sec_name in STATIC_SECRET_PATTERNS:
        m_sec = re.search(rf"\b{sec_name}\b", yaml_text)
        if m_sec and not has_id_tokens:
            lineno = yaml_text[: m_sec.start()].count("\n") + 1
            findings.append(
                _make_finding(
                    "GLCI-003",
                    f"variable:{sec_name}",
                    file_path,
                    lineno,
                    f"Pipeline references static secret '{sec_name}' without GitLab OIDC id_tokens",
                )
            )
            break

    # Line-by-line checks for DinD, unpinned images, curl|sh
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        if re.search(r"docker\s*:\s*[\d.]*-?dind", stripped, re.IGNORECASE) and "rootless" not in stripped.lower():
            findings.append(
                _make_finding(
                    "GLCI-001",
                    "service:docker:dind",
                    file_path,
                    idx,
                    f"Pipeline uses privileged docker:dind service: '{stripped}'",
                )
            )
        m_img = re.match(r"^(?:-\s*)?(?:image|name)\s*:\s*['\"]?([a-zA-Z0-9./_:@\-]+)['\"]?", stripped)
        if m_img and ("/" in m_img.group(1) or ":" in m_img.group(1)):
            img_val = m_img.group(1)
            if not _is_image_pinned(img_val):
                findings.append(
                    _make_finding(
                        "GLCI-006",
                        f"image:{img_val}",
                        file_path,
                        idx,
                        f"Container image '{img_val}' lacks immutable @sha256 digest or uses :latest",
                    )
                )
        if _contains_curl_pipe_sh(stripped):
            findings.append(
                _make_finding(
                    "GLCI-010",
                    "script:remote_exec",
                    file_path,
                    idx,
                    f"Unverified remote script piped directly to shell: '{stripped[:100]}'",
                )
            )

    # Per-job checks
    for key, (jline, jbody) in job_blocks.items():
        if key in reserved_top or key.startswith("."):
            continue
        is_prod = bool(re.search(r"environment\s*:.*prod|prod", jbody, re.IGNORECASE)) or "prod" in key.lower()
        if is_prod and any(tok in key.lower() for tok in ("deploy", "apply", "release", "sync")):
            if "CI_COMMIT_REF_PROTECTED" not in jbody and "only:\n    - main" not in jbody:
                findings.append(
                    _make_finding(
                        "GLCI-007",
                        f"job:{key}",
                        file_path,
                        jline,
                        f"Production job '{key}' lacks $CI_COMMIT_REF_PROTECTED branch protection rule",
                    )
                )
            if not re.search(r"^\s+tags\s*:", jbody, re.MULTILINE):
                findings.append(
                    _make_finding(
                        "GLCI-013",
                        f"job:{key}",
                        file_path,
                        jline,
                        f"Production job '{key}' omits private runner tags and may execute on shared runners",
                    )
                )

        # Cache poisoning (GLCI-009)
        if re.search(r"^\s+cache\s*:", jbody, re.MULTILINE):
            if "CI_COMMIT_REF_PROTECTED" not in jbody and "policy: pull\n" not in jbody and not re.search(r"policy\s*:\s*pull\s*$", jbody, re.MULTILINE):
                findings.append(
                    _make_finding(
                        "GLCI-009",
                        f"job:{key}",
                        file_path,
                        jline,
                        f"Job '{key}' defines writable cache without $CI_COMMIT_REF_PROTECTED isolation",
                    )
                )

        # Artifacts (GLCI-011)
        if re.search(r"^\s+artifacts\s*:", jbody, re.MULTILINE):
            has_exp = bool(re.search(r"^\s+expire_in\s*:", jbody, re.MULTILINE))
            has_sens = any(tok in jbody.lower() for tok in SENSITIVE_ARTIFACT_PATTERNS)
            if not has_exp or has_sens:
                findings.append(
                    _make_finding(
                        "GLCI-011",
                        f"job:{key}",
                        file_path,
                        jline,
                        f"Job '{key}' artifacts missing expire_in or include sensitive file patterns",
                    )
                )

        # Security scan allow_failure bypass (GLCI-015)
        if any(tok in key.lower() for tok in ("security", "sast", "scan", "sarif", "audit", "gate")):
            if re.search(r"^\s+allow_failure\s*:\s*true\b", jbody, re.MULTILINE):
                findings.append(
                    _make_finding(
                        "GLCI-015",
                        f"job:{key}",
                        file_path,
                        jline,
                        f"Security gate job '{key}' sets allow_failure: true allowing bypass",
                    )
                )

    if has_deploy_or_release and not has_sbom_or_cosign:
        findings.append(
            _make_finding(
                "GLCI-012",
                "pipeline:sbom_cosign",
                file_path,
                1,
                "Pipeline defines deploy/release jobs without SBOM or Cosign signature verification",
            )
        )

    return findings


def audit_file(path: Path) -> list[Finding]:
    """Dispatch a single file to the appropriate GitLab CI/Runner parser."""
    suffix = path.suffix.lower()
    text = path.read_text(encoding="utf-8")
    if suffix == ".json":
        payload = json.loads(text)
        if isinstance(payload, dict) and any(
            k in payload for k in ("runners", "variables", "includes", "jobs", "project", "oidc_id_tokens_enabled")
        ):
            return audit_gitlab_ci_json(payload, str(path))
        return []
    if suffix == ".toml":
        return audit_runner_toml(text, str(path))
    if suffix in (".yml", ".yaml"):
        if path.name == ".gitlab-ci.yml" or any(
            marker in text for marker in ("stages:", "before_script:", "id_tokens:", "gitlab-ci", "script:", "include:")
        ):
            # Avoid colliding with ArgoCD Kubernetes manifests
            if "apiVersion: argoproj.io/" in text or "kind: Application" in text or "kind: AppProject" in text:
                return []
            return audit_gitlab_ci_yaml(text, str(path))
    return []


def audit_path(target: Path) -> list[Finding]:
    """Recursively audit a file or directory for GitLab CI findings."""
    findings: list[Finding] = []
    if target.is_file():
        return audit_file(target)
    for item in sorted(target.rglob("*")):
        if item.is_file() and item.suffix.lower() in (".json", ".toml", ".yml", ".yaml"):
            findings.extend(audit_file(item))
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="GitLab CI Runner & Pipeline Auditor (GLCI-001..015)")
    parser.add_argument("--target", required=True, help="File or directory to audit (.json, .toml, .yml, .yaml)")
    parser.add_argument("--json", dest="json_out", help="Optional path to write JSON findings")
    parser.add_argument(
        "--fail-on",
        default="HIGH",
        choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
        help="Minimum severity to trigger exit code 2",
    )
    args = parser.parse_args(argv)

    findings = audit_path(Path(args.target))
    report = {
        "pillar": PILLAR,
        "tool": TOOL_TAG,
        "product_line": PRODUCT_LINE,
        "total_findings": len(findings),
        "findings": [f.to_dict() for f in findings],
    }

    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2), encoding="utf-8")
    else:
        print(json.dumps(report, indent=2))

    threshold = SEVERITY_ORDER[args.fail_on]
    if any(SEVERITY_ORDER[f.severity] >= threshold for f in findings):
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
