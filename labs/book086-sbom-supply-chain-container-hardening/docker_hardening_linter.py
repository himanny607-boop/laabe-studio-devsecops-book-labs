#!/usr/bin/env python3
"""
docker_hardening_linter.py — Zero-Dependency Dockerfile Security Hardening,
Multi-Stage Graph Analyzer, Image Slimming Estimator & SARIF 2.1.0 Linter.

Pure Python 3.11+ standard library. Companion production codebase for:
"Zero-Dependency SBOM, Supply Chain & Container Hardening" (Laabe Studio).

Capabilities:
  1. Complete Dockerfile lexer/parser with parser directives (`# escape=`),
     backslash/custom-escape line continuations, and accurate line-span tracking.
  2. Multi-stage build graph analyzer (`FROM ... AS ...`, `COPY --from=...`,
     final runtime stage isolation, orphaned stage detection).
  3. 20 production security hardening & image slimming rules (`DL001`–`DL020`):
       - Image pinning (`:latest`, missing `@sha256:`), non-root `USER`,
       - Pipe-to-shell RCE, uncleaned package caches, hardcoded secrets in
         `ENV`/`ARG`, single-stage compiler bloat, non-minimal runtime base,
       - Remote `ADD`, broad `COPY . .` without `.dockerignore`, layer bloat,
       - `HEALTHCHECK`, `STOPSIGNAL` / shell-form PID 1 signal trapping,
       - Privileged `EXPOSE <1024`, SUID/`chmod 777`/`sudo`, relative `WORKDIR`,
       - `apt-get` missing `--no-install-recommends`, copied private keys,
       - Orphaned build stages, and disabled TLS verification.
  4. Deterministic 0–100 security score + estimated reclaimable image bloat (MB).
  5. OASIS SARIF 2.1.0 report export + automated remediation hints + CI exit codes.
"""
from __future__ import annotations

import argparse
import dataclasses
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

TOOL_NAME = "laabe-docker-hardening-linter"
TOOL_VERSION = "1.5.0"
TOOL_INFO_URI = "https://laabe-studio.pages.dev/tools/"

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_LINT_FAILED = 2


class Severity:
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


SEVERITY_RANK: Dict[str, int] = {
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}

SEVERITY_PENALTY: Dict[str, int] = {
    Severity.CRITICAL: 25,
    Severity.HIGH: 12,
    Severity.MEDIUM: 6,
    Severity.LOW: 2,
}

SEVERITY_TO_SARIF_LEVEL: Dict[str, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
}


# ---------------------------------------------------------------------------
# Rule Metadata Catalog (DL001 - DL020)
# ---------------------------------------------------------------------------

RULE_CATALOG: Dict[str, Dict[str, str]] = {
    "DL001": {
        "title": "Mutable or missing base image tag",
        "severity": Severity.HIGH,
        "category": "supply-chain",
        "remediation": "Pin base image to an explicit immutable version tag (e.g., python:3.12.7-slim-bookworm) instead of :latest or untagged images.",
    },
    "DL002": {
        "title": "Base image not pinned by immutable SHA-256 digest",
        "severity": Severity.MEDIUM,
        "category": "supply-chain",
        "remediation": "Pin FROM references with @sha256:<64-hex-digest> to defeat tag-mutation and registry compromise attacks.",
    },
    "DL003": {
        "title": "Container runs as root in final stage",
        "severity": Severity.CRITICAL,
        "category": "privilege-escalation",
        "remediation": "Create a dedicated unprivileged user (UID >= 10001) and add `USER <non-root>` before CMD/ENTRYPOINT in the final stage.",
    },
    "DL004": {
        "title": "Remote code execution via pipe-to-shell (curl/wget | sh)",
        "severity": Severity.CRITICAL,
        "category": "supply-chain",
        "remediation": "Download artifacts explicitly, verify SHA-256 checksums, and execute deterministically instead of piping remote streams to a shell.",
    },
    "DL005": {
        "title": "Package manager cache not cleaned in same RUN layer",
        "severity": Severity.HIGH,
        "category": "image-slimming",
        "remediation": "Clean package indexes inside the same RUN command (`rm -rf /var/lib/apt/lists/*`, `apk add --no-cache`, `pip install --no-cache-dir`).",
    },
    "DL006": {
        "title": "Potential secret or credential embedded in ENV/ARG",
        "severity": Severity.CRITICAL,
        "category": "secrets",
        "remediation": "Never bake secrets into image layers. Use BuildKit `--mount=type=secret` at build time and inject runtime secrets via orchestrator vaults.",
    },
    "DL007": {
        "title": "Single-stage build retains build toolchains in final image",
        "severity": Severity.HIGH,
        "category": "attack-surface",
        "remediation": "Refactor into a multi-stage Dockerfile (`FROM ... AS builder` -> `FROM ... AS runtime`) and copy only compiled/runtime artifacts.",
    },
    "DL008": {
        "title": "Final runtime stage uses heavyweight base image",
        "severity": Severity.MEDIUM,
        "category": "image-slimming",
        "remediation": "Switch the final runtime stage to a minimal base (`scratch`, `gcr.io/distroless/...`, `cgr.dev/chainguard/...`, `alpine`, or `-slim`).",
    },
    "DL009": {
        "title": "ADD used for remote URL or plain file copy instead of COPY",
        "severity": Severity.HIGH,
        "category": "supply-chain",
        "remediation": "Replace `ADD` with `COPY`. For remote downloads, use `curl` with explicit SHA-256 verification inside `RUN`.",
    },
    "DL010": {
        "title": "Broad context copy without hardened .dockerignore",
        "severity": Severity.HIGH,
        "category": "secrets",
        "remediation": "Add a `.dockerignore` excluding `.git`, `.env*`, `*.pem`, `*.key`, `__pycache__`, and `node_modules`, or copy explicit source paths.",
    },
    "DL011": {
        "title": "Consecutive RUN instructions cause avoidable layer bloat",
        "severity": Severity.LOW,
        "category": "image-slimming",
        "remediation": "Chain related shell steps with `&&` inside a single `RUN` layer to minimize union filesystem overlay overhead.",
    },
    "DL012": {
        "title": "Missing HEALTHCHECK instruction in final runtime stage",
        "severity": Severity.MEDIUM,
        "category": "reliability",
        "remediation": "Define a deterministic `HEALTHCHECK` probe so container orchestrators can detect hung processes.",
    },
    "DL013": {
        "title": "Shell-form ENTRYPOINT/CMD or missing STOPSIGNAL breaks PID 1 handling",
        "severity": Severity.LOW,
        "category": "reliability",
        "remediation": "Use JSON exec-form `ENTRYPOINT [\"...\"]` / `CMD [\"...\"]` and set an explicit `STOPSIGNAL SIGTERM` for clean shutdowns.",
    },
    "DL014": {
        "title": "Privileged port (<1024) exposed in container",
        "severity": Severity.HIGH,
        "category": "privilege-escalation",
        "remediation": "Bind containerized services to an unprivileged port (>= 1024, e.g., 8080) and map ports at the ingress or reverse-proxy layer.",
    },
    "DL015": {
        "title": "Unsafe permissions (chmod 777, SUID/SGID, or sudo installed)",
        "severity": Severity.CRITICAL,
        "category": "privilege-escalation",
        "remediation": "Apply least-privilege permissions (0755/0644), strip SUID/SGID bits, and never install `sudo` inside container images.",
    },
    "DL016": {
        "title": "Relative WORKDIR path used",
        "severity": Severity.MEDIUM,
        "category": "reliability",
        "remediation": "Always use absolute paths in `WORKDIR` (e.g., `WORKDIR /app`) to prevent ambiguous directory nesting across stages.",
    },
    "DL017": {
        "title": "apt-get install lacks --no-install-recommends or runs apt-get upgrade",
        "severity": Severity.HIGH,
        "category": "image-slimming",
        "remediation": "Use `apt-get install -y --no-install-recommends` and avoid `apt-get upgrade` inside Dockerfiles (upgrade the base image digest instead).",
    },
    "DL018": {
        "title": "Sensitive key or credential file copied into image layer",
        "severity": Severity.CRITICAL,
        "category": "secrets",
        "remediation": "Remove `COPY`/`ADD` of SSH keys, `.env`, `.aws`, `.npmrc`, or `.netrc` files; use ephemeral BuildKit secrets instead.",
    },
    "DL019": {
        "title": "Orphaned intermediate build stage never referenced by final stage",
        "severity": Severity.LOW,
        "category": "image-slimming",
        "remediation": "Remove unused build stages or reference them via `COPY --from=<stage>` so build pipelines stay lean.",
    },
    "DL020": {
        "title": "TLS certificate verification explicitly disabled",
        "severity": Severity.HIGH,
        "category": "transport-security",
        "remediation": "Remove `-k`/`--insecure`, `--no-check-certificate`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, and `--trusted-host`; install proper CA roots.",
    },
}


# ---------------------------------------------------------------------------
# Core Data Structures
# ---------------------------------------------------------------------------

@dataclasses.dataclass(frozen=True)
class DockerfileInstruction:
    """Parsed logical instruction from a Dockerfile (post-continuation join)."""

    opcode: str  # Uppercased instruction name (FROM, RUN, COPY, ...)
    arguments: str
    start_line: int
    end_line: int
    raw_text: str


@dataclasses.dataclass(frozen=True)
class BuildStage:
    """Single FROM stage inside a Dockerfile."""

    index: int
    alias: Optional[str]
    base_image: str  # Full image reference after flags and before AS
    platform: Optional[str]
    from_line: int
    instructions: Tuple[DockerfileInstruction, ...]
    depends_on_stages: Tuple[str, ...] = ()

    @property
    def is_scratch(self) -> bool:
        return self.base_image.strip().lower() == "scratch"

    @property
    def stage_label(self) -> str:
        return self.alias if self.alias else f"stage-{self.index}"


@dataclasses.dataclass(frozen=True)
class BuildGraph:
    """Parsed Dockerfile AST & multi-stage dependency graph."""

    escape_char: str
    global_args: Dict[str, str]
    stages: Tuple[BuildStage, ...]
    orphaned_stages: Tuple[str, ...]

    @property
    def is_multistage(self) -> bool:
        return len(self.stages) > 1

    @property
    def final_stage(self) -> Optional[BuildStage]:
        return self.stages[-1] if self.stages else None


@dataclasses.dataclass(frozen=True)
class LintFinding:
    """Single security or slimming rule violation."""

    rule_id: str
    severity: str
    category: str
    stage: str
    start_line: int
    end_line: int
    title: str
    message: str
    remediation: str
    estimated_bloat_mb: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass(frozen=True)
class HardeningReport:
    """Complete Dockerfile security & slimming analysis result."""

    target_file: str
    score: int  # 0..100
    grade: str  # A..F
    stage_count: int
    is_multistage: bool
    final_base_image: str
    estimated_reclaimable_mb: float
    counts_by_severity: Dict[str, int]
    findings: Tuple[LintFinding, ...]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target_file": self.target_file,
            "score": self.score,
            "grade": self.grade,
            "stage_count": self.stage_count,
            "is_multistage": self.is_multistage,
            "final_base_image": self.final_base_image,
            "estimated_reclaimable_mb": round(self.estimated_reclaimable_mb, 1),
            "counts_by_severity": dict(self.counts_by_severity),
            "findings": [f.to_dict() for f in self.findings],
        }


# ---------------------------------------------------------------------------
# Dockerfile Lexer, Continuation Joiner & Multi-Stage Graph Builder
# ---------------------------------------------------------------------------

_DIRECTIVE_RE = re.compile(r"^#\s*([a-zA-Z0-9_-]+)\s*=\s*(.+?)\s*$")
_FROM_RE = re.compile(
    r"^(?:--platform=(?P<platform>\S+)\s+)?"
    r"(?P<image>\S+)"
    r"(?:\s+[Aa][Ss]\s+(?P<alias>[A-Za-z0-9._-]+))?$"
)
_COPY_FROM_RE = re.compile(r"--from=([A-Za-z0-9._-]+)")


def parse_dockerfile(content: str) -> BuildGraph:
    """
    Parse raw Dockerfile text into logical instructions and a multi-stage
    BuildGraph, honoring `# escape=` parser directives and line continuations.
    """
    raw_lines = content.splitlines()
    escape_char = "\\"

    # Step 1: Parse leading parser directives (only valid before first non-directive line)
    idx = 0
    while idx < len(raw_lines):
        stripped = raw_lines[idx].strip()
        if not stripped:
            idx += 1
            continue
        m = _DIRECTIVE_RE.match(stripped)
        if m and m.group(1).lower() in ("escape", "syntax"):
            if m.group(1).lower() == "escape" and m.group(2) in ("\\", "`"):
                escape_char = m.group(2)
            idx += 1
            continue
        break

    # Step 2: Join continued lines into logical instructions
    instructions: List[DockerfileInstruction] = []
    line_num = 1
    total = len(raw_lines)

    while line_num <= total:
        raw_line = raw_lines[line_num - 1]
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            line_num += 1
            continue

        start_line = line_num
        end_line = line_num
        chunks: List[str] = []
        raw_chunks: List[str] = []

        while True:
            current = raw_lines[end_line - 1]
            raw_chunks.append(current)
            # Ignore pure comment lines embedded inside a multi-line instruction
            if chunks and current.strip().startswith("#"):
                if end_line < total:
                    end_line += 1
                    continue
                break

            rstripped = current.rstrip()
            if rstripped.endswith(escape_char):
                chunks.append(rstripped[:-1])
                if end_line < total:
                    end_line += 1
                    continue
                break
            else:
                chunks.append(current)
                break

        joined = " ".join(c.strip() for c in chunks if c.strip()).strip()
        parts = joined.split(None, 1)
        opcode = parts[0].upper()
        arguments = parts[1].strip() if len(parts) > 1 else ""
        instructions.append(
            DockerfileInstruction(
                opcode=opcode,
                arguments=arguments,
                start_line=start_line,
                end_line=end_line,
                raw_text="\n".join(raw_chunks),
            )
        )
        line_num = end_line + 1

    # Step 3: Partition into global ARGs and BuildStages
    global_args: Dict[str, str] = {}
    stage_builders: List[Dict[str, Any]] = []
    current_stage: Optional[Dict[str, Any]] = None

    for inst in instructions:
        if inst.opcode == "FROM":
            m = _FROM_RE.match(inst.arguments)
            image_ref = m.group("image") if m else inst.arguments.split()[0]
            alias = m.group("alias") if m else None
            platform = m.group("platform") if m else None
            # Expand global ARG defaults inside FROM image reference (e.g. FROM python:${PY_VER})
            image_ref = _expand_simple_vars(image_ref, global_args)
            current_stage = {
                "index": len(stage_builders),
                "alias": alias,
                "base_image": image_ref,
                "platform": platform,
                "from_line": inst.start_line,
                "instructions": [inst],
            }
            stage_builders.append(current_stage)
        elif current_stage is None:
            if inst.opcode == "ARG":
                k, v = _parse_arg_pair(inst.arguments)
                if k:
                    global_args[k] = v
        else:
            current_stage["instructions"].append(inst)

    # Step 4: Build stage dependency edges and detect orphaned stages
    known_aliases: Dict[str, int] = {}
    for sb in stage_builders:
        if sb["alias"]:
            known_aliases[sb["alias"].lower()] = sb["index"]

    stages: List[BuildStage] = []
    reverse_refs: Dict[int, Set[int]] = {i: set() for i in range(len(stage_builders))}

    for sb in stage_builders:
        stage_idx = sb["index"]
        deps: Set[str] = set()
        # Check if FROM references a previous stage alias
        base_lower = sb["base_image"].lower()
        if base_lower in known_aliases and known_aliases[base_lower] < stage_idx:
            deps.add(sb["base_image"])
            reverse_refs[known_aliases[base_lower]].add(stage_idx)

        for inst in sb["instructions"]:
            if inst.opcode == "COPY":
                for ref in _COPY_FROM_RE.findall(inst.arguments):
                    ref_lower = ref.lower()
                    if ref_lower in known_aliases:
                        deps.add(ref)
                        reverse_refs[known_aliases[ref_lower]].add(stage_idx)
                    elif ref.isdigit():
                        ref_num = int(ref)
                        if 0 <= ref_num < stage_idx:
                            deps.add(f"stage-{ref_num}")
                            reverse_refs[ref_num].add(stage_idx)

        stages.append(
            BuildStage(
                index=stage_idx,
                alias=sb["alias"],
                base_image=sb["base_image"],
                platform=sb["platform"],
                from_line=sb["from_line"],
                instructions=tuple(sb["instructions"]),
                depends_on_stages=tuple(sorted(deps)),
            )
        )

    # Reachability backwards from final stage
    orphaned: List[str] = []
    if len(stages) > 1:
        reachable: Set[int] = set()
        stack = [len(stages) - 1]
        while stack:
            cur = stack.pop()
            if cur in reachable:
                continue
            reachable.add(cur)
            for dep_label in stages[cur].depends_on_stages:
                dep_idx = known_aliases.get(dep_label.lower())
                if dep_idx is None and dep_label.startswith("stage-"):
                    dep_idx = int(dep_label.split("-", 1)[1])
                if dep_idx is not None and dep_idx not in reachable:
                    stack.append(dep_idx)
        for st in stages[:-1]:
            if st.index not in reachable:
                orphaned.append(st.stage_label)

    return BuildGraph(
        escape_char=escape_char,
        global_args=global_args,
        stages=tuple(stages),
        orphaned_stages=tuple(orphaned),
    )


def _parse_arg_pair(arg_text: str) -> Tuple[str, str]:
    if "=" in arg_text:
        k, v = arg_text.split("=", 1)
        return k.strip(), v.strip().strip('"').strip("'")
    return arg_text.strip(), ""


def _expand_simple_vars(text: str, env_map: Dict[str, str]) -> str:
    def _sub(match: re.Match[str]) -> str:
        key = match.group(1) or match.group(2)
        return env_map.get(key, match.group(0))
    return re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)", _sub, text)


# ---------------------------------------------------------------------------
# Rule Engine (DL001 - DL020)
# ---------------------------------------------------------------------------

_SECRET_KEY_RE = re.compile(
    r"(?:^|_)(?:PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|APIKEY|PRIVATE_KEY|ACCESS_KEY|AUTH_TOKEN|CREDENTIALS|DB_PASS|JWT_SECRET|GITHUB_TOKEN|NPM_TOKEN|AWS_SECRET_ACCESS_KEY)(?:$|_)",
    re.IGNORECASE,
)
_PIPE_TO_SHELL_RE = re.compile(
    r"(?:curl|wget)\b[^|;&\n]*\|\s*(?:sudo\s+)?(?:ba|da|z|a|k)?sh\b", re.IGNORECASE
)
_BUILD_TOOLS_RE = re.compile(
    r"\b(?:gcc|g\+\+|build-essential|make|cmake|cargo|rustc|go\s+build|javac|mvn|gradle|autoconf|automake)\b",
    re.IGNORECASE,
)
_MINIMAL_BASE_RE = re.compile(
    r"(?:^scratch$|distroless|chainguard|cgr\.dev/chainguard|alpine|-slim\b|busybox|ubi\d+-micro|ubi\d+-minimal)",
    re.IGNORECASE,
)
_REMOTE_URL_RE = re.compile(r"https?://|ftp://", re.IGNORECASE)
_BROAD_COPY_RE = re.compile(r"^(?:--\S+\s+)*(\.|\./|\*)\s+")
_SENSITIVE_FILE_COPY_RE = re.compile(
    r"(?:^|[\s/])(?:\.env(?:\.\w+)?|id_rsa|id_ed25519|id_dsa|\.npmrc|\.pypirc|\.netrc|\.aws/credentials|credentials\.json|service-account\.json|[^\s/]+\.(?:pem|key|p12|pfx))(?:\s|$)",
    re.IGNORECASE,
)
_UNSAFE_PERM_RE = re.compile(
    r"(?:chmod\s+(?:-[Rrfv]+\s+)*(?:0?777|a\+rwx|[ugoa]*\+s|[246][0-7]{3})\b|\b(?:apt-get|apk|yum|dnf)\b[^&;\n]*\bsudo\b)",
    re.IGNORECASE,
)
_TLS_DISABLE_RE = re.compile(
    r"(?:\bcurl\s+(?:[^&;\n]*\s)?(?:-k\b|--insecure\b)|\bwget\s+(?:[^&;\n]*\s)?--no-check-certificate\b|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*0|PIP_TRUSTED_HOST|--trusted-host\b|GIT_SSL_NO_VERIFY\s*=\s*(?:1|true))",
    re.IGNORECASE,
)
_REQUIRED_DOCKERIGNORE_PATTERNS = (".git", ".env")


def _make_finding(
    rule_id: str,
    stage: str,
    start_line: int,
    end_line: int,
    message: str,
    bloat_mb: float = 0.0,
) -> LintFinding:
    meta = RULE_CATALOG[rule_id]
    return LintFinding(
        rule_id=rule_id,
        severity=meta["severity"],
        category=meta["category"],
        stage=stage,
        start_line=start_line,
        end_line=end_line,
        title=meta["title"],
        message=message,
        remediation=meta["remediation"],
        estimated_bloat_mb=bloat_mb,
    )


def _split_image_reference(image_ref: str) -> Tuple[str, Optional[str], Optional[str]]:
    """Return (repo_name, tag, digest) for a Docker image reference."""
    digest: Optional[str] = None
    body = image_ref.strip()
    if "@" in body:
        body, digest = body.split("@", 1)
    # Distinguish registry port (localhost:5000/app:1.0) from tag colon
    last_slash = body.rfind("/")
    last_colon = body.rfind(":")
    if last_colon > last_slash:
        repo = body[:last_colon]
        tag = body[last_colon + 1 :]
    else:
        repo = body
        tag = None
    return repo, tag, digest


def _parse_key_values(opcode: str, arg_text: str) -> List[Tuple[str, str]]:
    """Parse ENV or ARG key=value assignments (supports legacy `ENV KEY VAL`)."""
    pairs: List[Tuple[str, str]] = []
    if "=" in arg_text:
        for m in re.finditer(r"([A-Za-z_][A-Za-z0-9_]*)=(\"[^\"]*\"|'[^']*'|[^\s]+)", arg_text):
            pairs.append((m.group(1), m.group(2).strip('"').strip("'")))
    elif opcode == "ENV":
        parts = arg_text.split(None, 1)
        if len(parts) == 2:
            pairs.append((parts[0], parts[1]))
    elif opcode == "ARG":
        key = arg_text.strip().split()[0] if arg_text.strip() else ""
        if key:
            pairs.append((key, ""))
    return pairs


def lint_dockerfile(
    content: str,
    target_file: str = "Dockerfile",
    dockerignore_content: Optional[str] = None,
) -> HardeningReport:
    """
    Analyze Dockerfile content against all 20 hardening & slimming rules
    (`DL001`–`DL020`) and compute a 0–100 security score + bloat estimate.
    """
    graph = parse_dockerfile(content)
    findings: List[LintFinding] = []
    stage_aliases = {s.alias.lower() for s in graph.stages if s.alias}

    # Check orphaned stages (DL019)
    for orphan in graph.orphaned_stages:
        st_match = next((s for s in graph.stages if s.stage_label == orphan), None)
        line_no = st_match.from_line if st_match else 1
        findings.append(
            _make_finding(
                "DL019",
                orphan,
                line_no,
                line_no,
                f"Stage '{orphan}' is never referenced by the final runtime stage.",
                bloat_mb=15.0,
            )
        )

    final_idx = len(graph.stages) - 1

    for stage in graph.stages:
        is_final = stage.index == final_idx
        stage_name = stage.stage_label

        # DL001 & DL002: Base image tag and SHA-256 digest pinning
        if not stage.is_scratch and stage.base_image.lower() not in stage_aliases:
            repo, tag, digest = _split_image_reference(stage.base_image)
            if not digest:
                if tag is None or tag.lower() == "latest":
                    findings.append(
                        _make_finding(
                            "DL001",
                            stage_name,
                            stage.from_line,
                            stage.from_line,
                            f"Base image '{stage.base_image}' uses mutable ':latest' or omits an explicit version tag.",
                        )
                    )
                findings.append(
                    _make_finding(
                        "DL002",
                        stage_name,
                        stage.from_line,
                        stage.from_line,
                        f"Base image '{stage.base_image}' is not pinned with an immutable '@sha256:...' digest.",
                    )
                )
            elif not re.match(r"^sha256:[0-9a-fA-F]{64}$", digest):
                findings.append(
                    _make_finding(
                        "DL002",
                        stage_name,
                        stage.from_line,
                        stage.from_line,
                        f"Base image digest '{digest}' is not a valid 64-hex SHA-256 digest.",
                    )
                )

        # DL008: Final runtime base image minimalism
        if is_final and not stage.is_scratch:
            if not _MINIMAL_BASE_RE.search(stage.base_image):
                findings.append(
                    _make_finding(
                        "DL008",
                        stage_name,
                        stage.from_line,
                        stage.from_line,
                        f"Final stage base image '{stage.base_image}' is a full distribution image; prefer distroless, scratch, alpine, or -slim.",
                        bloat_mb=180.0,
                    )
                )

        # Track per-stage state
        last_user: Optional[str] = None
        last_user_line = stage.from_line
        has_healthcheck = False
        has_stopsignal = False
        consecutive_runs = 0
        run_streak_start = 0
        has_build_tools_in_stage = False

        for inst in stage.instructions:
            op = inst.opcode
            args = inst.arguments

            # Track consecutive RUN chains for DL011
            if op == "RUN":
                if consecutive_runs == 0:
                    run_streak_start = inst.start_line
                consecutive_runs += 1
            else:
                if consecutive_runs >= 3:
                    findings.append(
                        _make_finding(
                            "DL011",
                            stage_name,
                            run_streak_start,
                            inst.start_line - 1,
                            f"{consecutive_runs} consecutive RUN instructions create avoidable overlay layers; consolidate with '&&'.",
                            bloat_mb=float((consecutive_runs - 1) * 8.0),
                        )
                    )
                consecutive_runs = 0

            if op == "USER":
                user_val = args.split(":", 1)[0].strip()
                last_user = user_val
                last_user_line = inst.start_line

            elif op == "HEALTHCHECK":
                if not args.upper().startswith("NONE"):
                    has_healthcheck = True

            elif op == "STOPSIGNAL":
                has_stopsignal = True

            elif op in ("ENV", "ARG"):
                for k, v in _parse_key_values(op, args):
                    if _SECRET_KEY_RE.search(k):
                        # Flag ENV secrets unconditionally, and ARG secrets if default value is populated or key is sensitive
                        if op == "ENV" or bool(v):
                            findings.append(
                                _make_finding(
                                    "DL006",
                                    stage_name,
                                    inst.start_line,
                                    inst.end_line,
                                    f"Sensitive variable '{k}' declared via {op}; secrets in ENV/ARG persist in image metadata/history.",
                                )
                            )
                if _TLS_DISABLE_RE.search(args):
                    findings.append(
                        _make_finding(
                            "DL020",
                            stage_name,
                            inst.start_line,
                            inst.end_line,
                            f"{op} disables TLS certificate verification.",
                        )
                    )

            elif op == "RUN":
                # DL004: Pipe-to-shell RCE
                if _PIPE_TO_SHELL_RE.search(args):
                    findings.append(
                        _make_finding(
                            "DL004",
                            stage_name,
                            inst.start_line,
                            inst.end_line,
                            "Piping remote curl/wget output directly into a shell allows unverified arbitrary code execution.",
                        )
                    )

                # DL005: Uncleaned package manager caches
                if re.search(r"\bapt-get\s+install\b", args):
                    if not re.search(r"rm\s+-[rf]+\s+/var/lib/apt/lists", args):
                        findings.append(
                            _make_finding(
                                "DL005",
                                stage_name,
                                inst.start_line,
                                inst.end_line,
                                "`apt-get install` without `rm -rf /var/lib/apt/lists/*` in the same RUN layer bloats the image.",
                                bloat_mb=45.0,
                            )
                        )
                    # DL017: missing --no-install-recommends
                    if "--no-install-recommends" not in args:
                        findings.append(
                            _make_finding(
                                "DL017",
                                stage_name,
                                inst.start_line,
                                inst.end_line,
                                "`apt-get install` omits `--no-install-recommends`, pulling unnecessary packages into the attack surface.",
                                bloat_mb=35.0,
                            )
                        )
                if re.search(r"\bapt-get\s+(?:dist-)?upgrade\b", args):
                    findings.append(
                        _make_finding(
                            "DL017",
                            stage_name,
                            inst.start_line,
                            inst.end_line,
                            "`apt-get upgrade` breaks reproducible builds; pin a newer base image digest instead.",
                            bloat_mb=25.0,
                        )
                    )

                if re.search(r"\bapk\s+add\b", args) and "--no-cache" not in args and not re.search(r"rm\s+-[rf]+\s+/var/cache/apk", args):
                    findings.append(
                        _make_finding(
                            "DL005",
                            stage_name,
                            inst.start_line,
                            inst.end_line,
                            "`apk add` without `--no-cache` retains Alpine package index cache in the layer.",
                            bloat_mb=12.0,
                        )
                    )

                if re.search(r"\bpip3?\s+install\b", args) and "--no-cache-dir" not in args and "PIP_NO_CACHE_DIR" not in content:
                    findings.append(
                        _make_finding(
                            "DL005",
                            stage_name,
                            inst.start_line,
                            inst.end_line,
                            "`pip install` without `--no-cache-dir` leaves wheel/download cache inside the container layer.",
                            bloat_mb=30.0,
                        )
                    )

                if re.search(r"\b(?:yum|dnf)\s+install\b", args) and not re.search(r"\b(?:yum|dnf)\s+clean\s+all\b", args):
                    findings.append(
                        _make_finding(
                            "DL005",
                            stage_name,
                            inst.start_line,
                            inst.end_line,
                            "`yum/dnf install` without `clean all` in the same RUN layer retains RPM metadata cache.",
                            bloat_mb=55.0,
                        )
                    )

                # DL007: Detect build tools inside final single-stage image
                if is_final and _BUILD_TOOLS_RE.search(args):
                    has_build_tools_in_stage = True

                # DL015: Unsafe permissions / SUID / sudo
                if _UNSAFE_PERM_RE.search(args):
                    findings.append(
                        _make_finding(
                            "DL015",
                            stage_name,
                            inst.start_line,
                            inst.end_line,
                            "Unsafe permission modification (`chmod 777`, SUID/SGID bit, or installing `sudo`) weakens container isolation.",
                        )
                    )

                # DL020: Disabled TLS verification
                if _TLS_DISABLE_RE.search(args):
                    findings.append(
                        _make_finding(
                            "DL020",
                            stage_name,
                            inst.start_line,
                            inst.end_line,
                            "RUN instruction disables TLS verification (vulnerable to MITM supply-chain tampering).",
                        )
                    )

            elif op == "ADD":
                if _REMOTE_URL_RE.search(args):
                    findings.append(
                        _make_finding(
                            "DL009",
                            stage_name,
                            inst.start_line,
                            inst.end_line,
                            "`ADD` fetches a remote URL without cryptographic checksum verification; use `curl` + `sha256sum` in `RUN`.",
                        )
                    )
                else:
                    findings.append(
                        _make_finding(
                            "DL009",
                            stage_name,
                            inst.start_line,
                            inst.end_line,
                            "Prefer `COPY` over `ADD` to avoid implicit tar-bomb auto-extraction surprises.",
                        )
                    )
                if _SENSITIVE_FILE_COPY_RE.search(args):
                    findings.append(
                        _make_finding(
                            "DL018",
                            stage_name,
                            inst.start_line,
                            inst.end_line,
                            "Sensitive credential or private key file added into image layer.",
                        )
                    )

            elif op == "COPY":
                # Ignore COPY --from=<stage> for host-context checks
                is_cross_stage = "--from=" in args
                if not is_cross_stage:
                    if _SENSITIVE_FILE_COPY_RE.search(args):
                        findings.append(
                            _make_finding(
                                "DL018",
                                stage_name,
                                inst.start_line,
                                inst.end_line,
                                "Sensitive credential or private key file copied into image layer.",
                            )
                        )
                    if _BROAD_COPY_RE.match(args):
                        if dockerignore_content is None:
                            findings.append(
                                _make_finding(
                                    "DL010",
                                    stage_name,
                                    inst.start_line,
                                    inst.end_line,
                                    "Broad `COPY . ...` used without a `.dockerignore` file; risks leaking `.git` history and `.env` secrets.",
                                    bloat_mb=25.0,
                                )
                            )
                        else:
                            ignore_lines = {
                                ln.strip() for ln in dockerignore_content.splitlines() if ln.strip() and not ln.strip().startswith("#")
                            }
                            missing = [
                                pat for pat in _REQUIRED_DOCKERIGNORE_PATTERNS
                                if not any(pat in ln for ln in ignore_lines)
                            ]
                            if missing:
                                findings.append(
                                    _make_finding(
                                        "DL010",
                                        stage_name,
                                        inst.start_line,
                                        inst.end_line,
                                        f"Broad `COPY . ...` used while `.dockerignore` omits critical exclusions: {', '.join(missing)}.",
                                        bloat_mb=15.0,
                                    )
                                )

            elif op == "WORKDIR":
                work_path = args.strip().strip('"').strip("'")
                if work_path and not work_path.startswith("/") and not work_path.startswith("$"):
                    findings.append(
                        _make_finding(
                            "DL016",
                            stage_name,
                            inst.start_line,
                            inst.end_line,
                            f"Relative WORKDIR '{work_path}' can lead to unintended nested paths; use an absolute path.",
                        )
                    )

            elif op == "EXPOSE":
                for token in args.split():
                    port_str = token.split("/", 1)[0]
                    if port_str.isdigit() and int(port_str) < 1024:
                        findings.append(
                            _make_finding(
                                "DL014",
                                stage_name,
                                inst.start_line,
                                inst.end_line,
                                f"Exposing privileged port {port_str} (<1024) conflicts with non-root container execution.",
                            )
                        )

            elif op in ("CMD", "ENTRYPOINT"):
                if is_final and args and not args.lstrip().startswith("["):
                    findings.append(
                        _make_finding(
                            "DL013",
                            stage_name,
                            inst.start_line,
                            inst.end_line,
                            f"Shell-form `{op}` wraps the process in `/bin/sh -c`, preventing clean SIGTERM delivery to PID 1.",
                        )
                    )

        # Flush trailing consecutive RUN streak
        if consecutive_runs >= 3:
            last_line = stage.instructions[-1].end_line
            findings.append(
                _make_finding(
                    "DL011",
                    stage_name,
                    run_streak_start,
                    last_line,
                    f"{consecutive_runs} consecutive RUN instructions create avoidable overlay layers; consolidate with '&&'.",
                    bloat_mb=float((consecutive_runs - 1) * 8.0),
                )
            )

        # Final-stage-only aggregate checks
        if is_final:
            # DL003: Non-root USER enforcement (distroless :nonroot satisfies this implicitly)
            base_is_nonroot_distroless = "nonroot" in stage.base_image.lower()
            if last_user is None and not base_is_nonroot_distroless:
                findings.append(
                    _make_finding(
                        "DL003",
                        stage_name,
                        stage.from_line,
                        stage.instructions[-1].end_line,
                        "Final runtime stage does not specify a non-root `USER`; container process will run as UID 0 (root).",
                    )
                )
            elif last_user is not None and last_user.lower() in ("root", "0"):
                findings.append(
                    _make_finding(
                        "DL003",
                        stage_name,
                        last_user_line,
                        last_user_line,
                        f"Final runtime stage switches back to privileged user `USER {last_user}`.",
                    )
                )

            # DL007: Single-stage build with compilers/build tools
            if not graph.is_multistage and has_build_tools_in_stage:
                findings.append(
                    _make_finding(
                        "DL007",
                        stage_name,
                        stage.from_line,
                        stage.instructions[-1].end_line,
                        "Single-stage Dockerfile installs compilers/build toolchains in the final runtime image; use a multi-stage build.",
                        bloat_mb=220.0,
                    )
                )

            # DL012: Missing HEALTHCHECK (skip for scratch/distroless without shell)
            is_shellless = stage.is_scratch or "distroless" in stage.base_image.lower()
            if not has_healthcheck and not is_shellless:
                findings.append(
                    _make_finding(
                        "DL012",
                        stage_name,
                        stage.from_line,
                        stage.from_line,
                        "Final runtime stage lacks a `HEALTHCHECK` instruction.",
                    )
                )

            # DL013 (part 2): Missing STOPSIGNAL if not already flagged for shell-form
            if not has_stopsignal and not stage.is_scratch:
                already_dl013 = any(f.rule_id == "DL013" and f.stage == stage_name for f in findings)
                if not already_dl013:
                    findings.append(
                        _make_finding(
                            "DL013",
                            stage_name,
                            stage.from_line,
                            stage.from_line,
                            "Final runtime stage omits explicit `STOPSIGNAL` (recommend `STOPSIGNAL SIGTERM`).",
                        )
                    )

    # Sort deterministically by (start_line, rule_id, message)
    ordered_findings = tuple(
        sorted(findings, key=lambda f: (f.start_line, f.rule_id, f.message))
    )

    counts = {
        Severity.CRITICAL: 0,
        Severity.HIGH: 0,
        Severity.MEDIUM: 0,
        Severity.LOW: 0,
    }
    penalty = 0
    total_bloat = 0.0
    for f in ordered_findings:
        counts[f.severity] += 1
        penalty += SEVERITY_PENALTY[f.severity]
        total_bloat += f.estimated_bloat_mb

    score = max(0, 100 - penalty)
    grade = _score_to_grade(score)
    final_base = graph.final_stage.base_image if graph.final_stage else "unknown"

    return HardeningReport(
        target_file=target_file,
        score=score,
        grade=grade,
        stage_count=len(graph.stages),
        is_multistage=graph.is_multistage,
        final_base_image=final_base,
        estimated_reclaimable_mb=round(total_bloat, 1),
        counts_by_severity=counts,
        findings=ordered_findings,
    )


def _score_to_grade(score: int) -> str:
    if score >= 92:
        return "A"
    if score >= 80:
        return "B"
    if score >= 65:
        return "C"
    if score >= 45:
        return "D"
    return "F"


# ---------------------------------------------------------------------------
# OASIS SARIF 2.1.0 Exporter & Auto-Remediation Plan Generator
# ---------------------------------------------------------------------------

def report_to_sarif_2_1_0(report: HardeningReport) -> Dict[str, Any]:
    """
    Export a HardeningReport to a standards-compliant OASIS SARIF 2.1.0 JSON
    document ready for GitHub Code Scanning, GitLab SAST, or air-gapped archives.
    """
    triggered_ids = sorted({f.rule_id for f in report.findings})
    rules_payload: List[Dict[str, Any]] = []
    for rid in triggered_ids:
        meta = RULE_CATALOG[rid]
        rules_payload.append(
            {
                "id": rid,
                "name": meta["title"],
                "shortDescription": {"text": meta["title"]},
                "help": {"text": meta["remediation"]},
                "defaultConfiguration": {
                    "level": SEVERITY_TO_SARIF_LEVEL[meta["severity"]]
                },
                "properties": {
                    "tags": ["security", "container", "dockerfile", meta["category"]],
                    "severity": meta["severity"],
                },
            }
        )

    results_payload: List[Dict[str, Any]] = []
    for f in report.findings:
        results_payload.append(
            {
                "ruleId": f.rule_id,
                "level": SEVERITY_TO_SARIF_LEVEL[f.severity],
                "message": {"text": f"{f.message} Remediation: {f.remediation}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": report.target_file},
                            "region": {
                                "startLine": max(1, f.start_line),
                                "endLine": max(1, f.end_line),
                            },
                        }
                    }
                ],
                "properties": {
                    "stage": f.stage,
                    "severity": f.severity,
                    "category": f.category,
                    "estimated_bloat_mb": f.estimated_bloat_mb,
                },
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
                        "informationUri": TOOL_INFO_URI,
                        "rules": rules_payload,
                    }
                },
                "properties": {
                    "securityScore": report.score,
                    "grade": report.grade,
                    "estimatedReclaimableMb": report.estimated_reclaimable_mb,
                },
                "results": results_payload,
            }
        ],
    }


def generate_remediation_plan(report: HardeningReport) -> List[str]:
    """Produce a prioritized, deduplicated remediation checklist."""
    if not report.findings:
        return ["Dockerfile meets all zero-dependency hardening checks (Score 100/100)."]

    seen_rules: Set[str] = set()
    ordered = sorted(
        report.findings,
        key=lambda f: (-SEVERITY_RANK[f.severity], f.start_line, f.rule_id),
    )
    steps: List[str] = []
    for f in ordered:
        if f.rule_id in seen_rules:
            continue
        seen_rules.add(f.rule_id)
        bloat_note = f" (~{f.estimated_bloat_mb:.0f} MB saved)" if f.estimated_bloat_mb > 0 else ""
        steps.append(
            f"[{f.severity}] {f.rule_id} (line {f.start_line}, stage '{f.stage}'){bloat_note}: {f.remediation}"
        )
    return steps


# ---------------------------------------------------------------------------
# Command-Line Interface (Zero-Dependency CI Gate)
# ---------------------------------------------------------------------------

def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="docker_hardening_linter.py",
        description="Zero-Dependency Dockerfile Security Hardening, Slimming & SARIF 2.1.0 Linter.",
    )
    parser.add_argument("dockerfile", type=Path, help="Path to Dockerfile to audit.")
    parser.add_argument(
        "--dockerignore",
        type=Path,
        default=None,
        help="Optional explicit path to .dockerignore (defaults to sibling .dockerignore if present).",
    )
    parser.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low", "none"),
        default="high",
        help="Minimum severity that triggers CI failure exit code 2 (default: high).",
    )
    parser.add_argument(
        "--min-score",
        type=int,
        default=0,
        help="Fail CI gate if hardening score falls below this threshold (0-100).",
    )
    parser.add_argument("--json", dest="as_json", action="store_true", help="Print JSON report to stdout.")
    parser.add_argument("--sarif", type=Path, default=None, help="Write SARIF 2.1.0 JSON report to file.")
    parser.add_argument("--fix-hints", action="store_true", help="Print prioritized remediation steps.")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)

    try:
        dockerfile_path: Path = args.dockerfile
        content = dockerfile_path.read_text(encoding="utf-8")

        ignore_content: Optional[str] = None
        ignore_path = args.dockerignore if args.dockerignore else dockerfile_path.parent / ".dockerignore"
        if ignore_path.is_file():
            ignore_content = ignore_path.read_text(encoding="utf-8")

        report = lint_dockerfile(
            content=content,
            target_file=dockerfile_path.name,
            dockerignore_content=ignore_content,
        )

        if args.sarif:
            sarif_doc = report_to_sarif_2_1_0(report)
            args.sarif.write_text(json.dumps(sarif_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")

        if args.as_json:
            sys.stdout.write(json.dumps(report.to_dict(), indent=2, sort_keys=True) + "\n")
        else:
            sys.stdout.write(
                f"[DockerLint] file={report.target_file} score={report.score}/100 ({report.grade}) "
                f"stages={report.stage_count} reclaimable_mb={report.estimated_reclaimable_mb} "
                f"findings={len(report.findings)}\n"
            )
            for f in report.findings:
                sys.stdout.write(
                    f"  [{f.severity:8s}] {f.rule_id} L{f.start_line} ({f.stage}): {f.message}\n"
                )
            if args.fix_hints:
                sys.stdout.write("\nRemediation Plan:\n")
                for idx, step in enumerate(generate_remediation_plan(report), start=1):
                    sys.stdout.write(f"  {idx}. {step}\n")

        # Evaluate CI gate thresholds
        failed = False
        if report.score < args.min_score:
            failed = True
        if args.fail_on != "none":
            min_rank = SEVERITY_RANK[args.fail_on.upper()]
            if any(SEVERITY_RANK[f.severity] >= min_rank for f in report.findings):
                failed = True

        return EXIT_LINT_FAILED if failed else EXIT_OK

    except Exception as exc:
        sys.stderr.write(f"error: {exc}\n")
        return EXIT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
