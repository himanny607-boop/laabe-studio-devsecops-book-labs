#!/usr/bin/env python3
"""
Book304 Companion Module 1 -- Static Hardened Container, Rootless, Distroless & SBOM Auditor.
18 deterministic audit rules (CTR001-CTR018), 0-100 readiness scorecard (A-F + CI release gate),
and OASIS SARIF 2.1.0 report exporter. Zero external dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class AuditFinding:
    rule_id: str
    severity: str
    title: str
    message: str
    line: int
    remediation: str
    cwe: str = "CWE-693"


RULES_META: dict[str, dict[str, str]] = {
    "CTR001": {
        "severity": "CRITICAL",
        "title": "Container Runs as Root (UID 0 or Missing High Non-Root USER)",
        "cwe": "CWE-250",
        "remediation": "Set explicit numeric non-root USER >= 10000 (e.g. USER 65532:65532) in final stage and runtime spec.",
    },
    "CTR002": {
        "severity": "CRITICAL",
        "title": "Mutable Base Image Tag (:latest or Missing @sha256 Immutable Digest)",
        "cwe": "CWE-829",
        "remediation": "Pin every FROM base image to an immutable @sha256:<64-hex> digest from an allowlisted registry.",
    },
    "CTR003": {
        "severity": "HIGH",
        "title": "Interactive Shell or Package Manager Retained in Final Production Stage",
        "cwe": "CWE-1188",
        "remediation": "Use a distroless or scratch final runtime image with zero /bin/sh, bash, apt, apk, or yum binaries.",
    },
    "CTR004": {
        "severity": "CRITICAL",
        "title": "Hardcoded Secret in ENV, ARG, COPY .env, or Build Layer",
        "cwe": "CWE-798",
        "remediation": "Use BuildKit --mount=type=secret at build time and inject runtime secrets via KMS/Vault tmpfs mounts.",
    },
    "CTR005": {
        "severity": "CRITICAL",
        "title": "Privileged Container or Dangerous Linux Capabilities Granted",
        "cwe": "CWE-250",
        "remediation": "Set privileged = false, drop ALL Linux capabilities, and avoid SYS_ADMIN, NET_ADMIN, SYS_PTRACE, and DAC_OVERRIDE.",
    },
    "CTR006": {
        "severity": "HIGH",
        "title": "Writable Root Filesystem Enabled at Runtime",
        "cwe": "CWE-732",
        "remediation": "Set read_only_root_filesystem = true and mount ephemeral scratch space as noexec,nosuid,nodev tmpfs.",
    },
    "CTR007": {
        "severity": "CRITICAL",
        "title": "Privilege Escalation Permitted (Missing no-new-privileges)",
        "cwe": "CWE-269",
        "remediation": "Set allow_privilege_escalation = false and security_opt = no-new-privileges:true.",
    },
    "CTR008": {
        "severity": "CRITICAL",
        "title": "Unverified Remote Script Pipe (curl | sh) or Remote ADD Without SHA-256",
        "cwe": "CWE-494",
        "remediation": "Replace curl|sh and remote ADD with explicit sha256sum verification inside the builder stage.",
    },
    "CTR009": {
        "severity": "MEDIUM",
        "title": "Missing Multi-Stage Build Separation Between Compiler and Runtime",
        "cwe": "CWE-1188",
        "remediation": "Separate build toolchain (FROM ... AS builder) from minimal distroless/scratch final stage via COPY --from=builder.",
    },
    "CTR010": {
        "severity": "HIGH",
        "title": "Missing Seccomp Profile or MAC Confinement (AppArmor / SELinux)",
        "cwe": "CWE-693",
        "remediation": "Enforce seccomp_profile = RuntimeDefault (or tailored profile) and non-unconfined AppArmor/SELinux policy.",
    },
    "CTR011": {
        "severity": "CRITICAL",
        "title": "Host Namespace Sharing (hostNetwork/hostPID/hostIPC) or Docker Socket Mount",
        "cwe": "CWE-250",
        "remediation": "Disable host_network, host_pid, and host_ipc, and never mount /var/run/docker.sock into workloads.",
    },
    "CTR012": {
        "severity": "CRITICAL",
        "title": "Missing OCI Image Signature Verification (Cosign / Sigstore Keyless OIDC)",
        "cwe": "CWE-345",
        "remediation": "Require oci_signature_verification = cosign_oidc_verified before deploying any container digest.",
    },
    "CTR013": {
        "severity": "HIGH",
        "title": "Missing CycloneDX or SPDX SBOM Attestation Attachment",
        "cwe": "CWE-1395",
        "remediation": "Attach signed CycloneDX 1.5 or SPDX 2.3 SBOM attestations to every OCI image manifest.",
    },
    "CTR014": {
        "severity": "HIGH",
        "title": "Missing SLSA Build Provenance Attestation Binding Image Digest",
        "cwe": "CWE-345",
        "remediation": "Generate and verify SLSA v1.0 build provenance attestations bound to the exact OCI image sha256 digest.",
    },
    "CTR015": {
        "severity": "MEDIUM",
        "title": "Missing CPU, Memory, or PIDs Cgroup Resource Limits",
        "cwe": "CWE-770",
        "remediation": "Enforce bounded memory_limit_mb, cpu_limit_cores, and pids_limit > 0 to prevent fork-bomb and OOM DoS.",
    },
    "CTR016": {
        "severity": "HIGH",
        "title": "Missing Vulnerability & VEX CI Gate or Critical CVEs Unblocked",
        "cwe": "CWE-1035",
        "remediation": "Set vuln_gate_fail_on_critical = true and evaluate VEX attestations before promoting container images.",
    },
    "CTR017": {
        "severity": "HIGH",
        "title": "Rootful Container Daemon or Missing Rootless User-Namespace Mapping",
        "cwe": "CWE-250",
        "remediation": "Run containerd/Podman in rootless_mode = true with non-overlapping subuid/subgid user-namespace mappings.",
    },
    "CTR018": {
        "severity": "MEDIUM",
        "title": "Missing HEALTHCHECK, STOPSIGNAL, or OCI Image Provenance Labels",
        "cwe": "CWE-754",
        "remediation": "Include explicit STOPSIGNAL SIGTERM, deterministic health probe configuration, and org.opencontainers.image.source label.",
    },
}

SEVERITY_PENALTY = {"CRITICAL": 18, "HIGH": 10, "MEDIUM": 5, "LOW": 2}
SARIF_LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}


def hardened_reference_bundle() -> str:
    """Return a clean, hardened 2027 Hardened Container & SBOM configuration bundle (0 findings)."""
    return """# 2027 Hardened Container Engineering Bundle (Dockerfile + Runtime + Supply-Chain Policy)
# Stage 1: Builder (CTR002, CTR009)
FROM cgr.dev/chainguard/python@sha256:111122223333444455556666777788889999aaaabbbbccccddddeeeeffff0001 AS builder
WORKDIR /build
COPY requirements.lock /build/
RUN python3 -m venv /opt/venv && /opt/venv/bin/pip install --require-hashes -r requirements.lock
COPY src/ /build/src/

# Stage 2: Distroless Non-Root Final Runtime (CTR001, CTR002, CTR003, CTR009, CTR018)
FROM gcr.io/distroless/python3-debian12@sha256:aaaa22223333444455556666777788889999aaaabbbbccccddddeeeeffff0002
LABEL org.opencontainers.image.source="https://github.com/himanny607-boop/laabe-studio-devsecops-book-labs"
COPY --from=builder --chown=65532:65532 /opt/venv /opt/venv
COPY --from=builder --chown=65532:65532 /build/src /app
WORKDIR /app
USER 65532:65532
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=30s --timeout=3s CMD ["/opt/venv/bin/python", "/app/healthcheck.py"]
ENTRYPOINT ["/opt/venv/bin/python", "/app/main.py"]

# Runtime & Supply-Chain Security Policy (CTR003-CTR017)
final_image_profile          = "distroless_no_shell"
privileged                   = false
capabilities_drop            = ["ALL"]
capabilities_add             = []
read_only_root_filesystem    = true
allow_privilege_escalation   = false
security_opt                 = "no-new-privileges:true"
seccomp_profile              = "RuntimeDefault"
mac_confinement              = "apparmor_restricted"
host_network                 = false
host_pid                     = false
host_ipc                     = false
docker_socket_mounted        = false
rootless_mode                = true
subuid_range                 = "100000:65536"
memory_limit_mb              = 512
cpu_limit_cores              = 1.0
pids_limit                   = 128
oci_signature_verification   = "cosign_oidc_verified"
sbom_attestation_format      = "cyclonedx-1.5"
slsa_provenance_level        = "SLSA_BUILD_L3"
vuln_gate_fail_on_critical   = true
vex_policy_enabled           = true
"""


def _find_line(lines: list[str], pattern: str) -> int:
    rx = re.compile(pattern, re.IGNORECASE)
    for idx, ln in enumerate(lines, 1):
        if rx.search(ln):
            return idx
    return 1


def _make(rule_id: str, message: str, line: int) -> AuditFinding:
    meta = RULES_META[rule_id]
    return AuditFinding(
        rule_id=rule_id,
        severity=meta["severity"],
        title=meta["title"],
        message=message,
        line=max(1, line),
        remediation=meta["remediation"],
        cwe=meta["cwe"],
    )


def audit_container_bundle(bundle_text: str, source_name: str = "Dockerfile.hardened") -> list[AuditFinding]:
    """Audit a Dockerfile + OCI runtime + supply-chain policy bundle across CTR001-CTR018."""
    findings: list[AuditFinding] = []
    lines = bundle_text.splitlines()
    low = bundle_text.lower()
    _ = source_name

    # CTR001: Non-root USER >= 10000
    user_matches = list(re.finditer(r"^\s*USER\s+([^\s#]+)", bundle_text, re.MULTILINE | re.IGNORECASE))
    if not user_matches:
        findings.append(_make("CTR001", "No non-root USER instruction found in final container stage.", 1))
    else:
        last_user = user_matches[-1].group(1).strip()
        uid_part = last_user.split(":")[0]
        if uid_part.lower() in ("root", "0") or (uid_part.isdigit() and int(uid_part) < 10000):
            findings.append(_make("CTR001", f"Final USER '{last_user}' runs as root or low-UID (<10000).", _find_line(lines, r"^\s*USER\s+")))

    # CTR002: Immutable @sha256 digest on all FROM lines (except scratch)
    from_lines = [(idx, ln) for idx, ln in enumerate(lines, 1) if re.match(r"^\s*FROM\s+", ln, re.IGNORECASE)]
    if not from_lines:
        findings.append(_make("CTR002", "Missing FROM base image declaration.", 1))
    else:
        for idx, ln in from_lines:
            parts = ln.strip().split()
            img = parts[1] if len(parts) > 1 else ""
            if img.lower() == "scratch":
                continue
            if ":latest" in img.lower() or not re.search(r"@sha256:[0-9a-f]{64}$", img):
                findings.append(_make("CTR002", f"Base image '{img}' uses mutable tag or omits @sha256 digest.", idx))
                break

    # CTR003: Distroless final stage (no shell / package manager)
    final_img = from_lines[-1][1].strip().split()[1].lower() if from_lines else ""
    is_distroless_img = ("distroless" in final_img) or ("chainguard/static" in final_img) or (final_img == "scratch")
    has_shell_pkg = bool(re.search(r"final_image_profile\s*=\s*\"(?:ubuntu|debian|alpine_shell|full_os)\"", low))
    has_clean_profile = bool(re.search(r'final_image_profile\s*=\s*"(?:distroless_no_shell|scratch_static)"', low))
    if has_shell_pkg or not (is_distroless_img and has_clean_profile):
        findings.append(_make("CTR003", "Final production image is not distroless/scratch or retains shell/package manager.", _find_line(lines, r"final_image_profile|^FROM")))

    # CTR004: Hardcoded secrets in ENV / ARG / COPY .env
    secret_rxs = [
        r"^\s*(?:ENV|ARG)\s+[A-Z0-9_]*(?:PASSWORD|SECRET|TOKEN|API_KEY|PRIVATE_KEY)[A-Z0-9_]*\s*[=\s]+\S+",
        r"^\s*COPY\s+[^\n]*\.env\b",
        r"\b(?:AKIA[0-9A-Z]{16}|sk-(?:proj-|live-)?[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,})\b",
    ]
    for idx, ln in enumerate(lines, 1):
        if ln.strip().startswith("#"):
            continue
        if any(re.search(rx, ln, re.IGNORECASE) for rx in secret_rxs):
            findings.append(_make("CTR004", "Hardcoded secret or .env file baked into container build layer.", idx))
            break

    # CTR005: Privileged or dangerous capabilities
    bad_caps = re.search(r'capabilities_add\s*=\s*\[[^\]]*(?:SYS_ADMIN|NET_ADMIN|SYS_PTRACE|DAC_OVERRIDE|ALL)', bundle_text, re.IGNORECASE)
    if re.search(r"privileged\s*=\s*true\b", low) or not re.search(r'capabilities_drop\s*=\s*\[\s*"ALL"\s*\]', bundle_text) or bad_caps:
        findings.append(_make("CTR005", "Container runs privileged, fails to drop ALL capabilities, or adds dangerous caps.", _find_line(lines, r"privileged|capabilities_")))

    # CTR006: Read-only root filesystem
    if not re.search(r"read_only_root_filesystem\s*=\s*true\b", low):
        findings.append(_make("CTR006", "Container root filesystem is writable (read_only_root_filesystem != true).", _find_line(lines, r"read_only_root")))

    # CTR007: No privilege escalation
    if (
        re.search(r"allow_privilege_escalation\s*=\s*true\b", low)
        or not re.search(r"allow_privilege_escalation\s*=\s*false\b", low)
        or "no-new-privileges:true" not in low
    ):
        findings.append(_make("CTR007", "Privilege escalation permitted or no-new-privileges:true missing.", _find_line(lines, r"allow_privilege_escalation|security_opt")))

    # CTR008: curl|sh or unverified remote ADD
    if re.search(r"(?:curl|wget)[^\n|]*\|\s*(?:sh|bash)\b", bundle_text, re.IGNORECASE) or re.search(r"^\s*ADD\s+https?://", bundle_text, re.MULTILINE | re.IGNORECASE):
        findings.append(_make("CTR008", "Unverified remote curl|sh pipe or HTTP ADD without checksum verification detected.", _find_line(lines, r"curl|wget|^\s*ADD\s+http")))

    # CTR009: Multi-stage build separation
    has_as_builder = bool(re.search(r"^\s*FROM\s+\S+\s+AS\s+\w+", bundle_text, re.MULTILINE | re.IGNORECASE))
    has_copy_from = bool(re.search(r"^\s*COPY\s+--from=\w+", bundle_text, re.MULTILINE | re.IGNORECASE))
    if len(from_lines) < 2 or not has_as_builder or not has_copy_from:
        findings.append(_make("CTR009", "Missing multi-stage build separation (FROM ... AS builder + COPY --from=).", _find_line(lines, r"^\s*FROM")))

    # CTR010: Seccomp + MAC confinement
    seccomp_ok = bool(re.search(r'seccomp_profile\s*=\s*"(?:RuntimeDefault|custom_[^"]+)"', bundle_text))
    mac_bad = bool(re.search(r'mac_confinement\s*=\s*"(?:unconfined|disabled|none)"', low))
    mac_ok = bool(re.search(r'mac_confinement\s*=\s*"(?:apparmor_[^"]+|selinux_[^"]+)"', low))
    if not seccomp_ok or mac_bad or not mac_ok:
        findings.append(_make("CTR010", "Missing Seccomp RuntimeDefault/custom profile or AppArmor/SELinux confinement.", _find_line(lines, r"seccomp|mac_confinement")))

    # CTR011: Host namespaces or Docker socket mount
    if (
        re.search(r"host_(?:network|pid|ipc)\s*=\s*true\b", low)
        or re.search(r"docker_socket_mounted\s*=\s*true\b", low)
        or "/var/run/docker.sock" in low
    ):
        findings.append(_make("CTR011", "Host namespace sharing (hostNetwork/hostPID/hostIPC) or Docker socket mount detected.", _find_line(lines, r"host_|docker_socket|docker\.sock")))

    # CTR012: OCI image signature verification
    if not re.search(r'oci_signature_verification\s*=\s*"cosign_oidc_verified"', low):
        findings.append(_make("CTR012", "OCI image Cosign/Sigstore keyless OIDC signature verification is missing.", _find_line(lines, r"oci_signature")))

    # CTR013: CycloneDX or SPDX SBOM attachment
    if not re.search(r'sbom_attestation_format\s*=\s*"(?:cyclonedx-1\.[456]|spdx-2\.3)"', low):
        findings.append(_make("CTR013", "Signed CycloneDX or SPDX SBOM attestation format is missing.", _find_line(lines, r"sbom_attestation")))

    # CTR014: SLSA Provenance attestation
    if not re.search(r'slsa_provenance_level\s*=\s*"SLSA_BUILD_L[23]"', bundle_text):
        findings.append(_make("CTR014", "SLSA Build Level 2/3 provenance attestation is missing or weak.", _find_line(lines, r"slsa_provenance")))

    # CTR015: Bounded cgroup CPU / Memory / PIDs limits
    m_mem = re.search(r"memory_limit_mb\s*=\s*(\d+)", low)
    m_cpu = re.search(r"cpu_limit_cores\s*=\s*([0-9.]+)", low)
    m_pid = re.search(r"pids_limit\s*=\s*(\d+)", low)
    if not m_mem or int(m_mem.group(1)) <= 0 or not m_cpu or float(m_cpu.group(1)) <= 0 or not m_pid or int(m_pid.group(1)) <= 0:
        findings.append(_make("CTR015", "Missing positive memory_limit_mb, cpu_limit_cores, or pids_limit cgroup limits.", _find_line(lines, r"memory_limit|cpu_limit|pids_limit")))

    # CTR016: Vulnerability & VEX policy gate
    if not re.search(r"vuln_gate_fail_on_critical\s*=\s*true\b", low) or not re.search(r"vex_policy_enabled\s*=\s*true\b", low):
        findings.append(_make("CTR016", "Critical CVE CI gate or VEX attestation policy is disabled.", _find_line(lines, r"vuln_gate|vex_policy")))

    # CTR017: Rootless daemon & subuid mapping
    if not re.search(r"rootless_mode\s*=\s*true\b", low) or not re.search(r'subuid_range\s*=\s*"\d{5,}:\d{4,}"', bundle_text):
        findings.append(_make("CTR017", "Rootless daemon mode disabled or valid subuid_range mapping missing.", _find_line(lines, r"rootless_mode|subuid_range")))

    # CTR018: HEALTHCHECK + STOPSIGNAL + OCI source label
    has_hc = bool(re.search(r"^\s*HEALTHCHECK\s+", bundle_text, re.MULTILINE | re.IGNORECASE))
    has_sig = bool(re.search(r"^\s*STOPSIGNAL\s+SIG(?:TERM|INT|QUIT)\b", bundle_text, re.MULTILINE | re.IGNORECASE))
    has_lbl = "org.opencontainers.image.source" in bundle_text
    if not (has_hc and has_sig and has_lbl):
        findings.append(_make("CTR018", "Missing HEALTHCHECK, STOPSIGNAL SIGTERM, or org.opencontainers.image.source OCI label.", _find_line(lines, r"HEALTHCHECK|STOPSIGNAL|LABEL")))

    findings.sort(key=lambda f: (f.rule_id, f.line))
    return findings


def compute_readiness_score(findings: list[AuditFinding]) -> dict[str, Any]:
    """Compute 0-100 Container Hardening Readiness Score, A-F grade, and CI release gate verdict."""
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    penalty = 0
    for f in findings:
        sev = f.severity.upper()
        counts[sev] = counts.get(sev, 0) + 1
        penalty += SEVERITY_PENALTY.get(sev, 5)
    score = max(0, 100 - penalty)
    if score >= 92 and counts["CRITICAL"] == 0:
        grade = "A"
    elif score >= 80 and counts["CRITICAL"] == 0:
        grade = "B"
    elif score >= 65:
        grade = "C"
    elif score >= 50:
        grade = "D"
    else:
        grade = "F"
    release_blocked = counts["CRITICAL"] > 0 or score < 80
    return {
        "score": score,
        "grade": grade,
        "release_blocked": release_blocked,
        "total_findings": len(findings),
        "severity_counts": counts,
    }


def export_sarif_210(findings: list[AuditFinding], artifact_uri: str = "Dockerfile.hardened") -> dict[str, Any]:
    """Export audit findings as an OASIS SARIF 2.1.0 compliant JSON object."""
    rules_list = []
    for rid in sorted(RULES_META.keys()):
        meta = RULES_META[rid]
        rules_list.append(
            {
                "id": rid,
                "name": meta["title"],
                "shortDescription": {"text": meta["title"]},
                "help": {"text": meta["remediation"]},
                "properties": {"security-severity": "9.0" if meta["severity"] == "CRITICAL" else ("7.5" if meta["severity"] == "HIGH" else "5.0"), "cwe": meta["cwe"]},
            }
        )
    results = []
    for f in findings:
        results.append(
            {
                "ruleId": f.rule_id,
                "level": SARIF_LEVEL.get(f.severity, "warning"),
                "message": {"text": f"{f.message} Remediation: {f.remediation}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": artifact_uri},
                            "region": {"startLine": f.line},
                        }
                    }
                ],
                "properties": {"severity": f.severity, "cwe": f.cwe},
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "LaabeHardenedContainerSBOMAuditor",
                        "version": "2027.1.0",
                        "informationUri": "https://github.com/himanny607-boop/laabe-studio-devsecops-book-labs",
                        "rules": rules_list,
                    }
                },
                "results": results,
            }
        ],
    }
