#!/usr/bin/env python3
"""
Book174 Pillar 1 Auditor — Container Image Hardening, OCI Provenance & SBOM Governance.
Companion Tool: LS-94 (ContainerImageSBOMGuard Pro) / tool_189.
Rules: SBOM-001 through SBOM-020 (20 deterministic zero-dependency security rules).
Python 3.11+ standard library only. Never emits bytecode when run with python3 -B.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

TOOL_ID = "tool_189"
SKU_ID = "LS-94"
PRODUCT_NAME = "ContainerImageSBOMGuard Pro"
PILLAR = "Container SBOM & OCI Supply-Chain Security"
VERSION = "1.0.0"

RULE_METADATA: dict[str, dict[str, str]] = {
    "SBOM-001": {
        "title": "Unpinned Mutable Container Image Tag (:latest or Missing @sha256 Digest)",
        "severity": "CRITICAL",
        "cwe": "CWE-829",
        "remediation": "Pin all base and runtime container images to immutable SHA-256 digests (image:tag@sha256:...).",
    },
    "SBOM-002": {
        "title": "Container Configured to Execute as Root User",
        "severity": "HIGH",
        "cwe": "CWE-250",
        "remediation": "Add a non-root numeric USER directive (e.g., USER 65532:65532) and set securityContext.runAsNonRoot: true.",
    },
    "SBOM-003": {
        "title": "Container Image Pulled from Untrusted or Unapproved Registry",
        "severity": "HIGH",
        "cwe": "CWE-829",
        "remediation": "Restrict image origins to approved enterprise mirror registries (e.g., cgr.dev, gcr.io/distroless, internal signed registry).",
    },
    "SBOM-004": {
        "title": "Unverified Pipe-to-Shell or Remote ADD Instruction in Container Build",
        "severity": "CRITICAL",
        "cwe": "CWE-494",
        "remediation": "Replace curl|sh, wget|bash, and remote ADD URLs with pinned checksum-verified downloads or multi-stage COPY.",
    },
    "SBOM-005": {
        "title": "Hardcoded Secret or Credential Baked into Dockerfile or OCI Config",
        "severity": "CRITICAL",
        "cwe": "CWE-798",
        "remediation": "Remove secrets from ENV/ARG/labels and use BuildKit --mount=type=secret during builds plus runtime secret stores.",
    },
    "SBOM-006": {
        "title": "Bloated OS Base Image Shipped Instead of Distroless, Chainguard, or Scratch",
        "severity": "HIGH",
        "cwe": "CWE-250",
        "remediation": "Use minimal runtime images (gcr.io/distroless, cgr.dev/chainguard, or scratch) without interactive shells or package managers.",
    },
    "SBOM-007": {
        "title": "Missing Cryptographic Image Signature or Sigstore Cosign Verification",
        "severity": "CRITICAL",
        "cwe": "CWE-345",
        "remediation": "Sign OCI digests via Sigstore Cosign keyless OIDC and enforce Rekor transparency log verification in admission control.",
    },
    "SBOM-008": {
        "title": "Missing or Incomplete SLSA v1.0 Build Provenance Attestation",
        "severity": "HIGH",
        "cwe": "CWE-345",
        "remediation": "Attach in-toto SLSA v1.0 provenance (https://slsa.dev/provenance/v1) with builder.id, buildType, and resolvedDependencies.",
    },
    "SBOM-009": {
        "title": "Missing or Non-Compliant CycloneDX 1.5 / SPDX 2.3 SBOM Metadata",
        "severity": "HIGH",
        "cwe": "CWE-1104",
        "remediation": "Generate CycloneDX 1.5+ or SPDX 2.3+ SBOMs containing serialNumber/documentNamespace, specVersion, timestamp, and metadata.component.",
    },
    "SBOM-010": {
        "title": "SBOM Components Missing Package URL (purl) or SHA-256 Digest",
        "severity": "MEDIUM",
        "cwe": "CWE-1357",
        "remediation": "Ensure every CycloneDX component or SPDX package includes a canonical pkg: purl and SHA-256/SHA-512 integrity hash.",
    },
    "SBOM-011": {
        "title": "Unmitigated Critical or Known-Exploited (KEV) Vulnerability Without Valid OpenVEX",
        "severity": "CRITICAL",
        "cwe": "CWE-1395",
        "remediation": "Patch CRITICAL/KEV CVEs before release or attach a signed OpenVEX not_affected statement with valid justification.",
    },
    "SBOM-012": {
        "title": "Invalid or Unjustified OpenVEX Vulnerability Suppression Statement",
        "severity": "MEDIUM",
        "cwe": "CWE-1395",
        "remediation": "Include a standard OpenVEX justification (e.g., vulnerable_code_not_in_execute_path) and impact_statement for not_affected entries.",
    },
    "SBOM-013": {
        "title": "Prohibited Strong-Copyleft or Unknown License Detected in SBOM",
        "severity": "HIGH",
        "cwe": "CWE-1104",
        "remediation": "Replace AGPL/GPL-3.0/SSPL or NOASSERTION packages with approved permissive dependencies (MIT, Apache-2.0, BSD-3-Clause).",
    },
    "SBOM-014": {
        "title": "Unpinned OS or Language Package Dependencies During Container Build",
        "severity": "HIGH",
        "cwe": "CWE-1357",
        "remediation": "Pin exact package versions and install from cryptographic lockfiles (pip --require-hashes, npm ci, apk add pkg=ver).",
    },
    "SBOM-015": {
        "title": "SUID / SGID Elevated Binary Permission Retained or Granted in Image",
        "severity": "MEDIUM",
        "cwe": "CWE-250",
        "remediation": "Avoid chmod u+s/g+s/4755/2755 and strip SUID/SGID bits during image build; set allowPrivilegeEscalation: false.",
    },
    "SBOM-016": {
        "title": "Build Toolchains or Compilers Retained in Final Runtime Image Stage",
        "severity": "MEDIUM",
        "cwe": "CWE-400",
        "remediation": "Use multi-stage builds to compile binaries in a builder stage and COPY only runtime artifacts into a minimal final stage.",
    },
    "SBOM-017": {
        "title": "Missing OCI Image Annotations Linking Source Repository and Commit Revision",
        "severity": "HIGH",
        "cwe": "CWE-353",
        "remediation": "Set org.opencontainers.image.source and org.opencontainers.image.revision labels/annotations on every released OCI artifact.",
    },
    "SBOM-018": {
        "title": "Missing Container HEALTHCHECK or Writable Root Filesystem Configured",
        "severity": "MEDIUM",
        "cwe": "CWE-693",
        "remediation": "Define a deterministic HEALTHCHECK (or K8s readiness/liveness probes) and set securityContext.readOnlyRootFilesystem: true.",
    },
    "SBOM-019": {
        "title": "End-of-Life (EOL) Base Image or Runtime Distribution Detected",
        "severity": "HIGH",
        "cwe": "CWE-1104",
        "remediation": "Upgrade EOL distributions/runtimes (alpine<=3.16, ubuntu:18.04/20.04, debian:buster, python:3.8, node:16) to supported LTS releases.",
    },
    "SBOM-020": {
        "title": "Missing SBOM Diffing Gate or Stale SBOM Attestation (> 30 Days)",
        "severity": "MEDIUM",
        "cwe": "CWE-1357",
        "remediation": "Enable CI SBOM diffing against the prior release baseline and regenerate/re-attest SBOMs at least every 30 days.",
    },
}

SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}

ALLOWED_REGISTRIES = (
    "cgr.dev/",
    "gcr.io/distroless/",
    "ghcr.io/laabe-studio/",
    "registry.internal/",
    "us-docker.pkg.dev/",
    "public.ecr.aws/laabe/",
)

BLOATED_BASES = ("ubuntu", "debian", "centos", "fedora", "archlinux", "kalilinux", "amazonlinux")
EOL_IMAGE_PATTERNS = (
    r"alpine:3\.(1[0-6]|[0-9])\b",
    r"ubuntu:(14\.04|16\.04|18\.04|20\.04)\b",
    r"debian:(jessie|stretch|buster|9|10)\b",
    r"centos:(6|7|8)\b",
    r"python:(2\.7|3\.[6-8])\b",
    r"node:(12|14|16|18)\b",
)

PROHIBITED_LICENSES = {"AGPL-3.0", "AGPL-3.0-ONLY", "AGPL-3.0-OR-LATER", "GPL-3.0", "GPL-3.0-ONLY", "SSPL-1.0", "NOASSERTION", "UNKNOWN", ""}
VALID_VEX_JUSTIFICATIONS = {
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
}

SECRET_PATTERNS = (
    re.compile(r"(?i)(AWS_SECRET_ACCESS_KEY|PRIVATE_KEY|DB_PASSWORD|API_SECRET|STRIPE_SECRET|NPM_TOKEN|GITHUB_TOKEN)\s*[=:]\s*['\"]?([A-Za-z0-9/+=_\-]{8,})"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"sk_live_[A-Za-z0-9]{16,}"),
)

BUILD_TOOL_TOKENS = ("gcc", "g++", "make", "cmake", "build-essential", "clang", "cargo", "maven", "gradle", "go-toolset")


@dataclass(frozen=True)
class Finding:
    rule_id: str
    pillar: str
    tool_id: str
    sku_id: str
    severity: str
    title: str
    message: str
    file_path: str
    line: int
    cwe: str
    remediation: str
    evidence: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _make_finding(rule_id: str, file_path: str, line: int, message: str, evidence: str = "") -> Finding:
    meta = RULE_METADATA[rule_id]
    return Finding(
        rule_id=rule_id,
        pillar=PILLAR,
        tool_id=TOOL_ID,
        sku_id=SKU_ID,
        severity=meta["severity"],
        title=meta["title"],
        message=message,
        file_path=file_path,
        line=max(1, line),
        cwe=meta["cwe"],
        remediation=meta["remediation"],
        evidence=evidence[:180],
    )


def _find_line(text: str, needle: str) -> int:
    if not needle:
        return 1
    idx = text.find(needle)
    if idx < 0:
        return 1
    return text.count("\n", 0, idx) + 1


def _is_unpinned_image(img: str) -> bool:
    clean = img.strip().strip('"').strip("'")
    if not clean or clean.lower() == "scratch":
        return False
    if "@sha256:" in clean and re.search(r"@sha256:[a-fA-F0-9]{64}", clean):
        return False
    return True


def _is_untrusted_registry(img: str) -> bool:
    clean = img.strip().strip('"').strip("'")
    if not clean or clean.lower() == "scratch":
        return False
    if clean.startswith("$"):
        return False
    return not any(clean.startswith(prefix) for prefix in ALLOWED_REGISTRIES)


def _is_eol_image(img: str) -> bool:
    low = img.lower()
    return any(re.search(pat, low) for pat in EOL_IMAGE_PATTERNS)


def audit_dockerfile(content: str, file_path: str) -> list[Finding]:
    findings: list[Finding] = []
    lines = content.splitlines()
    from_stages: list[tuple[int, str, str]] = []
    stage_alias_names: set[str] = set()
    user_directives: list[tuple[int, str]] = []
    has_healthcheck = False
    has_oci_source = False
    has_oci_revision = False
    has_suid = False
    has_pipe_shell = False
    has_unpinned_pkg = False
    has_secret = False
    stage_runs: list[list[tuple[int, str]]] = []

    for idx, raw_line in enumerate(lines, start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        upper = line.upper()

        if upper.startswith("FROM "):
            m = re.match(r"(?i)^FROM\s+(?:--platform=\S+\s+)?([^\s]+)(?:\s+AS\s+([^\s]+))?", line)
            if m:
                img = m.group(1)
                alias = (m.group(2) or "").strip()
                if alias:
                    stage_alias_names.add(alias.lower())
                from_stages.append((idx, img, alias))
                stage_runs.append([])

                if img.lower() not in stage_alias_names and img.lower() != "scratch":
                    if _is_unpinned_image(img):
                        findings.append(
                            _make_finding(
                                "SBOM-001",
                                file_path,
                                idx,
                                f"Container base image '{img}' is not pinned to an immutable @sha256 digest.",
                                line,
                            )
                        )
                    if _is_untrusted_registry(img):
                        findings.append(
                            _make_finding(
                                "SBOM-003",
                                file_path,
                                idx,
                                f"Base image '{img}' originates from an unapproved or default public registry.",
                                line,
                            )
                        )
                    if _is_eol_image(img):
                        findings.append(
                            _make_finding(
                                "SBOM-019",
                                file_path,
                                idx,
                                f"End-of-Life (EOL) base image '{img}' detected without upstream security patches.",
                                line,
                            )
                        )

        elif upper.startswith("USER "):
            val = line[5:].strip()
            user_directives.append((idx, val))

        elif upper.startswith("HEALTHCHECK "):
            if "NONE" not in upper:
                has_healthcheck = True

        elif upper.startswith("LABEL "):
            if "org.opencontainers.image.source" in line:
                has_oci_source = True
            if "org.opencontainers.image.revision" in line:
                has_oci_revision = True

        elif upper.startswith("ADD "):
            if re.search(r"https?://", line, re.IGNORECASE):
                has_pipe_shell = True
                findings.append(
                    _make_finding(
                        "SBOM-004",
                        file_path,
                        idx,
                        "Remote URL fetched via ADD instruction without cryptographic checksum verification.",
                        line,
                    )
                )

        elif upper.startswith("RUN "):
            if stage_runs:
                stage_runs[-1].append((idx, line))
            if re.search(r"(curl|wget)\s+[^|]+\|\s*(ba|z|da)?sh\b", line, re.IGNORECASE):
                has_pipe_shell = True
                findings.append(
                    _make_finding(
                        "SBOM-004",
                        file_path,
                        idx,
                        "Unverified pipe-to-shell command (curl/wget | sh) executed during container build.",
                        line,
                    )
                )
            if re.search(r"chmod\s+([ugo]*\+s|[246]7\d\d|[246][0-7]{3})\b", line):
                has_suid = True
                findings.append(
                    _make_finding(
                        "SBOM-015",
                        file_path,
                        idx,
                        "SUID/SGID privilege bit explicitly granted inside container layer.",
                        line,
                    )
                )
            # Check unpinned package installs
            if re.search(r"\bapt-get\s+install\b", line) and "=" not in line:
                has_unpinned_pkg = True
                findings.append(
                    _make_finding(
                        "SBOM-014",
                        file_path,
                        idx,
                        "apt-get install executed without pinned package versions (=version).",
                        line,
                    )
                )
            elif re.search(r"\bapk\s+add\b", line) and "=" not in line:
                has_unpinned_pkg = True
                findings.append(
                    _make_finding(
                        "SBOM-014",
                        file_path,
                        idx,
                        "apk add executed without pinned package versions (=version).",
                        line,
                    )
                )
            elif re.search(r"\bpip3?\s+install\b", line) and not re.search(r"(==|--require-hashes)", line):
                has_unpinned_pkg = True
                findings.append(
                    _make_finding(
                        "SBOM-014",
                        file_path,
                        idx,
                        "pip install executed without exact == version pins or --require-hashes lockfile.",
                        line,
                    )
                )
            elif re.search(r"\bnpm\s+install\b", line) and "npm ci" not in line and "@" not in line.split("install", 1)[-1]:
                has_unpinned_pkg = True
                findings.append(
                    _make_finding(
                        "SBOM-014",
                        file_path,
                        idx,
                        "npm install used instead of deterministic 'npm ci' with package-lock.json integrity.",
                        line,
                    )
                )

        if upper.startswith(("ENV ", "ARG ", "LABEL ")):
            for pat in SECRET_PATTERNS:
                if pat.search(line):
                    has_secret = True
                    findings.append(
                        _make_finding(
                            "SBOM-005",
                            file_path,
                            idx,
                            "Hardcoded credential or API secret baked into Dockerfile ENV/ARG/LABEL layer.",
                            line,
                        )
                    )
                    break

    # Final stage evaluation
    if from_stages:
        final_idx, final_img, _ = from_stages[-1]
        low_final = final_img.lower()
        if any(base in low_final for base in BLOATED_BASES) and "distroless" not in low_final and "chainguard" not in low_final:
            findings.append(
                _make_finding(
                    "SBOM-006",
                    file_path,
                    final_idx,
                    f"Final runtime stage uses bloated OS base image '{final_img}' instead of Distroless/Chainguard/scratch.",
                    final_img,
                )
            )
        # Single stage or final stage containing compilers
        if stage_runs:
            final_runs = stage_runs[-1]
            for rline, rtext in final_runs:
                if any(re.search(rf"\b{re.escape(tok)}\b", rtext) for tok in BUILD_TOOL_TOKENS):
                    findings.append(
                        _make_finding(
                            "SBOM-016",
                            file_path,
                            rline,
                            "Compiler or build toolchain installed directly inside final runtime stage without multi-stage isolation.",
                            rtext,
                        )
                    )
                    break

        if not user_directives:
            findings.append(
                _make_finding(
                    "SBOM-002",
                    file_path,
                    final_idx,
                    "Dockerfile omits a non-root USER instruction; container defaults to UID 0 (root).",
                    "missing USER",
                )
            )
        else:
            last_u_line, last_u_val = user_directives[-1]
            if last_u_val.lower() in {"root", "0", "0:0", "root:root"}:
                findings.append(
                    _make_finding(
                        "SBOM-002",
                        file_path,
                        last_u_line,
                        f"Final container USER is explicitly set to privileged root ('{last_u_val}').",
                        f"USER {last_u_val}",
                    )
                )

        if not (has_oci_source and has_oci_revision):
            findings.append(
                _make_finding(
                    "SBOM-017",
                    file_path,
                    final_idx,
                    "Missing mandatory OCI annotations org.opencontainers.image.source and org.opencontainers.image.revision.",
                    "missing OCI source/revision LABEL",
                )
            )

        if not has_healthcheck:
            findings.append(
                _make_finding(
                    "SBOM-018",
                    file_path,
                    final_idx,
                    "Dockerfile omits a HEALTHCHECK instruction for deterministic container liveness verification.",
                    "missing HEALTHCHECK",
                )
            )

    _ = (has_suid, has_pipe_shell, has_unpinned_pkg, has_secret)
    return findings


def _audit_sbom_json(data: dict[str, Any], raw: str, file_path: str) -> list[Finding]:
    findings: list[Finding] = []
    bom_format = str(data.get("bomFormat", "")).strip()
    spdx_ver = str(data.get("spdxVersion", "")).strip()
    is_cdx = bom_format.lower() == "cyclonedx" or "components" in data
    is_spdx = bool(spdx_ver) or "packages" in data

    # SBOM-009: Metadata compliance
    if is_cdx:
        spec_ver = str(data.get("specVersion", ""))
        serial = str(data.get("serialNumber", ""))
        meta = data.get("metadata", {}) if isinstance(data.get("metadata"), dict) else {}
        if not spec_ver or spec_ver < "1.5" or not serial or not meta.get("component"):
            findings.append(
                _make_finding(
                    "SBOM-009",
                    file_path,
                    _find_line(raw, "specVersion"),
                    f"CycloneDX SBOM metadata incomplete or below specVersion 1.5 (specVersion='{spec_ver}', serialNumber present={bool(serial)}).",
                    f"specVersion={spec_ver}",
                )
            )
    elif is_spdx:
        if not spdx_ver or "2.3" not in spdx_ver and "3." not in spdx_ver or not data.get("documentNamespace"):
            findings.append(
                _make_finding(
                    "SBOM-009",
                    file_path,
                    _find_line(raw, "spdxVersion"),
                    f"SPDX SBOM metadata incomplete or below SPDX-2.3 (spdxVersion='{spdx_ver}').",
                    f"spdxVersion={spdx_ver}",
                )
            )

    # SBOM-010 & SBOM-013: Components purl, SHA-256 hash, licenses
    components = data.get("components", []) if isinstance(data.get("components"), list) else []
    packages = data.get("packages", []) if isinstance(data.get("packages"), list) else []
    items = components if components else packages

    missing_purl_or_hash: list[str] = []
    bad_licenses: list[str] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name", "unnamed"))
        if components:
            purl = str(item.get("purl", ""))
            hashes = item.get("hashes", [])
            has_strong_hash = isinstance(hashes, list) and any(
                isinstance(h, dict) and str(h.get("alg", "")).upper() in {"SHA-256", "SHA-512"} and len(str(h.get("content", ""))) >= 32
                for h in hashes
            )
            if not purl.startswith("pkg:") or not has_strong_hash:
                missing_purl_or_hash.append(name)

            lics = item.get("licenses", [])
            if not isinstance(lics, list) or not lics:
                bad_licenses.append(f"{name}:MISSING")
            else:
                for lic_entry in lics:
                    lic_obj = lic_entry.get("license", {}) if isinstance(lic_entry, dict) else {}
                    lic_id = str(lic_obj.get("id", lic_entry.get("expression", "") if isinstance(lic_entry, dict) else "")).upper()
                    if lic_id in PROHIBITED_LICENSES:
                        bad_licenses.append(f"{name}:{lic_id or 'UNKNOWN'}")
        else:
            ext_refs = item.get("externalRefs", [])
            has_purl = isinstance(ext_refs, list) and any(
                isinstance(r, dict) and r.get("referenceType") == "purl" and str(r.get("referenceLocator", "")).startswith("pkg:")
                for r in ext_refs
            )
            checksums = item.get("checksums", [])
            has_sha = isinstance(checksums, list) and any(
                isinstance(c, dict) and str(c.get("algorithm", "")).upper() in {"SHA256", "SHA512"}
                for c in checksums
            )
            if not has_purl or not has_sha:
                missing_purl_or_hash.append(name)
            concluded = str(item.get("licenseConcluded", "")).upper()
            if concluded in PROHIBITED_LICENSES:
                bad_licenses.append(f"{name}:{concluded or 'MISSING'}")

    if missing_purl_or_hash:
        findings.append(
            _make_finding(
                "SBOM-010",
                file_path,
                _find_line(raw, missing_purl_or_hash[0]),
                f"SBOM components missing canonical purl or SHA-256/SHA-512 hash: {', '.join(missing_purl_or_hash[:5])}.",
                ",".join(missing_purl_or_hash[:5]),
            )
        )
    if bad_licenses:
        findings.append(
            _make_finding(
                "SBOM-013",
                file_path,
                _find_line(raw, bad_licenses[0].split(":")[0]),
                f"Prohibited copyleft or unknown licenses detected in SBOM: {', '.join(bad_licenses[:5])}.",
                ",".join(bad_licenses[:5]),
            )
        )

    # SBOM-011 & SBOM-012: Vulnerabilities & OpenVEX statements
    vex_statements = data.get("statements", []) if isinstance(data.get("statements"), list) else []
    vex_map: dict[str, dict[str, Any]] = {}
    for stmt in vex_statements:
        if not isinstance(stmt, dict):
            continue
        vuln_ref = stmt.get("vulnerability", {})
        vid = str(vuln_ref.get("name", vuln_ref) if isinstance(vuln_ref, dict) else vuln_ref)
        status = str(stmt.get("status", "")).lower()
        justification = str(stmt.get("justification", "")).lower()
        impact = str(stmt.get("impact_statement", "")).strip()
        if status == "not_affected":
            if justification not in VALID_VEX_JUSTIFICATIONS or not impact:
                findings.append(
                    _make_finding(
                        "SBOM-012",
                        file_path,
                        _find_line(raw, vid or "not_affected"),
                        f"OpenVEX not_affected statement for '{vid or 'unknown'}' lacks valid justification or impact_statement.",
                        f"vuln={vid}, justification={justification}",
                    )
                )
            else:
                vex_map[vid] = stmt

    vulns = data.get("vulnerabilities", []) if isinstance(data.get("vulnerabilities"), list) else []
    for v in vulns:
        if not isinstance(v, dict):
            continue
        cve_id = str(v.get("id", "UNKNOWN-CVE"))
        sev = str(v.get("severity", "")).upper()
        kev = bool(v.get("kev", False) or v.get("knownExploited", False))
        if not sev and isinstance(v.get("ratings"), list):
            for r in v["ratings"]:
                if isinstance(r, dict) and str(r.get("severity", "")).upper() == "CRITICAL":
                    sev = "CRITICAL"
        if sev == "CRITICAL" or kev:
            analysis = v.get("analysis", {}) if isinstance(v.get("analysis"), dict) else {}
            state = str(analysis.get("state", "")).lower()
            just = str(analysis.get("justification", "")).lower()
            valid_vex = cve_id in vex_map or (state == "not_affected" and just in VALID_VEX_JUSTIFICATIONS)
            if not valid_vex:
                findings.append(
                    _make_finding(
                        "SBOM-011",
                        file_path,
                        _find_line(raw, cve_id),
                        f"Unmitigated {'KEV/' if kev else ''}CRITICAL vulnerability '{cve_id}' lacks a valid OpenVEX not_affected justification.",
                        f"{cve_id} severity={sev} kev={kev}",
                    )
                )

    # SBOM-020: SBOM freshness & diffing gate
    timestamp_str = ""
    if isinstance(data.get("metadata"), dict):
        timestamp_str = str(data["metadata"].get("timestamp", ""))
    elif isinstance(data.get("creationInfo"), dict):
        timestamp_str = str(data["creationInfo"].get("created", ""))
    elif data.get("timestamp"):
        timestamp_str = str(data.get("timestamp"))

    if timestamp_str:
        try:
            dt = datetime.fromisoformat(timestamp_str.replace("Z", "+00:00"))
            age_days = (datetime.now(timezone.utc) - dt).days
            if age_days > 30:
                findings.append(
                    _make_finding(
                        "SBOM-020",
                        file_path,
                        _find_line(raw, timestamp_str),
                        f"SBOM attestation timestamp '{timestamp_str}' is stale ({age_days} days > 30-day freshness threshold).",
                        f"age_days={age_days}",
                    )
                )
        except ValueError:
            pass

    if "sbomDiffGateEnabled" in data and data.get("sbomDiffGateEnabled") is False:
        findings.append(
            _make_finding(
                "SBOM-020",
                file_path,
                _find_line(raw, "sbomDiffGateEnabled"),
                "SBOM diffing drift gate is explicitly disabled (sbomDiffGateEnabled: false).",
                "sbomDiffGateEnabled=false",
            )
        )

    return findings


def _audit_attestation_and_policy_json(data: dict[str, Any], raw: str, file_path: str) -> list[Finding]:
    findings: list[Finding] = []

    # Check image reference fields
    images: list[str] = []
    for k in ("image", "baseImage", "runtimeImage"):
        if isinstance(data.get(k), str):
            images.append(data[k])
    if isinstance(data.get("images"), list):
        images.extend(str(x) for x in data["images"] if isinstance(x, str))

    for img in images:
        if _is_unpinned_image(img):
            findings.append(
                _make_finding(
                    "SBOM-001",
                    file_path,
                    _find_line(raw, img),
                    f"Policy/manifest references mutable image '{img}' without @sha256 digest.",
                    img,
                )
            )
        if _is_untrusted_registry(img):
            findings.append(
                _make_finding(
                    "SBOM-003",
                    file_path,
                    _find_line(raw, img),
                    f"Image '{img}' is pulled from a non-allowlisted registry.",
                    img,
                )
            )
        if _is_eol_image(img):
            findings.append(
                _make_finding(
                    "SBOM-019",
                    file_path,
                    _find_line(raw, img),
                    f"End-of-Life image '{img}' detected in deployment/policy descriptor.",
                    img,
                )
            )

    # SBOM-002: root user in OCI config or K8s-like JSON
    if data.get("runAsNonRoot") is False or str(data.get("user", "")).lower() in {"root", "0", "0:0"}:
        findings.append(
            _make_finding(
                "SBOM-002",
                file_path,
                _find_line(raw, "runAsNonRoot"),
                "OCI image or workload config permits execution as root (runAsNonRoot=false or user=0).",
                "runAsNonRoot=false",
            )
        )

    # SBOM-005: secrets in env/config
    for pat in SECRET_PATTERNS:
        m = pat.search(raw)
        if m:
            findings.append(
                _make_finding(
                    "SBOM-005",
                    file_path,
                    _find_line(raw, m.group(0)),
                    "Hardcoded secret or private credential detected inside OCI/SBOM configuration.",
                    m.group(0)[:60],
                )
            )
            break

    # SBOM-007: Cosign / Signature verification
    sig = data.get("signature") if isinstance(data.get("signature"), dict) else None
    cosign = data.get("cosign") if isinstance(data.get("cosign"), dict) else None
    if sig is not None:
        if not sig.get("verified") or not sig.get("rekorLogId"):
            findings.append(
                _make_finding(
                    "SBOM-007",
                    file_path,
                    _find_line(raw, "signature"),
                    "Container image lacks verified cryptographic signature or Rekor transparency log entry.",
                    json.dumps(sig)[:120],
                )
            )
    elif cosign is not None:
        if not cosign.get("keylessVerified") or not cosign.get("oidcIssuer"):
            findings.append(
                _make_finding(
                    "SBOM-007",
                    file_path,
                    _find_line(raw, "cosign"),
                    "Sigstore Cosign keyless OIDC verification is disabled or missing oidcIssuer pinning.",
                    json.dumps(cosign)[:120],
                )
            )
    elif data.get("verifySignatures") is False or data.get("signed") is False:
        findings.append(
            _make_finding(
                "SBOM-007",
                file_path,
                _find_line(raw, "verifySignatures"),
                "Container image cryptographic signature verification is explicitly disabled.",
                "verifySignatures=false",
            )
        )

    # SBOM-008: SLSA v1.0 Provenance
    if "predicateType" in data or "provenance" in data or "slsaProvenance" in data:
        prov = data.get("provenance") or data.get("slsaProvenance") or data
        if isinstance(prov, dict):
            ptype = str(prov.get("predicateType", ""))
            pred = prov.get("predicate", prov) if isinstance(prov.get("predicate"), dict) else prov
            build_def = pred.get("buildDefinition", {}) if isinstance(pred.get("buildDefinition"), dict) else {}
            run_det = pred.get("runDetails", {}) if isinstance(pred.get("runDetails"), dict) else {}
            builder_id = (run_det.get("builder", {}) if isinstance(run_det.get("builder"), dict) else {}).get("id", "")
            build_type = build_def.get("buildType", "")
            resolved_deps = build_def.get("resolvedDependencies", [])
            if "slsa.dev/provenance/v1" not in ptype or not builder_id or not build_type or not resolved_deps:
                findings.append(
                    _make_finding(
                        "SBOM-008",
                        file_path,
                        _find_line(raw, "predicateType"),
                        "SLSA v1.0 provenance attestation is incomplete (requires slsa.dev/provenance/v1, builder.id, buildType, resolvedDependencies).",
                        f"predicateType={ptype}, builder={builder_id}",
                    )
                )

    # SBOM-017: OCI annotations
    if "annotations" in data and isinstance(data["annotations"], dict):
        ann = data["annotations"]
        if not ann.get("org.opencontainers.image.source") or not ann.get("org.opencontainers.image.revision"):
            findings.append(
                _make_finding(
                    "SBOM-017",
                    file_path,
                    _find_line(raw, "annotations"),
                    "OCI artifact annotations missing org.opencontainers.image.source or org.opencontainers.image.revision.",
                    ",".join(sorted(ann.keys()))[:120],
                )
            )

    # SBOM-018: Read-only root filesystem
    if data.get("readOnlyRootFilesystem") is False:
        findings.append(
            _make_finding(
                "SBOM-018",
                file_path,
                _find_line(raw, "readOnlyRootFilesystem"),
                "Container runtime permits writable root filesystem (readOnlyRootFilesystem: false).",
                "readOnlyRootFilesystem=false",
            )
        )

    # SBOM-015: SUID binaries detected in image scan
    if isinstance(data.get("suidBinaries"), list) and len(data["suidBinaries"]) > 0:
        findings.append(
            _make_finding(
                "SBOM-015",
                file_path,
                _find_line(raw, "suidBinaries"),
                f"SUID/SGID binaries present in final container filesystem: {', '.join(str(x) for x in data['suidBinaries'][:5])}.",
                ",".join(str(x) for x in data["suidBinaries"][:5]),
            )
        )

    # SBOM-016: Build tools detected in final runtime manifest
    if isinstance(data.get("installedPackages"), list):
        found_tools = [p for p in data["installedPackages"] if str(p).lower() in BUILD_TOOL_TOKENS]
        if found_tools:
            findings.append(
                _make_finding(
                    "SBOM-016",
                    file_path,
                    _find_line(raw, str(found_tools[0])),
                    f"Build/compiler tools shipped in final runtime container: {', '.join(found_tools)}.",
                    ",".join(found_tools),
                )
            )

    # SBOM-006: Distroless check in OCI metadata
    if data.get("hasInteractiveShell") is True or data.get("hasPackageManager") is True:
        findings.append(
            _make_finding(
                "SBOM-006",
                file_path,
                _find_line(raw, "hasInteractiveShell"),
                "Final production image retains interactive shell or package manager instead of minimal Distroless/Chainguard base.",
                "hasInteractiveShell/hasPackageManager=true",
            )
        )

    return findings


def audit_k8s_yaml_text(content: str, file_path: str) -> list[Finding]:
    findings: list[Finding] = []
    lines = content.splitlines()
    for idx, raw in enumerate(lines, start=1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        m_img = re.match(r"^-?\s*image:\s*['\"]?([^\s'\"]+)['\"]?", s)
        if m_img:
            img = m_img.group(1)
            if _is_unpinned_image(img):
                findings.append(
                    _make_finding("SBOM-001", file_path, idx, f"Kubernetes manifest image '{img}' lacks @sha256 digest pin.", s)
                )
            if _is_untrusted_registry(img):
                findings.append(
                    _make_finding("SBOM-003", file_path, idx, f"Kubernetes image '{img}' pulled from untrusted registry.", s)
                )
            if _is_eol_image(img):
                findings.append(
                    _make_finding("SBOM-019", file_path, idx, f"Kubernetes image '{img}' uses an End-of-Life distribution.", s)
                )
        if re.match(r"^runAsNonRoot:\s*false\b", s, re.IGNORECASE) or re.match(r"^runAsUser:\s*0\b", s):
            findings.append(
                _make_finding("SBOM-002", file_path, idx, "Kubernetes securityContext permits root execution.", s)
            )
        if re.match(r"^readOnlyRootFilesystem:\s*false\b", s, re.IGNORECASE):
            findings.append(
                _make_finding("SBOM-018", file_path, idx, "Kubernetes securityContext sets readOnlyRootFilesystem: false.", s)
            )
        if re.match(r"^verifySignatures:\s*false\b", s, re.IGNORECASE):
            findings.append(
                _make_finding("SBOM-007", file_path, idx, "Admission policy disables image signature verification.", s)
            )
        for pat in SECRET_PATTERNS:
            if pat.search(s):
                findings.append(
                    _make_finding("SBOM-005", file_path, idx, "Hardcoded secret detected in container manifest.", s)
                )
                break
    return findings


def audit_file(path: Path) -> list[Finding]:
    raw = path.read_text(encoding="utf-8", errors="replace")
    fpath = str(path)
    name_low = path.name.lower()
    suffix = path.suffix.lower()

    if name_low.startswith("dockerfile") or suffix == ".dockerfile":
        return audit_dockerfile(raw, fpath)

    if suffix == ".json":
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            return []
        if isinstance(data, dict):
            res: list[Finding] = []
            if any(k in data for k in ("bomFormat", "spdxVersion", "components", "packages", "vulnerabilities", "statements", "sbomDiffGateEnabled")):
                res.extend(_audit_sbom_json(data, raw, fpath))
            res.extend(_audit_attestation_and_policy_json(data, raw, fpath))
            return res
        return []

    if suffix in {".yaml", ".yml"}:
        return audit_k8s_yaml_text(raw, fpath)

    return []


def audit_path(target: Path) -> list[Finding]:
    findings: list[Finding] = []
    if target.is_file():
        findings.extend(audit_file(target))
    elif target.is_dir():
        for p in sorted(target.rglob("*")):
            if p.is_file() and (
                p.name.lower().startswith("dockerfile")
                or p.suffix.lower() in {".dockerfile", ".json", ".yaml", ".yml"}
            ):
                findings.extend(audit_file(p))
    findings.sort(key=lambda f: (-SEVERITY_RANK.get(f.severity, 0), f.rule_id, f.file_path, f.line))
    return findings


def build_report(findings: list[Finding], target: str, fail_on: str) -> dict[str, Any]:
    by_sev = {sev: 0 for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}
    for f in findings:
        by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
    threshold = SEVERITY_RANK.get(fail_on, 99) if fail_on != "NONE" else 99
    passed = not any(SEVERITY_RANK.get(f.severity, 0) >= threshold for f in findings)
    core = {
        "tool": {"id": TOOL_ID, "sku": SKU_ID, "product": PRODUCT_NAME, "pillar": PILLAR, "version": VERSION},
        "target": target,
        "fail_on": fail_on,
        "gate_passed": passed,
        "summary": {"total_findings": len(findings), "by_severity": by_sev},
        "findings": [f.to_dict() for f in findings],
    }
    core["sha256"] = hashlib.sha256(json.dumps(core, sort_keys=True).encode("utf-8")).hexdigest()
    return core


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=f"{PRODUCT_NAME} ({SKU_ID} / {TOOL_ID}) — {PILLAR}")
    parser.add_argument("target", help="Dockerfile, SBOM/OpenVEX/SLSA JSON, K8s YAML, or directory")
    parser.add_argument("--fail-on", default="HIGH", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"])
    parser.add_argument("--format", default="text", choices=["text", "json"])
    args = parser.parse_args(argv)

    p = Path(args.target)
    if not p.exists():
        print(f"[ERROR] Target path does not exist: {p}", file=sys.stderr)
        return 2

    findings = audit_path(p)
    report = build_report(findings, str(p), args.fail_on)
    if args.format == "json":
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        status = "PASS" if report["gate_passed"] else "FAIL"
        print(f"=== {PRODUCT_NAME} ({SKU_ID} / {TOOL_ID}) | Status: {status} | Findings: {len(findings)} ===")
        for f in findings:
            print(f"  [{f.severity:8s}] {f.rule_id} {f.file_path}:{f.line} — {f.title}")
        print(f"SHA-256: {report['sha256']}")
    return 0 if report["gate_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
