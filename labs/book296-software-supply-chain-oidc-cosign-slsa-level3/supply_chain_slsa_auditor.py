#!/usr/bin/env python3
"""
Book296 Companion Lab -- Module 1: Software Supply-Chain Security Static Auditor (SLS001-SLS018) & OASIS SARIF 2.1.0.
Zero third-party dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any

SEVERITY_PENALTY = {"CRITICAL": 18, "HIGH": 10, "MEDIUM": 5, "LOW": 2}
SARIF_LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}

RULES_META: dict[str, dict[str, str]] = {
    "SLS001": {"severity": "CRITICAL", "title": "Long-Lived Static Cloud/Registry Credential in CI Manifest", "remediation": "Eliminate static AWS_SECRET_ACCESS_KEY/DOCKER_PASSWORD/NPM_TOKEN/PRIVATE KEY and migrate to short-lived OIDC workload federation."},
    "SLS002": {"severity": "CRITICAL", "title": "Mutable GitHub Actions Tag Reference Instead of 40-Char SHA Pin", "remediation": "Pin every uses: owner/action@<40-hex-sha> to prevent tag-repointing supply-chain compromises."},
    "SLS003": {"severity": "CRITICAL", "title": "Overly Broad or Missing Least-Privilege Workflow Permissions", "remediation": "Declare top-level permissions: contents: read and never use write-all."},
    "SLS004": {"severity": "HIGH", "title": "Improperly Scoped OIDC id-token: write Permission", "remediation": "Grant id-token: write only inside the isolated signing/publish job (oidc_id_token_job_scoped: true), not globally."},
    "SLS005": {"severity": "CRITICAL", "title": "Overly Permissive OIDC Trust Subject Wildcard or Missing Audience", "remediation": "Restrict OIDC sub to exact repo/ref/environment and bind job_workflow_ref and aud explicitly."},
    "SLS006": {"severity": "CRITICAL", "title": "Unpinned Mutable Container Base Image or Artifact Tag", "remediation": "Pin container images and deployed artifacts by immutable @sha256:<64-hex> digest rather than :latest or floating tags."},
    "SLS007": {"severity": "CRITICAL", "title": "Missing Cosign Keyless Signing (Fulcio + Rekor)", "remediation": "Enable keyless cosign sign backed by Fulcio OIDC certificates and Rekor transparency log recording."},
    "SLS008": {"severity": "CRITICAL", "title": "Missing Cosign Identity & OIDC Issuer Verification Policy", "remediation": "Verify artifacts with both --certificate-identity-regexp and --certificate-oidc-issuer before promotion or deploy."},
    "SLS009": {"severity": "HIGH", "title": "Missing SLSA v1.0 Provenance Attestation (in-toto DSSE)", "remediation": "Generate and attach non-falsifiable https://slsa.dev/provenance/v1 DSSE attestations from a trusted builder."},
    "SLS010": {"severity": "HIGH", "title": "Non-Ephemeral or Persistent Mutable Build Runner Detected", "remediation": "Use ephemeral isolated hosted runners (ephemeral_runner: true) to meet SLSA Build Level 3 isolation."},
    "SLS011": {"severity": "HIGH", "title": "Non-Hermetic Build Without Network Isolation Control", "remediation": "Enforce hermetic_build: true and build-step egress allowlists to block covert dependency tampering."},
    "SLS012": {"severity": "HIGH", "title": "Missing Signed CycloneDX or SPDX SBOM Attestation", "remediation": "Generate CycloneDX 1.5+ or SPDX 2.3 SBOM at build time and attach as a Cosign-signed predicate."},
    "SLS013": {"severity": "HIGH", "title": "Missing Lockfile Integrity Enforcement (--frozen-lockfile / --require-hashes)", "remediation": "Require cryptographic lockfile verification during builds to stop dependency confusion and transitive hijacking."},
    "SLS014": {"severity": "CRITICAL", "title": "Unsafe pull_request_target Checkout of Untrusted PR Head", "remediation": "Never checkout github.event.pull_request.head.sha/ref inside pull_request_target with privileged tokens."},
    "SLS015": {"severity": "CRITICAL", "title": "Shell Script Injection via Untrusted github.event Expression", "remediation": "Pass untrusted event fields through env: variables instead of interpolating ${{ github.event.* }} directly inside run:."},
    "SLS016": {"severity": "HIGH", "title": "Missing Critical CVE / CISA KEV Release Gate", "remediation": "Enforce block_critical_cve: true and block_cisa_kev: true in CI/CD promotion gates."},
    "SLS017": {"severity": "MEDIUM", "title": "Missing VEX Justification Policy or Excessive Waiver Expiry (>30d)", "remediation": "Require OpenVEX justifications and cap temporary vulnerability waivers to <= 30 days."},
    "SLS018": {"severity": "HIGH", "title": "Admission Controller Not Enforcing Signed Digest Policy", "remediation": "Configure Kyverno or Sigstore Policy Controller in enforce mode (not audit-only) on production clusters."},
}

STATIC_SECRET_RX = [
    re.compile(r"(?:AWS_SECRET_ACCESS_KEY|DOCKER_PASSWORD|NPM_TOKEN|COSIGN_PASSWORD)\s*[:=]\s*[\"']?[A-Za-z0-9/+=_\-]{12,}", re.I),
    re.compile(r"\b(?:ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|BEGIN\s+(?:RSA|EC|OPENSSH)\s+PRIVATE\s+KEY)\b"),
]
USES_RX = re.compile(r"(?m)^\s*-?\s*uses:\s*([A-Za-z0-9_.\-/]+)@([^\s#]+)")
SHA40_RX = re.compile(r"^[0-9a-f]{40}$")
SHA256_REF_RX = re.compile(r"@sha256:[0-9a-f]{64}\b")
UNTRUSTED_EXPR_RX = re.compile(
    r"\$\{\{\s*github\.event\.(?:issue\.title|issue\.body|pull_request\.title|pull_request\.body|comment\.body|head_commit\.message|pull_request\.head\.ref)\s*\}\}"
)


@dataclass
class AuditFinding:
    rule_id: str
    severity: str
    title: str
    message: str
    file_path: str
    line: int
    remediation: str


def _find_line(lines: list[str], pattern: str) -> int:
    rx = re.compile(pattern, re.I)
    for idx, ln in enumerate(lines, 1):
        if rx.search(ln):
            return idx
    return 1


def _extract_num(text: str, key: str) -> float | None:
    m = re.search(rf"(?m)^\s*{re.escape(key)}\s*[:=]\s*([0-9]+(?:\.[0-9]+)?)", text)
    return float(m.group(1)) if m else None


def _extract_bool(text: str, key: str) -> bool | None:
    m = re.search(rf"(?m)^\s*{re.escape(key)}\s*[:=]\s*(true|false)\b", text, re.I)
    if not m:
        return None
    return m.group(1).lower() == "true"


def _add(findings: list[AuditFinding], rule_id: str, msg: str, fp: str, line: int) -> None:
    meta = RULES_META[rule_id]
    findings.append(
        AuditFinding(
            rule_id=rule_id,
            severity=meta["severity"],
            title=meta["title"],
            message=msg,
            file_path=fp,
            line=max(1, line),
            remediation=meta["remediation"],
        )
    )


def audit_supply_chain_manifest(text: str, file_path: str = ".github/workflows/release-slsa3.yml") -> list[AuditFinding]:
    """Run all 18 deterministic SLS001-SLS018 supply-chain security audit rules."""
    findings: list[AuditFinding] = []
    lines = text.splitlines()
    low = text.lower()

    # SLS001: Long-lived static credentials
    for idx, ln in enumerate(lines, 1):
        if "${{" in ln or "${env:" in ln:
            continue
        if any(rx.search(ln) for rx in STATIC_SECRET_RX):
            _add(findings, "SLS001", f"Long-lived static secret or private key detected on line {idx}.", file_path, idx)
            break

    # SLS002: Mutable GitHub Actions tag pins
    uses_matches = list(USES_RX.finditer(text))
    if not uses_matches:
        _add(findings, "SLS002", "No SHA-pinned GitHub Actions uses: directives found.", file_path, 1)
    else:
        for m in uses_matches:
            ref = m.group(2).strip()
            if not SHA40_RX.match(ref):
                ln_no = text[: m.start()].count("\n") + 1
                _add(findings, "SLS002", f"Action {m.group(1)}@{ref} is not pinned to a 40-char commit SHA.", file_path, ln_no)
                break

    # SLS003: Least-privilege workflow permissions
    if "write-all" in low or not re.search(r"top_level_permissions\s*[:=]\s*contents:read|permissions:\s*\n\s+contents:\s*read", low):
        _add(findings, "SLS003", "Missing top-level permissions: contents: read or write-all granted.", file_path, _find_line(lines, r"permissions|write-all"))

    # SLS004: OIDC id-token: write scoped to signing job only
    if _extract_bool(text, "oidc_id_token_job_scoped") is not True or _extract_bool(text, "oidc_id_token_global") is True:
        _add(findings, "SLS004", "OIDC id-token: write must be scoped to signing/publish job only, never global.", file_path, _find_line(lines, r"oidc_id_token|id-token"))

    # SLS005: OIDC trust subject & audience scoping
    m_sub = re.search(r"(?m)^\s*oidc_trust_sub\s*[:=]\s*[\"']?([^\n\"']+)[\"']?", text)
    m_aud = re.search(r"(?m)^\s*oidc_trust_aud\s*[:=]\s*[\"']?([^\n\"']+)[\"']?", text)
    if not m_sub or "*" in m_sub.group(1) or not m_aud or not m_aud.group(1).strip():
        _add(findings, "SLS005", "OIDC trust sub contains wildcard or missing strict oidc_trust_aud binding.", file_path, _find_line(lines, r"oidc_trust"))

    # SLS006: Container image pinned by @sha256 digest
    m_img = re.search(r"(?m)^\s*container_image\s*[:=]\s*[\"']?([^\n\"']+)[\"']?", text)
    if not m_img or not SHA256_REF_RX.search(m_img.group(1)) or ":latest" in m_img.group(1).lower():
        _add(findings, "SLS006", "Container image is missing immutable @sha256:<64-hex> digest pin or uses :latest.", file_path, _find_line(lines, r"container_image|:latest"))

    # SLS007: Cosign keyless signing (Fulcio + Rekor)
    if _extract_bool(text, "cosign_keyless_sign") is not True or _extract_bool(text, "rekor_transparency_log") is not True:
        _add(findings, "SLS007", "Cosign keyless signing or Rekor transparency log recording is disabled/missing.", file_path, _find_line(lines, r"cosign|rekor"))

    # SLS008: Cosign verification identity + issuer policy
    if not (
        re.search(r"certificate_identity_regexp\s*[:=]\s*\S+", low)
        and re.search(r"certificate_oidc_issuer\s*[:=]\s*https://\S+", low)
    ):
        _add(findings, "SLS008", "Cosign verify policy missing certificate_identity_regexp or certificate_oidc_issuer.", file_path, _find_line(lines, r"certificate_identity|certificate_oidc"))

    # SLS009: SLSA v1.0 Provenance attestation
    if "https://slsa.dev/provenance/v1" not in low or _extract_bool(text, "dsse_envelope") is not True:
        _add(findings, "SLS009", "SLSA v1.0 provenance predicate (https://slsa.dev/provenance/v1) or DSSE envelope missing.", file_path, _find_line(lines, r"slsa|provenance|dsse"))

    # SLS010: Ephemeral isolated runner (SLSA Level 3)
    if _extract_bool(text, "ephemeral_runner") is not True or "self-hosted" in low:
        _add(findings, "SLS010", "Persistent or self-hosted mutable runner violates SLSA Level 3 ephemeral builder isolation.", file_path, _find_line(lines, r"ephemeral_runner|self-hosted"))

    # SLS011: Hermetic build & network isolation
    if _extract_bool(text, "hermetic_build") is not True or _extract_bool(text, "build_network_isolated") is not True:
        _add(findings, "SLS011", "Build lacks hermetic_build: true or build_network_isolated: true control.", file_path, _find_line(lines, r"hermetic_build|network_isolated"))

    # SLS012: Signed CycloneDX/SPDX SBOM attestation
    if not (re.search(r"sbom_format\s*[:=]\s*[\"']?(cyclonedx|spdx)[\"']?", low) and _extract_bool(text, "sbom_signed_attestation") is True):
        _add(findings, "SLS012", "Missing signed CycloneDX/SPDX SBOM attestation.", file_path, _find_line(lines, r"sbom"))

    # SLS013: Lockfile cryptographic integrity check
    if _extract_bool(text, "lockfile_integrity_verified") is not True:
        _add(findings, "SLS013", "Lockfile hash/frozen integrity verification is missing or disabled.", file_path, _find_line(lines, r"lockfile"))

    # SLS014: Unsafe pull_request_target checkout of PR head
    if "pull_request_target" in low and ("pull_request.head" in low or "head.sha" in low):
        _add(findings, "SLS014", "Unsafe pull_request_target checkout of untrusted PR head detected.", file_path, _find_line(lines, r"pull_request_target|head\.sha"))

    # SLS015: Expression injection in run block
    if UNTRUSTED_EXPR_RX.search(text):
        _add(findings, "SLS015", "Untrusted ${{ github.event.* }} expression interpolated directly inside workflow.", file_path, _find_line(lines, r"github\.event\."))

    # SLS016: Critical CVE & CISA KEV admission gate
    if _extract_bool(text, "block_critical_cve") is not True or _extract_bool(text, "block_cisa_kev") is not True:
        _add(findings, "SLS016", "Critical CVE or CISA KEV blocking gate is disabled/missing.", file_path, _find_line(lines, r"block_critical_cve|block_cisa_kev"))

    # SLS017: OpenVEX & time-bound waiver expiry <= 30 days
    waiver_days = _extract_num(text, "waiver_max_days")
    if _extract_bool(text, "vex_justification_required") is not True or waiver_days is None or not (1 <= waiver_days <= 30):
        _add(findings, "SLS017", "OpenVEX justification missing or waiver_max_days outside [1, 30].", file_path, _find_line(lines, r"vex|waiver_max_days"))

    # SLS018: Kubernetes admission controller in enforce mode
    if not re.search(r"(?m)^\s*admission_policy_mode\s*[:=]\s*[\"']?enforce[\"']?", low):
        _add(findings, "SLS018", "Cluster admission controller missing or set to audit-only instead of enforce.", file_path, _find_line(lines, r"admission_policy_mode"))

    return findings


def compute_readiness_score(findings: list[AuditFinding]) -> dict[str, Any]:
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    penalty = 0
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
        penalty += SEVERITY_PENALTY.get(f.severity, 2)
    score = max(0, 100 - penalty)
    if score >= 95 and counts["CRITICAL"] == 0:
        grade = "A"
    elif score >= 85 and counts["CRITICAL"] == 0:
        grade = "B"
    elif score >= 70:
        grade = "C"
    elif score >= 50:
        grade = "D"
    else:
        grade = "F"
    release_blocked = counts["CRITICAL"] > 0 or counts["HIGH"] > 0 or score < 85
    return {
        "score": score,
        "grade": grade,
        "total_findings": len(findings),
        "severity_counts": counts,
        "release_blocked": release_blocked,
    }


def export_sarif_210(findings: list[AuditFinding], target_uri: str = ".github/workflows/release-slsa3.yml") -> dict[str, Any]:
    rules = [
        {
            "id": rid,
            "name": meta["title"],
            "shortDescription": {"text": meta["title"]},
            "help": {"text": meta["remediation"]},
            "defaultConfiguration": {"level": SARIF_LEVEL[meta["severity"]]},
        }
        for rid, meta in sorted(RULES_META.items())
    ]
    results = [
        {
            "ruleId": f.rule_id,
            "level": SARIF_LEVEL[f.severity],
            "message": {"text": f.message},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.file_path or target_uri},
                        "region": {"startLine": f.line},
                    }
                }
            ],
            "properties": {"severity": f.severity, "remediation": f.remediation},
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
                        "name": "laabe-supply-chain-slsa3-auditor",
                        "version": "2.19.0",
                        "informationUri": "https://laabe-studio.pages.dev/",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }


def hardened_reference_manifest() -> str:
    return """# Hardened 2027 SLSA Level 3 Keyless OIDC + Cosign Pipeline (SLS001-SLS018 PASS)
top_level_permissions: contents:read
oidc_id_token_global: false
oidc_id_token_job_scoped: true
oidc_trust_sub: repo:laabe-studio/payments-api:ref:refs/tags/v2.19.0
oidc_trust_aud: sigstore
uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
uses: sigstore/cosign-installer@3454372f431854a21c3e2f5650c746f598945790
container_image: ghcr.io/laabe-studio/payments-api@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
cosign_keyless_sign: true
rekor_transparency_log: true
certificate_identity_regexp: ^https://github\\.com/laabe-studio/payments-api/\\.github/workflows/release\\.yml@refs/tags/v[0-9]+\\.[0-9]+\\.[0-9]+$
certificate_oidc_issuer: https://token.actions.githubusercontent.com
provenance_predicate_type: https://slsa.dev/provenance/v1
dsse_envelope: true
ephemeral_runner: true
hermetic_build: true
build_network_isolated: true
sbom_format: cyclonedx
sbom_signed_attestation: true
lockfile_integrity_verified: true
block_critical_cve: true
block_cisa_kev: true
vex_justification_required: true
waiver_max_days: 14
admission_policy_mode: enforce
"""


def main() -> None:
    parser = argparse.ArgumentParser(description="Book296 Supply-Chain OIDC/Cosign/SLSA Level 3 Static Auditor (SLS001-SLS018)")
    parser.add_argument("--config", help="Path to workflow/supply-chain manifest")
    parser.add_argument("--demo-hardened", action="store_true", help="Run against built-in hardened reference manifest")
    parser.add_argument("--format", choices=["summary", "json", "sarif"], default="summary")
    args = parser.parse_args()

    if args.demo_hardened or not args.config:
        cfg = hardened_reference_manifest()
        fp = "reference/release-slsa3.yml"
    else:
        fp = args.config
        cfg = Path(fp).read_text(encoding="utf-8")

    findings = audit_supply_chain_manifest(cfg, fp)
    scorecard = compute_readiness_score(findings)
    if args.format == "sarif":
        print(json.dumps(export_sarif_210(findings, fp), indent=2))
    elif args.format == "json":
        print(json.dumps({"scorecard": scorecard, "findings": [asdict(f) for f in findings]}, indent=2))
    else:
        print(f"SLSA3 Audit: score={scorecard['score']} grade={scorecard['grade']} findings={scorecard['total_findings']} blocked={scorecard['release_blocked']}")
    sys.exit(1 if scorecard["release_blocked"] else 0)


if __name__ == "__main__":
    main()
