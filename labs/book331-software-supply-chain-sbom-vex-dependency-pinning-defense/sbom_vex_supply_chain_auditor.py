#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Lab #118 (Book 331) -- Software Supply Chain SBOM, VEX & Dependency Pinning Defense Auditor
Zero-dependency Python 3.11+ stdlib implementation with 18 deterministic rules (SSC001-SSC018)
and native OASIS SARIF 2.1.0 export.
"""
from __future__ import annotations

import argparse
import json
import math
import re
import sys
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

TOOL_NAME = "LaabeSupplyChainSbomVexAuditor"
TOOL_VERSION = "2027.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

RULES: Dict[str, Dict[str, str]] = {
    "SSC001": {
        "name": "MissingOrInvalidSbomFormatVersion",
        "severity": "error",
        "cwe": "CWE-1357",
        "summary": "SBOM document is missing, empty, or uses an unsupported specification version (requires CycloneDX >= 1.5 or SPDX >= 2.3).",
        "remediation": "Generate CycloneDX >= 1.5 or SPDX >= 2.3 SBOMs with non-empty components, document serial/namespace, and creation timestamp.",
    },
    "SSC002": {
        "name": "UnpinnedMutableDependencyRange",
        "severity": "error",
        "cwe": "CWE-1104",
        "summary": "Dependency uses floating version range (^, ~, *, >=, latest, or mutable branch) instead of exact version pinning.",
        "remediation": "Pin every direct and transitive dependency to an exact immutable version backed by a committed lockfile.",
    },
    "SSC003": {
        "name": "MissingOrWeakComponentDigest",
        "severity": "error",
        "cwe": "CWE-354",
        "summary": "SBOM component lacks SHA-256/SHA-512 cryptographic digest or relies solely on deprecated MD5/SHA-1 hashes.",
        "remediation": "Record verified SHA-256 or SHA-512 digests for 100% of SBOM components and reject weak digest algorithms.",
    },
    "SSC004": {
        "name": "UnpinnedContainerImageMutableTag",
        "severity": "error",
        "cwe": "CWE-829",
        "summary": "Container base or runtime image references a mutable tag (e.g. :latest) without an immutable @sha256:<64-hex> digest.",
        "remediation": "Pin all container image references by immutable SHA-256 manifest digest (image:tag@sha256:...).",
    },
    "SSC005": {
        "name": "GitHubActionsUnpinnedMutableRef",
        "severity": "error",
        "cwe": "CWE-829",
        "summary": "CI workflow action uses a mutable tag or branch (@v4, @main) instead of a full 40-character commit SHA.",
        "remediation": "Pin every third-party GitHub Action to a verified 40-hex commit SHA with version comment.",
    },
    "SSC006": {
        "name": "SlsaProvenanceMissingOrBelowLevel3",
        "severity": "error",
        "cwe": "CWE-345",
        "summary": "Artifact lacks signed SLSA v1.0 provenance attestation or fails to meet SLSA Build Level 3 hardened builder requirements.",
        "remediation": "Emit signed in-toto SLSA v1.0 provenance from an isolated, non-falsifiable Level 3 builder.",
    },
    "SSC007": {
        "name": "UnsignedArtifactOrMissingTransparencyLog",
        "severity": "error",
        "cwe": "CWE-347",
        "summary": "Release artifact lacks valid Sigstore/Cosign signature or transparency log (Rekor) inclusion proof.",
        "remediation": "Sign every release artifact with keyless OIDC/Fulcio or HSM-backed Cosign and verify Rekor inclusion.",
    },
    "SSC008": {
        "name": "UnremediatedHighOrCriticalCveWithoutVex",
        "severity": "error",
        "cwe": "CWE-1395",
        "summary": "High or Critical vulnerability (CVSS >= 7.0) remains open without a fix or valid OpenVEX/CSAF not_affected disposition.",
        "remediation": "Patch vulnerable components within SLA or attach an audited, justified VEX not_affected statement.",
    },
    "SSC009": {
        "name": "InvalidOrStaleVexNotAffectedStatement",
        "severity": "warning",
        "cwe": "CWE-755",
        "summary": "VEX not_affected statement omits a valid standard justification code or exceeds the 30-day freshness ceiling.",
        "remediation": "Provide a recognized OpenVEX/CycloneDX justification code and refresh VEX attestations every <= 30 days.",
    },
    "SSC010": {
        "name": "TyposquattingOrDependencyConfusionRisk",
        "severity": "error",
        "cwe": "CWE-427",
        "summary": "Package exhibits typosquatting similarity (edit distance <= 1) to popular packages or exposes unscoped internal names to public registries.",
        "remediation": "Enforce scoped private registries, namespace reservation, and automated typosquatting admission checks.",
    },
    "SSC011": {
        "name": "ForbiddenOrUnknownLicensePolicyViolation",
        "severity": "warning",
        "cwe": "CWE-1104",
        "summary": "Component carries a forbidden strong-copyleft, AGPL, or NOASSERTION/UNKNOWN SPDX license expression.",
        "remediation": "Enforce an explicit SPDX license allowlist and resolve every NOASSERTION license before release.",
    },
    "SSC012": {
        "name": "ExcessiveTransitiveDepthOrPhantomDependency",
        "severity": "warning",
        "cwe": "CWE-1357",
        "summary": "Dependency graph exceeds maximum depth ceiling (> 12) or contains undeclared phantom runtime packages.",
        "remediation": "Prune deep transitive trees (depth <= 12) and declare all runtime imports explicitly in manifests and SBOMs.",
    },
    "SSC013": {
        "name": "LockfileIntegrityOrUntrustedRegistryMismatch",
        "severity": "error",
        "cwe": "CWE-494",
        "summary": "Lockfile entry points to an untrusted package registry host or its cryptographic digest mismatches the SBOM record.",
        "remediation": "Restrict resolved package URLs to approved registries and enforce 100% lockfile-to-SBOM SHA-256 parity.",
    },
    "SSC014": {
        "name": "NonHermeticBuildOrUnsafeLifecycleScripts",
        "severity": "error",
        "cwe": "CWE-94",
        "summary": "CI build lacks hermetic network isolation, omits frozen-lockfile/require-hashes, or executes untrusted install scripts.",
        "remediation": "Enable --frozen-lockfile/--require-hashes, disable lifecycle postinstall scripts, and block egress during build.",
    },
    "SSC015": {
        "name": "EolRuntimeOrVulnerableBaseImageDetected",
        "severity": "error",
        "cwe": "CWE-1104",
        "summary": "Base image or language runtime is end-of-life (EOL) or carries unpatched OS-level CVEs exceeding SLA.",
        "remediation": "Migrate to minimal distroless/chainguard supported runtimes and rebuild base images weekly.",
    },
    "SSC016": {
        "name": "EmbeddedSecretOrTokenInBuildMetadata",
        "severity": "error",
        "cwe": "CWE-798",
        "summary": "Build environment, SBOM properties, or provenance parameters leak hardcoded credentials or high-entropy secrets.",
        "remediation": "Scrub build metadata, inject ephemeral OIDC credentials only, and block secret patterns in CI.",
    },
    "SSC017": {
        "name": "MissingReproducibleBuildBitwiseParity",
        "severity": "warning",
        "cwe": "CWE-345",
        "summary": "Production release lacks deterministic SOURCE_DATE_EPOCH or verified multi-builder bitwise digest parity.",
        "remediation": "Set SOURCE_DATE_EPOCH and verify identical SHA-256 outputs across at least two independent builders.",
    },
    "SSC018": {
        "name": "SupplyChainAuditLedgerIntegrityFailure",
        "severity": "error",
        "cwe": "CWE-354",
        "summary": "Tamper-evident HMAC-SHA256 supply-chain attestation ledger is disabled, empty, or fails chain verification.",
        "remediation": "Record all SBOM, VEX, and provenance gate decisions in a verified HMAC-SHA256 chained audit ledger.",
    },
}

VALID_VEX_JUSTIFICATIONS = {
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
}

APPROVED_LICENSES = {
    "MIT",
    "Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    "MPL-2.0",
    "PSF-2.0",
    "0BSD",
    "Unlicense",
    "Zlib",
}

FORBIDDEN_LICENSES = {
    "AGPL-3.0",
    "AGPL-3.0-only",
    "AGPL-3.0-or-later",
    "GPL-3.0-only",
    "GPL-2.0-only",
    "SSPL-1.0",
    "NOASSERTION",
    "UNKNOWN",
    "",
}

POPULAR_PACKAGES = [
    "requests",
    "urllib3",
    "cryptography",
    "pydantic",
    "fastapi",
    "numpy",
    "pandas",
    "lodash",
    "express",
    "axios",
    "react",
    "typescript",
    "webpack",
    "openssl",
    "boto3",
    "pyyaml",
    "jinja2",
    "werkzeug",
]

TRUSTED_REGISTRIES = {
    "pypi.org",
    "files.pythonhosted.org",
    "registry.npmjs.org",
    "proxy.golang.org",
    "crates.io",
    "repo1.maven.org",
    "ghcr.io",
    "gcr.io",
    "packages.corp.internal",
}

MUTABLE_VERSION_RE = re.compile(r"(^[\^~><=*]|latest|main|master|HEAD|\*|\s*\|\|\s*)", re.IGNORECASE)
SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
SHA512_HEX_RE = re.compile(r"^[0-9a-fA-F]{128}$")
CONTAINER_DIGEST_RE = re.compile(r"@sha256:[0-9a-fA-F]{64}$")
GH_ACTION_SHA_RE = re.compile(r"@[0-9a-fA-F]{40}$")
SECRET_PATTERNS = [
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    re.compile(r"sk_live_[A-Za-z0-9]{16,}"),
]


@dataclass
class Finding:
    rule_id: str
    severity: str
    cwe: str
    resource: str
    message: str
    remediation: str


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def levenshtein_distance(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i] + [0] * len(b)
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr[j] = min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost)
        prev = curr
    return prev[-1]


def detect_typosquat(name: str, popular: Optional[List[str]] = None) -> Optional[str]:
    clean = name.lower().strip()
    if "/" in clean:
        clean = clean.split("/")[-1]
    targets = popular if popular is not None else POPULAR_PACKAGES
    for target in targets:
        if clean == target:
            return None
        if abs(len(clean) - len(target)) <= 1 and levenshtein_distance(clean, target) == 1:
            return target
    return None


def scan_metadata_for_secrets(metadata: Dict[str, Any]) -> List[str]:
    hits: List[str] = []
    for k, v in metadata.items():
        sv = str(v)
        matched = False
        for pat in SECRET_PATTERNS:
            if pat.search(sv):
                hits.append(f"{k}:pattern")
                matched = True
                break
        if not matched and len(sv) >= 32 and "sha256" not in k.lower() and "digest" not in k.lower() and "hash" not in k.lower() and "commit" not in k.lower() and "url" not in k.lower():
            if shannon_entropy(sv) >= 4.5 and " " not in sv:
                hits.append(f"{k}:high_entropy")
    return hits


def _parse_iso_days_old(ts_str: str, now_iso: Optional[str] = None) -> Optional[float]:
    try:
        dt = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        if now_iso:
            now = datetime.fromisoformat(now_iso.replace("Z", "+00:00"))
            if now.tzinfo is None:
                now = now.replace(tzinfo=timezone.utc)
        else:
            now = datetime(2027, 1, 15, 0, 0, 0, tzinfo=timezone.utc)
        return (now - dt).total_seconds() / 86400.0
    except Exception:
        return None


def _add(findings: List[Finding], rule_id: str, resource: str, message: str) -> None:
    meta = RULES[rule_id]
    findings.append(
        Finding(
            rule_id=rule_id,
            severity=meta["severity"],
            cwe=meta["cwe"],
            resource=resource,
            message=message,
            remediation=meta["remediation"],
        )
    )


def _version_tuple(ver: str) -> Tuple[int, ...]:
    nums = re.findall(r"\d+", str(ver))
    return tuple(int(x) for x in nums) if nums else (0,)


def audit_supply_chain_bundle(bundle: Dict[str, Any]) -> Dict[str, Any]:
    findings: List[Finding] = []
    now_iso = bundle.get("evaluation_time", "2027-01-15T00:00:00Z")

    # SSC001: SBOM format & version
    sbom = bundle.get("sbom") or {}
    fmt = str(sbom.get("format", "")).strip()
    spec_ver = str(sbom.get("spec_version", "")).strip()
    components = sbom.get("components") or []
    valid_sbom = False
    if fmt.lower() == "cyclonedx" and _version_tuple(spec_ver) >= (1, 5):
        valid_sbom = True
    elif fmt.lower() == "spdx" and _version_tuple(spec_ver) >= (2, 3):
        valid_sbom = True
    if not valid_sbom or not sbom.get("serial_number") or not components:
        _add(
            findings,
            "SSC001",
            "sbom",
            f"Invalid or incomplete SBOM: format={fmt!r}, spec_version={spec_ver!r}, components={len(components)}.",
        )

    sbom_digests: Dict[str, str] = {}
    sbom_names = set()
    for comp in components:
        cname = str(comp.get("name", "unknown"))
        sbom_names.add(cname)
        ver = str(comp.get("version", "")).strip()
        hashes = comp.get("hashes") or {}
        res_id = f"sbom.component:{cname}@{ver}"

        # SSC002: Unpinned version
        if not ver or MUTABLE_VERSION_RE.search(ver):
            _add(findings, "SSC002", res_id, f"Component '{cname}' uses unpinned/mutable version '{ver}'.")

        # SSC003: Digest check
        sha256_val = str(hashes.get("SHA-256") or hashes.get("sha256") or "")
        sha512_val = str(hashes.get("SHA-512") or hashes.get("sha512") or "")
        has_strong = bool(SHA256_HEX_RE.match(sha256_val) or SHA512_HEX_RE.match(sha512_val))
        if not has_strong:
            _add(findings, "SSC003", res_id, f"Component '{cname}' lacks valid SHA-256/SHA-512 cryptographic digest.")
        else:
            sbom_digests[cname] = (sha256_val or sha512_val).lower()

        # SSC010: Typosquatting & dependency confusion
        typo_target = detect_typosquat(cname)
        if typo_target:
            _add(
                findings,
                "SSC010",
                res_id,
                f"Potential typosquatting package '{cname}' (distance 1 from popular package '{typo_target}').",
            )
        if comp.get("internal_private") and not comp.get("registry_scoped", False):
            _add(
                findings,
                "SSC010",
                res_id,
                f"Internal package '{cname}' lacks private registry namespace scoping (dependency confusion risk).",
            )

        # SSC011: License policy
        lic = str(comp.get("license", "")).strip()
        if lic in FORBIDDEN_LICENSES or (lic not in APPROVED_LICENSES and "AND" not in lic and "OR" not in lic):
            _add(findings, "SSC011", res_id, f"Disallowed or unverified SPDX license '{lic}' on '{cname}'.")
        elif "AGPL" in lic or "NOASSERTION" in lic or "UNKNOWN" in lic:
            _add(findings, "SSC011", res_id, f"Composite license expression '{lic}' contains forbidden token on '{cname}'.")

    # SSC004: Container images pinned by digest
    for img in bundle.get("container_images") or []:
        ref = str(img.get("ref", ""))
        if not CONTAINER_DIGEST_RE.search(ref):
            _add(findings, "SSC004", f"container:{ref}", f"Container image '{ref}' is not pinned by @sha256 digest.")
        if img.get("eol_runtime") or int(img.get("unpatched_os_high_cves", 0)) > 0:
            _add(
                findings,
                "SSC015",
                f"container:{ref}",
                f"Base image '{ref}' is EOL ({img.get('eol_runtime')}) or has {img.get('unpatched_os_high_cves', 0)} unpatched OS high CVEs.",
            )

    # SSC005: GitHub Actions pinned to 40-char commit SHA
    for wf in bundle.get("ci_workflows") or []:
        wf_name = str(wf.get("name", "workflow.yml"))
        for action in wf.get("actions") or []:
            uses = str(action.get("uses", ""))
            if not uses.startswith("./") and not GH_ACTION_SHA_RE.search(uses):
                _add(
                    findings,
                    "SSC005",
                    f"workflow:{wf_name}:{uses}",
                    f"GitHub Action '{uses}' is not pinned to an immutable 40-char commit SHA.",
                )

    # SSC006: SLSA Provenance
    prov = bundle.get("slsa_provenance") or {}
    slsa_level = int(prov.get("slsa_build_level", 0))
    if not prov.get("present") or not prov.get("signed") or slsa_level < 3 or prov.get("predicate_type") != "https://slsa.dev/provenance/v1":
        _add(
            findings,
            "SSC006",
            "slsa_provenance",
            f"SLSA provenance invalid or below Level 3 (present={prov.get('present')}, signed={prov.get('signed')}, level={slsa_level}).",
        )

    # SSC007: Artifact signatures & Rekor transparency log
    for art in bundle.get("artifacts") or []:
        aname = str(art.get("name", "artifact"))
        if not art.get("signed") or not art.get("rekor_log_index") or art.get("certificate_expired"):
            _add(
                findings,
                "SSC007",
                f"artifact:{aname}",
                f"Artifact '{aname}' lacks valid signature or Rekor transparency inclusion proof.",
            )

    # SSC008 & SSC009: Vulnerabilities & VEX validation
    vex_by_key: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for stmt in bundle.get("vex_statements") or []:
        key = (str(stmt.get("cve_id", "")), str(stmt.get("component", "")))
        vex_by_key[key] = stmt
        status = str(stmt.get("status", ""))
        if status == "not_affected":
            just = str(stmt.get("justification", ""))
            age_days = _parse_iso_days_old(str(stmt.get("timestamp", "")), now_iso=now_iso)
            if just not in VALID_VEX_JUSTIFICATIONS:
                _add(
                    findings,
                    "SSC009",
                    f"vex:{key[0]}:{key[1]}",
                    f"VEX not_affected statement for {key[0]} on '{key[1]}' has invalid/missing justification '{just}'.",
                )
            if age_days is None or age_days > 30.0 or age_days < -1.0:
                _add(
                    findings,
                    "SSC009",
                    f"vex:{key[0]}:{key[1]}",
                    f"VEX statement for {key[0]} on '{key[1]}' is stale or invalid timestamp (age_days={age_days}).",
                )

    for vuln in bundle.get("vulnerabilities") or []:
        cve = str(vuln.get("cve_id", "CVE-UNKNOWN"))
        comp = str(vuln.get("component", "unknown"))
        cvss = float(vuln.get("cvss", 0.0))
        fixed = bool(vuln.get("fixed", False))
        if cvss >= 7.0 and not fixed:
            stmt = vex_by_key.get((cve, comp))
            valid_not_affected = False
            if stmt and stmt.get("status") == "not_affected":
                just = str(stmt.get("justification", ""))
                age = _parse_iso_days_old(str(stmt.get("timestamp", "")), now_iso=now_iso)
                if just in VALID_VEX_JUSTIFICATIONS and age is not None and -1.0 <= age <= 30.0:
                    valid_not_affected = True
            if not valid_not_affected:
                _add(
                    findings,
                    "SSC008",
                    f"vuln:{cve}:{comp}",
                    f"Open high/critical vulnerability {cve} (CVSS {cvss:.1f}) on '{comp}' lacks remediation or valid VEX not_affected justification.",
                )

    # SSC012: Transitive depth & phantom dependencies
    dep_graph = bundle.get("dependency_graph") or {}
    max_depth = int(dep_graph.get("max_depth", 0))
    if max_depth > 12:
        _add(findings, "SSC012", "dependency_graph", f"Transitive dependency depth {max_depth} exceeds ceiling 12.")
    runtime_imports = set(dep_graph.get("runtime_imports") or [])
    phantom = sorted(runtime_imports - sbom_names)
    if phantom:
        _add(findings, "SSC012", "dependency_graph", f"Undeclared phantom runtime dependencies detected: {phantom}.")

    # SSC013: Lockfile integrity & registry allowlist
    trusted_hosts = set(bundle.get("trusted_registries") or TRUSTED_REGISTRIES)
    for entry in bundle.get("lockfile_entries") or []:
        ename = str(entry.get("name", "unknown"))
        reg_host = str(entry.get("registry_host", "")).lower().strip()
        ldigest = str(entry.get("sha256", "")).lower().strip()
        if reg_host not in trusted_hosts:
            _add(findings, "SSC013", f"lockfile:{ename}", f"Lockfile package '{ename}' resolves from untrusted host '{reg_host}'.")
        if ename in sbom_digests and ldigest != sbom_digests[ename]:
            _add(findings, "SSC013", f"lockfile:{ename}", f"Lockfile SHA-256 mismatch against SBOM for '{ename}'.")
        elif not SHA256_HEX_RE.match(ldigest):
            _add(findings, "SSC013", f"lockfile:{ename}", f"Lockfile entry '{ename}' lacks valid SHA-256 integrity hash.")

    # SSC014: Build hermeticity & lifecycle script safety
    build_cfg = bundle.get("build_config") or {}
    if (
        not build_cfg.get("hermetic_no_egress")
        or not build_cfg.get("frozen_lockfile")
        or not build_cfg.get("disable_lifecycle_scripts")
    ):
        _add(
            findings,
            "SSC014",
            "build_config",
            "CI build is non-hermetic, omits frozen_lockfile/require-hashes, or allows untrusted lifecycle install scripts.",
        )

    # SSC015: Runtime EOL check
    runtime_cfg = bundle.get("runtime") or {}
    if runtime_cfg.get("is_eol"):
        _add(findings, "SSC015", f"runtime:{runtime_cfg.get('name', 'unknown')}", f"Runtime '{runtime_cfg.get('name')}' is end-of-life (EOL).")

    # SSC016: Secrets in build metadata
    meta_hits = scan_metadata_for_secrets(bundle.get("build_metadata") or {})
    for h in meta_hits:
        _add(findings, "SSC016", f"build_metadata:{h}", f"Potential secret or high-entropy credential leaked in build metadata ({h}).")

    # SSC017: Reproducible builds
    repro = bundle.get("reproducible_build") or {}
    digests = repro.get("builder_digests") or []
    if not repro.get("source_date_epoch_set") or len(digests) < 2 or len(set(digests)) != 1:
        _add(
            findings,
            "SSC017",
            "reproducible_build",
            "Release lacks SOURCE_DATE_EPOCH or verified multi-builder bitwise digest parity.",
        )

    # SSC018: Audit ledger
    ledger = bundle.get("audit_ledger") or {}
    if not ledger.get("hmac_enabled") or not ledger.get("chain_verified") or int(ledger.get("entry_count", 0)) < 1:
        _add(
            findings,
            "SSC018",
            "audit_ledger",
            "Supply-chain HMAC-SHA256 audit ledger is disabled, empty, or failed chain verification.",
        )

    errors = sum(1 for f in findings if f.severity == "error")
    warnings = sum(1 for f in findings if f.severity == "warning")
    score = max(0, 100 - errors * 10 - warnings * 4)
    decision = "PASS" if errors == 0 and warnings == 0 else ("WARN" if errors == 0 else "FAIL")

    return {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "decision": decision,
        "score": score,
        "summary": {
            "total_findings": len(findings),
            "errors": errors,
            "warnings": warnings,
            "rules_checked": len(RULES),
        },
        "findings": [asdict(f) for f in findings],
    }


def export_sarif(report: Dict[str, Any]) -> Dict[str, Any]:
    rules_arr = []
    for rid, meta in sorted(RULES.items()):
        rules_arr.append(
            {
                "id": rid,
                "name": meta["name"],
                "shortDescription": {"text": meta["summary"]},
                "help": {"text": meta["remediation"]},
                "properties": {"cwe": meta["cwe"], "severity": meta["severity"]},
            }
        )
    results_arr = []
    for f in report.get("findings", []):
        results_arr.append(
            {
                "ruleId": f["rule_id"],
                "level": "error" if f["severity"] == "error" else "warning",
                "message": {"text": f["message"]},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f["resource"]},
                        }
                    }
                ],
                "properties": {"cwe": f["cwe"], "remediation": f["remediation"]},
            }
        )
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "rules": rules_arr,
                    }
                },
                "results": results_arr,
            }
        ],
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Software Supply Chain SBOM, VEX & Dependency Pinning Auditor")
    parser.add_argument("manifest", help="Path to JSON supply-chain bundle manifest")
    parser.add_argument("--sarif", help="Optional output path for OASIS SARIF 2.1.0 report")
    args = parser.parse_args(argv)

    with open(args.manifest, "r", encoding="utf-8") as fh:
        bundle = json.load(fh)
    report = audit_supply_chain_bundle(bundle)
    if args.sarif:
        sarif = export_sarif(report)
        with open(args.sarif, "w", encoding="utf-8") as sf:
            json.dump(sarif, sf, indent=2, sort_keys=True)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["decision"] == "PASS" else 2


if __name__ == "__main__":
    sys.exit(main())
