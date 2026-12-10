#!/usr/bin/env python3
"""Book161 Pillar 2 Auditor: SLSA v1.0 Provenance & Supply-Chain SLA Governance (SLSA-001..SLSA-020).

Zero-dependency Python 3.11+ software supply-chain provenance, Sigstore/Rekor,
SBOM/VEX, CVE remediation SLA, and CI/CD workflow hardening auditor.
Companion CLI implementation for LS-86 (SupplyChainSLAGuard Pro) / tool_166.

Analyzes:
  - in-toto DSSE envelopes & SLSA v1.0 provenance JSON attestations (*.intoto.jsonl, *.slsa.json, *.json)
  - Sigstore / Cosign bundles (Fulcio OIDC cert metadata & Rekor transparency log proofs)
  - CycloneDX & SPDX SBOM files + OpenVEX / CVE SLA vulnerability reports
  - Reproducible build comparison sets & deployment manifest digest bindings
  - GitHub Actions workflow YAML (*.yml, *.yaml) and Dockerfiles (Dockerfile*)

Zero third-party imports. Safe for air-gapped CI/CD runners under:
  PYTHONDONTWRITEBYTECODE=1 python3 -B slsa_supply_chain_auditor.py <path> [--json]
"""

from __future__ import annotations

import argparse
import base64
import datetime as _dt
import json
import os
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

SEVERITY_ORDER: dict[str, int] = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "INFO": 0,
}

SEVERITY_WEIGHTS: dict[str, int] = {
    "CRITICAL": 25,
    "HIGH": 15,
    "MEDIUM": 8,
    "LOW": 3,
    "INFO": 0,
}

DEFAULT_CVE_SLA_DAYS: dict[str, int] = {
    "CRITICAL": 7,
    "HIGH": 30,
    "MEDIUM": 90,
    "LOW": 180,
}

TRUSTED_OIDC_ISSUERS: set[str] = {
    "https://token.actions.githubusercontent.com",
    "https://accounts.google.com",
    "https://gitlab.com",
    "https://oidc.eks.amazonaws.com",
}

TRUSTED_HOSTED_BUILDER_PREFIXES: tuple[str, ...] = (
    "https://github.com/slsa-framework/",
    "https://github.com/actions/runner",
    "https://cloudbuild.googleapis.com/GoogleHostedWorker",
    "https://gitlab.com/gitlab-org/gitlab-runner",
)

PROHIBITED_LICENSES: set[str] = {
    "GPL-3.0",
    "GPL-3.0-only",
    "GPL-3.0-or-later",
    "AGPL-3.0",
    "AGPL-3.0-only",
    "AGPL-3.0-or-later",
    "SSPL-1.0",
    "UNKNOWN",
    "NOASSERTION",
}

VALID_VEX_JUSTIFICATIONS: set[str] = {
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "vulnerable_code_not_in_execute_path",
    "inline_mitigations_already_exist",
}

RULE_CATALOG: dict[str, dict[str, str]] = {
    "SLSA-001": {
        "title": "Missing or Malformed in-toto DSSE Envelope or Statement v1 Subject",
        "severity": "CRITICAL",
        "cwe": "CWE-345",
        "companion": "LS-86 / SupplyChainSLAGuard Pro / tool_166",
        "remediation": (
            "Emit a valid DSSE envelope with payloadType 'application/vnd.in-toto+json', non-empty "
            "cryptographic signatures, Statement v1 _type, and subject entries with 64-char SHA-256 digests."
        ),
    },
    "SLSA-002": {
        "title": "Invalid or Unsupported SLSA v1.0 Provenance Predicate Schema",
        "severity": "CRITICAL",
        "cwe": "CWE-345",
        "companion": "LS-86 / SupplyChainSLAGuard Pro / tool_166",
        "remediation": (
            "Generate provenance using predicateType 'https://slsa.dev/provenance/v1' containing "
            "complete buildDefinition (buildType, externalParameters) and runDetails (builder.id, metadata)."
        ),
    },
    "SLSA-003": {
        "title": "Artifact Fails Minimum SLSA Build Level Policy (< Build L2/L3)",
        "severity": "HIGH",
        "cwe": "CWE-494",
        "companion": "LS-86 / SupplyChainSLAGuard Pro / tool_166",
        "remediation": (
            "Generate provenance from a trusted hosted/isolated build platform (e.g., SLSA GitHub "
            "Generator or Cloud Build) with signed non-falsifiable attestations to achieve SLSA Build L3."
        ),
    },
    "SLSA-004": {
        "title": "Unpinned GitHub Actions Reference Using Mutable Tag or Branch",
        "severity": "CRITICAL",
        "cwe": "CWE-829",
        "companion": "LS-86 / SupplyChainSLAGuard Pro / tool_166",
        "remediation": (
            "Pin all third-party GitHub Actions uses: directives to an immutable 40-character commit SHA "
            "(e.g., actions/checkout@<40-hex> # v4.2.0)."
        ),
    },
    "SLSA-005": {
        "title": "Mutable Container Image Tag Without Immutable SHA-256 Digest",
        "severity": "CRITICAL",
        "cwe": "CWE-829",
        "companion": "LS-86 / SupplyChainSLAGuard Pro / tool_166",
        "remediation": (
            "Pin base images and deployment container references to immutable @sha256:<64-hex> digests "
            "and forbid ':latest' or unpinned floating tags in production."
        ),
    },
    "SLSA-006": {
        "title": "Missing or Untrusted Sigstore Fulcio OIDC Issuer or Certificate Identity",
        "severity": "HIGH",
        "cwe": "CWE-295",
        "companion": "LS-86 / SupplyChainSLAGuard Pro / tool_166",
        "remediation": (
            "Verify Cosign/Sigstore Fulcio keyless certificates against an explicit trusted OIDC issuer "
            "allowlist and strict workflow repository SAN identity regex."
        ),
    },
    "SLSA-007": {
        "title": "Missing or Bypassed Rekor Transparency Log Inclusion Proof",
        "severity": "HIGH",
        "cwe": "CWE-345",
        "companion": "LS-86 / SupplyChainSLAGuard Pro / tool_166",
        "remediation": (
            "Require verified Rekor transparency log entries (logIndex, integratedTime, inclusionProof) "
            "and never disable log verification with ignoreTlog = true."
        ),
    },
    "SLSA-008": {
        "title": "Non-Hermetic Build Environment or Uncontrolled Network Fetch During Build",
        "severity": "HIGH",
        "cwe": "CWE-494",
        "companion": "LS-86 / SupplyChainSLAGuard Pro / tool_166",
        "remediation": (
            "Isolate build steps from arbitrary outbound internet access, prefetch pinned dependencies, "
            "and eliminate 'curl | sh' or 'wget | bash' patterns in CI workflows."
        ),
    },
    "SLSA-009": {
        "title": "Untrusted Build External Parameters or pull_request_target Injection Risk",
        "severity": "HIGH",
        "cwe": "CWE-78",
        "companion": "LS-86 / SupplyChainSLAGuard Pro / tool_166",
        "remediation": (
            "Restrict release builds to protected refs (refs/heads/main or signed tags), validate workflow "
            "inputs, and never check out untrusted PR head code inside pull_request_target jobs."
        ),
    },
    "SLSA-010": {
        "title": "Over-Privileged CI/CD GITHUB_TOKEN Permissions",
        "severity": "HIGH",
        "cwe": "CWE-250",
        "companion": "LS-86 / SupplyChainSLAGuard Pro / tool_166",
        "remediation": (
            "Declare top-level 'permissions: read-all' or 'permissions: {}' in GitHub Actions workflows "
            "and grant minimal job-level scopes only where strictly required."
        ),
    },
    "SLSA-011": {
        "title": "Non-Ephemeral Persistent Build Runner Without Isolation Attestation",
        "severity": "HIGH",
        "cwe": "CWE-653",
        "companion": "LS-86 / SupplyChainSLAGuard Pro / tool_166",
        "remediation": (
            "Execute production builds exclusively on ephemeral, single-use isolated runners and attest "
            "ephemeral runner identity in SLSA runDetails."
        ),
    },
    "SLSA-012": {
        "title": "Incomplete SBOM Missing Component PURLs, Cryptographic Hashes, or Metadata",
        "severity": "HIGH",
        "cwe": "CWE-1104",
        "companion": "LS-86 / SupplyChainSLAGuard Pro / tool_166",
        "remediation": (
            "Generate complete CycloneDX (>=1.5) or SPDX (>=2.3) SBOMs including tool metadata, "
            "creation timestamp, package URLs (purl), and SHA-256 component hashes."
        ),
    },
    "SLSA-013": {
        "title": "Prohibited or Unidentified Open-Source License Policy Violation in SBOM",
        "severity": "MEDIUM",
        "cwe": "CWE-1104",
        "companion": "LS-86 / SupplyChainSLAGuard Pro / tool_166",
        "remediation": (
            "Replace dependencies carrying copyleft/restricted licenses (GPL/AGPL/SSPL) or UNKNOWN "
            "SPDX expressions with policy-approved permissive equivalents or documented legal waivers."
        ),
    },
    "SLSA-014": {
        "title": "Critical or High Vulnerability Remediation SLA Window Breached",
        "severity": "CRITICAL",
        "cwe": "CWE-1104",
        "companion": "LS-86 / SupplyChainSLAGuard Pro / tool_166",
        "remediation": (
            "Patch or mitigate overdue vulnerabilities within SLA windows (CRITICAL <= 7d, HIGH <= 30d, "
            "MEDIUM <= 90d, LOW <= 180d) or publish a justified OpenVEX not_affected statement."
        ),
    },
    "SLSA-015": {
        "title": "Invalid, Unjustified, or Expired VEX Vulnerability Suppression Statement",
        "severity": "HIGH",
        "cwe": "CWE-693",
        "companion": "LS-86 / SupplyChainSLAGuard Pro / tool_166",
        "remediation": (
            "Every OpenVEX/CycloneDX 'not_affected' suppression must declare an accepted CISA/OpenVEX "
            "justification code and remain within its review expiration date."
        ),
    },
    "SLSA-016": {
        "title": "Reproducible Build Digest Mismatch Across Independent Builders",
        "severity": "HIGH",
        "cwe": "CWE-354",
        "companion": "LS-86 / SupplyChainSLAGuard Pro / tool_166",
        "remediation": (
            "Eliminate non-deterministic timestamps/paths (set SOURCE_DATE_EPOCH) and investigate "
            "divergent rebuild SHA-256 digests immediately for build-system compromise."
        ),
    },
    "SLSA-017": {
        "title": "Unpinned Dependency Installation or Missing Lockfile Cryptographic Digests",
        "severity": "HIGH",
        "cwe": "CWE-829",
        "companion": "LS-86 / SupplyChainSLAGuard Pro / tool_166",
        "remediation": (
            "Use deterministic locked installs ('npm ci', 'pip install --require-hashes') and record "
            "SHA-256 digests for all SLSA resolvedDependencies."
        ),
    },
    "SLSA-018": {
        "title": "Provenance Timestamp Ordering, Stale Freshness, or Missing Byproduct Digest",
        "severity": "MEDIUM",
        "cwe": "CWE-345",
        "companion": "LS-86 / SupplyChainSLAGuard Pro / tool_166",
        "remediation": (
            "Ensure startedOn <= finishedOn, rebuild production artifacts before provenance ages beyond "
            "90 days, and record cryptographic digests for build log byproducts."
        ),
    },
    "SLSA-019": {
        "title": "Attested Provenance Subject Digest Mismatch Against Deployment Manifest",
        "severity": "CRITICAL",
        "cwe": "CWE-354",
        "companion": "LS-86 / SupplyChainSLAGuard Pro / tool_166",
        "remediation": (
            "Block release promotion whenever the deployed artifact SHA-256 digest differs from the "
            "cryptographically attested SLSA provenance subject digest."
        ),
    },
    "SLSA-020": {
        "title": "Missing Supply-Chain SLA Governance Ownership, Escalation, or 365-Day Retention",
        "severity": "MEDIUM",
        "cwe": "CWE-778",
        "companion": "LS-86 / SupplyChainSLAGuard Pro / tool_166",
        "remediation": (
            "Define explicit SLA security ownership, escalation channels, break-glass audit logging, "
            "and >= 365-day immutable retention for all SBOM, VEX, and SLSA attestations."
        ),
    },
}

SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
SHA1_40_RE = re.compile(r"^[0-9a-fA-F]{40}$")


@dataclass
class Finding:
    """Single deterministic supply-chain finding."""

    rule_id: str
    pillar: str
    severity: str
    title: str
    message: str
    file_path: str
    line: int = 1
    resource: str = ""
    cwe: str = ""
    remediation: str = ""
    companion: str = "LS-86 / SupplyChainSLAGuard Pro / tool_166"
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _make_finding(
    rule_id: str,
    message: str,
    file_path: str,
    line: int = 1,
    resource: str = "",
    evidence: dict[str, Any] | None = None,
) -> Finding:
    meta = RULE_CATALOG[rule_id]
    return Finding(
        rule_id=rule_id,
        pillar="SLSA",
        severity=meta["severity"],
        title=meta["title"],
        message=message,
        file_path=file_path,
        line=max(1, line),
        resource=resource,
        cwe=meta["cwe"],
        remediation=meta["remediation"],
        companion=meta["companion"],
        evidence=evidence or {},
    )


def _parse_iso_dt(value: Any) -> _dt.datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        dt = _dt.datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=_dt.timezone.utc)
        return dt
    except ValueError:
        return None


def classify_slsa_build_level(
    statement: dict[str, Any],
    signed: bool = False,
    isolated_ephemeral: bool = False,
) -> int:
    """Deterministically classify SLSA v1.0 Build Level (0, 1, 2, or 3)."""
    if statement.get("_type") != "https://in-toto.io/Statement/v1":
        return 0
    if statement.get("predicateType") != "https://slsa.dev/provenance/v1":
        return 0
    pred = statement.get("predicate")
    if not isinstance(pred, dict):
        return 0
    bdef = pred.get("buildDefinition")
    rdet = pred.get("runDetails")
    if not isinstance(bdef, dict) or not isinstance(rdet, dict):
        return 0
    if not bdef.get("buildType") or not isinstance(bdef.get("externalParameters"), dict):
        return 0
    builder = rdet.get("builder")
    builder_id = builder.get("id", "") if isinstance(builder, dict) else ""
    if not builder_id:
        return 0

    # Level 1: Valid provenance generated describing build process
    level = 1

    # Level 2: Hosted build service + signed/authenticated provenance
    hosted = any(str(builder_id).startswith(pfx) for pfx in TRUSTED_HOSTED_BUILDER_PREFIXES)
    if hosted and signed:
        level = 2

    # Level 3: Isolated ephemeral build platform + non-falsifiable provenance + resolvedDependencies
    internal_params = bdef.get("internalParameters") or {}
    metadata = rdet.get("metadata") or {}
    ephemeral_ok = (
        isolated_ephemeral
        or bool(internal_params.get("ephemeral_runner"))
        or bool(metadata.get("ephemeral"))
    )
    hermetic_ok = internal_params.get("hermetic") is not False and internal_params.get("network_access") is not True
    resolved_deps = bdef.get("resolvedDependencies") or []
    if level == 2 and ephemeral_ok and hermetic_ok and isinstance(resolved_deps, list) and len(resolved_deps) > 0:
        level = 3

    return level


def _decode_dsse_envelope(
    data: dict[str, Any],
    file_path: str,
    findings: list[Finding],
) -> tuple[dict[str, Any] | None, bool]:
    """Decode a DSSE envelope or direct in-toto statement. Returns (statement, is_signed)."""
    if "payloadType" in data or "payload" in data or "signatures" in data:
        ptype = data.get("payloadType")
        sigs = data.get("signatures")
        raw_payload = data.get("payload")
        signed = isinstance(sigs, list) and len(sigs) > 0 and all(
            isinstance(s, dict) and bool(s.get("sig")) for s in sigs
        )
        if ptype != "application/vnd.in-toto+json":
            findings.append(
                _make_finding(
                    "SLSA-001",
                    f"DSSE envelope has unexpected payloadType '{ptype}' (expected 'application/vnd.in-toto+json').",
                    file_path,
                    resource="dsse.envelope",
                )
            )
        if not signed:
            findings.append(
                _make_finding(
                    "SLSA-001",
                    "DSSE envelope contains no valid cryptographic signatures.",
                    file_path,
                    resource="dsse.signatures",
                )
            )
        statement: dict[str, Any] | None = None
        if isinstance(raw_payload, dict):
            statement = raw_payload
        elif isinstance(raw_payload, str) and raw_payload.strip():
            try:
                decoded = base64.b64decode(raw_payload).decode("utf-8")
                parsed = json.loads(decoded)
                if isinstance(parsed, dict):
                    statement = parsed
            except Exception:
                findings.append(
                    _make_finding(
                        "SLSA-001",
                        "DSSE base64 payload could not be decoded into a valid JSON in-toto Statement.",
                        file_path,
                        resource="dsse.payload",
                    )
                )
        else:
            findings.append(
                _make_finding(
                    "SLSA-001",
                    "DSSE envelope is missing payload content.",
                    file_path,
                    resource="dsse.payload",
                )
            )
        return statement, signed

    if "_type" in data or "predicateType" in data:
        # Raw unsigned statement unless verified by outer Sigstore bundle
        signed = bool(data.get("dsse_verified") is True)
        if not signed:
            findings.append(
                _make_finding(
                    "SLSA-001",
                    "Raw in-toto Statement is not wrapped in a signed DSSE envelope.",
                    file_path,
                    resource="intoto.statement",
                )
            )
        return data, signed

    return None, False


def audit_sigstore_bundle(bundle: dict[str, Any], file_path: str, findings: list[Finding]) -> None:
    """Validate Sigstore Fulcio OIDC certificate identity (SLSA-006) & Rekor transparency log (SLSA-007)."""
    vm = bundle.get("verificationMaterial", bundle)
    if not isinstance(vm, dict):
        return

    # SLSA-006: Fulcio OIDC issuer & SAN identity
    cert = vm.get("certificate") or vm.get("fulcio") or {}
    if isinstance(cert, dict):
        issuer = str(cert.get("oidc_issuer") or cert.get("issuer") or "")
        san = str(cert.get("san") or cert.get("subject_alternative_name") or "")
        if not issuer or issuer not in TRUSTED_OIDC_ISSUERS:
            findings.append(
                _make_finding(
                    "SLSA-006",
                    f"Sigstore Fulcio OIDC issuer '{issuer or 'missing'}' is not in the trusted issuer allowlist.",
                    file_path,
                    resource="sigstore.fulcio",
                    evidence={"oidc_issuer": issuer},
                )
            )
        if not san or ("github.com/" not in san and "gitlab.com/" not in san and "@" not in san):
            findings.append(
                _make_finding(
                    "SLSA-006",
                    f"Sigstore Fulcio certificate SAN identity '{san or 'missing'}' is empty or unverified.",
                    file_path,
                    resource="sigstore.fulcio",
                    evidence={"san": san},
                )
            )
    else:
        findings.append(
            _make_finding(
                "SLSA-006",
                "Sigstore bundle is missing Fulcio OIDC certificate verification material.",
                file_path,
                resource="sigstore.fulcio",
            )
        )

    # SLSA-007: Rekor transparency log entry & inclusion proof
    if vm.get("ignoreTlog") is True or bundle.get("ignoreTlog") is True:
        findings.append(
            _make_finding(
                "SLSA-007",
                "Sigstore verification explicitly disables Rekor transparency log checking (ignoreTlog = true).",
                file_path,
                resource="sigstore.rekor",
            )
        )
        return

    tlogs = vm.get("tlogEntries")
    if not isinstance(tlogs, list) or len(tlogs) == 0:
        findings.append(
            _make_finding(
                "SLSA-007",
                "Sigstore bundle contains no Rekor transparency log entries (tlogEntries empty).",
                file_path,
                resource="sigstore.rekor",
            )
        )
        return

    first = tlogs[0] if isinstance(tlogs[0], dict) else {}
    has_index = first.get("logIndex") is not None
    has_time = bool(first.get("integratedTime"))
    has_proof = bool(first.get("inclusionProof") or first.get("inclusionPromise"))
    if not (has_index and has_time and has_proof):
        findings.append(
            _make_finding(
                "SLSA-007",
                "Rekor transparency log entry lacks logIndex, integratedTime, or inclusionProof/inclusionPromise.",
                file_path,
                resource="sigstore.rekor",
                evidence={"has_index": has_index, "has_time": has_time, "has_proof": has_proof},
            )
        )


def audit_slsa_provenance(
    data: dict[str, Any],
    file_path: str,
    reference_time: _dt.datetime | None = None,
    min_slsa_level: int = 2,
) -> tuple[list[Finding], int]:
    """Audit a SLSA v1.0 attestation/DSSE/Sigstore bundle. Returns (findings, computed_level)."""
    findings: list[Finding] = []
    now = reference_time or _dt.datetime.now(_dt.timezone.utc)

    # Check Sigstore bundle if present alongside DSSE
    if "verificationMaterial" in data or "sigstore_bundle" in data:
        bundle = data.get("sigstore_bundle", data)
        if isinstance(bundle, dict):
            audit_sigstore_bundle(bundle, file_path, findings)

    dsse_obj = data.get("dsseEnvelope", data)
    statement, signed = _decode_dsse_envelope(dsse_obj if isinstance(dsse_obj, dict) else data, file_path, findings)
    if statement is None:
        return findings, 0

    # SLSA-001: Statement v1 _type and subject digests
    if statement.get("_type") != "https://in-toto.io/Statement/v1":
        findings.append(
            _make_finding(
                "SLSA-001",
                f"in-toto statement _type '{statement.get('_type')}' is not 'https://in-toto.io/Statement/v1'.",
                file_path,
                resource="intoto.statement",
            )
        )

    subjects = statement.get("subject")
    subject_digests: dict[str, str] = {}
    if not isinstance(subjects, list) or len(subjects) == 0:
        findings.append(
            _make_finding(
                "SLSA-001",
                "in-toto statement has no subject artifact entries.",
                file_path,
                resource="intoto.subject",
            )
        )
    else:
        for subj in subjects:
            if not isinstance(subj, dict):
                continue
            sname = str(subj.get("name", "artifact"))
            dig = subj.get("digest", {}) if isinstance(subj.get("digest"), dict) else {}
            sha = str(dig.get("sha256", ""))
            if not SHA256_RE.match(sha):
                findings.append(
                    _make_finding(
                        "SLSA-001",
                        f"in-toto subject '{sname}' is missing a valid 64-char sha256 digest.",
                        file_path,
                        resource=sname,
                    )
                )
            else:
                subject_digests[sname] = sha.lower()

    # SLSA-002: SLSA v1.0 provenance predicate schema
    pred_type = statement.get("predicateType")
    pred = statement.get("predicate")
    if pred_type != "https://slsa.dev/provenance/v1" or not isinstance(pred, dict):
        findings.append(
            _make_finding(
                "SLSA-002",
                f"Provenance predicateType '{pred_type}' is not SLSA v1.0 ('https://slsa.dev/provenance/v1').",
                file_path,
                resource="slsa.predicate",
            )
        )
        return findings, 0

    bdef = pred.get("buildDefinition")
    rdet = pred.get("runDetails")
    if not isinstance(bdef, dict) or not isinstance(rdet, dict) or not bdef.get("buildType"):
        findings.append(
            _make_finding(
                "SLSA-002",
                "SLSA v1.0 predicate is missing required buildDefinition.buildType or runDetails.",
                file_path,
                resource="slsa.predicate",
            )
        )
        return findings, 0

    # SLSA-008: Hermetic build check
    internal_params = bdef.get("internalParameters") if isinstance(bdef.get("internalParameters"), dict) else {}
    if internal_params.get("hermetic") is False or internal_params.get("network_access") is True:
        findings.append(
            _make_finding(
                "SLSA-008",
                "SLSA buildDefinition.internalParameters indicates non-hermetic build or unrestricted network_access.",
                file_path,
                resource="slsa.buildDefinition",
                evidence={"internalParameters": internal_params},
            )
        )

    # SLSA-009: Untrusted externalParameters (e.g. unapproved branch/fork ref)
    ext_params = bdef.get("externalParameters") if isinstance(bdef.get("externalParameters"), dict) else {}
    wf = ext_params.get("workflow") if isinstance(ext_params.get("workflow"), dict) else ext_params
    ref = str(wf.get("ref", ""))
    if ref and not (ref.startswith("refs/heads/main") or ref.startswith("refs/heads/release/") or ref.startswith("refs/tags/")):
        findings.append(
            _make_finding(
                "SLSA-009",
                f"Build externalParameters.ref '{ref}' originates from an unapproved or non-protected Git reference.",
                file_path,
                resource="slsa.externalParameters",
                evidence={"ref": ref},
            )
        )

    # SLSA-011: Non-ephemeral / self-hosted unmanaged builder
    builder = rdet.get("builder") if isinstance(rdet.get("builder"), dict) else {}
    builder_id = str(builder.get("id", ""))
    metadata = rdet.get("metadata") if isinstance(rdet.get("metadata"), dict) else {}
    ephemeral_flag = internal_params.get("ephemeral_runner", metadata.get("ephemeral"))
    if ephemeral_flag is False or any(tok in builder_id.lower() for tok in ("localhost", "workstation", "persistent", "self-hosted-static")):
        findings.append(
            _make_finding(
                "SLSA-011",
                f"Builder '{builder_id}' is non-ephemeral or lacks isolated runner attestation.",
                file_path,
                resource="slsa.builder",
                evidence={"builder_id": builder_id, "ephemeral": ephemeral_flag},
            )
        )

    # SLSA-017: resolvedDependencies digest verification
    rdeps = bdef.get("resolvedDependencies")
    if isinstance(rdeps, list) and len(rdeps) > 0:
        for dep in rdeps:
            if not isinstance(dep, dict):
                continue
            dig = dep.get("digest", {}) if isinstance(dep.get("digest"), dict) else {}
            if not (dig.get("sha256") or dig.get("gitCommit") or dig.get("sha1")):
                findings.append(
                    _make_finding(
                        "SLSA-017",
                        f"SLSA resolvedDependency '{dep.get('uri', 'unknown')}' lacks cryptographic digest pinning.",
                        file_path,
                        resource=str(dep.get("uri", "resolvedDependencies")),
                    )
                )
                break
    elif rdeps is not None:
        findings.append(
            _make_finding(
                "SLSA-017",
                "SLSA buildDefinition.resolvedDependencies is empty; dependency provenance cannot be verified.",
                file_path,
                resource="slsa.resolvedDependencies",
            )
        )

    # SLSA-018: Timestamps, freshness (>90d), and byproducts digest
    started = _parse_iso_dt(metadata.get("startedOn"))
    finished = _parse_iso_dt(metadata.get("finishedOn"))
    if started and finished:
        if started > finished:
            findings.append(
                _make_finding(
                    "SLSA-018",
                    "SLSA provenance metadata.startedOn is later than finishedOn (clock/tampering anomaly).",
                    file_path,
                    resource="slsa.metadata",
                )
            )
        age_days = (now - finished).total_seconds() / 86400.0
        max_age = float(data.get("max_provenance_age_days", 90))
        if age_days > max_age:
            findings.append(
                _make_finding(
                    "SLSA-018",
                    f"SLSA provenance age ({age_days:.1f} days) exceeds freshness SLA ({max_age:.0f} days).",
                    file_path,
                    resource="slsa.metadata",
                    evidence={"age_days": round(age_days, 1)},
                )
            )
    byproducts = rdet.get("byproducts")
    if isinstance(byproducts, list) and len(byproducts) > 0:
        for bp in byproducts:
            if isinstance(bp, dict):
                bp_dig = bp.get("digest", {}) if isinstance(bp.get("digest"), dict) else {}
                if not SHA256_RE.match(str(bp_dig.get("sha256", ""))):
                    findings.append(
                        _make_finding(
                            "SLSA-018",
                            f"SLSA byproduct '{bp.get('name', 'log')}' is missing a valid sha256 digest.",
                            file_path,
                            resource="slsa.byproducts",
                        )
                    )
                    break

    # SLSA-019: Subject digest vs deployment manifest verification
    deploy_manifest = data.get("deployment_manifest")
    if isinstance(deploy_manifest, dict):
        expected_sha = str(deploy_manifest.get("deployed_sha256", "")).lower()
        if expected_sha and subject_digests and expected_sha not in subject_digests.values():
            findings.append(
                _make_finding(
                    "SLSA-019",
                    f"Deployed artifact digest '{expected_sha[:16]}...' does not match attested SLSA subject digest.",
                    file_path,
                    resource=str(deploy_manifest.get("artifact", "deployment")),
                    evidence={"deployed_sha256": expected_sha, "attested": list(subject_digests.values())},
                )
            )

    # SLSA-003: Compute SLSA Build Level and enforce threshold
    level = classify_slsa_build_level(statement, signed=signed, isolated_ephemeral=bool(ephemeral_flag))
    req_level = int(data.get("required_slsa_level", min_slsa_level))
    if level < req_level:
        findings.append(
            _make_finding(
                "SLSA-003",
                f"Artifact achieved SLSA Build Level {level}, below required production policy Level {req_level}.",
                file_path,
                resource="slsa.level",
                evidence={"computed_level": level, "required_level": req_level},
            )
        )

    return findings, level


def audit_sbom_payload(data: dict[str, Any], file_path: str) -> list[Finding]:
    """Audit CycloneDX or SPDX SBOM completeness (SLSA-012) and license policy (SLSA-013)."""
    findings: list[Finding] = []
    is_cdx = data.get("bomFormat") == "CycloneDX"
    is_spdx = "spdxVersion" in data

    if is_cdx:
        meta = data.get("metadata", {}) if isinstance(data.get("metadata"), dict) else {}
        if not meta.get("timestamp") or not meta.get("tools"):
            findings.append(
                _make_finding(
                    "SLSA-012",
                    "CycloneDX SBOM is missing metadata.timestamp or metadata.tools provenance.",
                    file_path,
                    resource="sbom.metadata",
                )
            )
        comps = data.get("components")
        if not isinstance(comps, list) or len(comps) == 0:
            findings.append(
                _make_finding(
                    "SLSA-012",
                    "CycloneDX SBOM contains zero components.",
                    file_path,
                    resource="sbom.components",
                )
            )
            return findings
        missing_purl = []
        missing_hash = []
        bad_licenses = []
        for comp in comps:
            if not isinstance(comp, dict):
                continue
            cname = str(comp.get("name", "unknown"))
            if not comp.get("purl"):
                missing_purl.append(cname)
            hashes = comp.get("hashes", [])
            has_sha256 = isinstance(hashes, list) and any(
                isinstance(h, dict) and str(h.get("alg", "")).upper() in ("SHA-256", "SHA256") and SHA256_RE.match(str(h.get("content", "")))
                for h in hashes
            )
            if not has_sha256:
                missing_hash.append(cname)
            licenses = comp.get("licenses", [])
            if not isinstance(licenses, list) or len(licenses) == 0:
                bad_licenses.append(f"{cname}:UNKNOWN")
            else:
                for lic in licenses:
                    if not isinstance(lic, dict):
                        continue
                    lic_id = ""
                    if isinstance(lic.get("license"), dict):
                        lic_id = str(lic["license"].get("id") or lic["license"].get("name") or "")
                    elif lic.get("expression"):
                        lic_id = str(lic["expression"])
                    if any(bad in lic_id for bad in PROHIBITED_LICENSES) or not lic_id:
                        bad_licenses.append(f"{cname}:{lic_id or 'UNKNOWN'}")
        if missing_purl or missing_hash:
            findings.append(
                _make_finding(
                    "SLSA-012",
                    f"CycloneDX SBOM components missing purl ({len(missing_purl)}) or SHA-256 hashes ({len(missing_hash)}).",
                    file_path,
                    resource="sbom.components",
                    evidence={"missing_purl": missing_purl[:5], "missing_hash": missing_hash[:5]},
                )
            )
        if bad_licenses:
            findings.append(
                _make_finding(
                    "SLSA-013",
                    f"Prohibited or unidentified SPDX license(s) found in SBOM: {', '.join(bad_licenses[:5])}.",
                    file_path,
                    resource="sbom.licenses",
                    evidence={"violations": bad_licenses},
                )
            )
    elif is_spdx:
        ci = data.get("creationInfo", {}) if isinstance(data.get("creationInfo"), dict) else {}
        if not ci.get("created") or not ci.get("creators"):
            findings.append(
                _make_finding(
                    "SLSA-012",
                    "SPDX SBOM is missing creationInfo.created or creationInfo.creators.",
                    file_path,
                    resource="sbom.creationInfo",
                )
            )
        pkgs = data.get("packages")
        if not isinstance(pkgs, list) or len(pkgs) == 0:
            findings.append(
                _make_finding(
                    "SLSA-012",
                    "SPDX SBOM contains zero packages.",
                    file_path,
                    resource="sbom.packages",
                )
            )
            return findings
        bad_lic = []
        missing_chk = []
        for pkg in pkgs:
            if not isinstance(pkg, dict):
                continue
            pname = str(pkg.get("name", "unknown"))
            chks = pkg.get("checksums", [])
            has_sha = isinstance(chks, list) and any(
                isinstance(c, dict) and str(c.get("algorithm", "")).upper() == "SHA256" and SHA256_RE.match(str(c.get("checksumValue", "")))
                for c in chks
            )
            if not has_sha:
                missing_chk.append(pname)
            lic = str(pkg.get("licenseConcluded", "NOASSERTION"))
            if lic in PROHIBITED_LICENSES:
                bad_lic.append(f"{pname}:{lic}")
        if missing_chk:
            findings.append(
                _make_finding(
                    "SLSA-012",
                    f"SPDX packages missing SHA256 checksums: {', '.join(missing_chk[:5])}.",
                    file_path,
                    resource="sbom.packages",
                )
            )
        if bad_lic:
            findings.append(
                _make_finding(
                    "SLSA-013",
                    f"Prohibited or NOASSERTION SPDX license(s): {', '.join(bad_lic[:5])}.",
                    file_path,
                    resource="sbom.licenses",
                )
            )

    return findings


def audit_vex_and_cve_sla(
    data: dict[str, Any],
    file_path: str,
    reference_time: _dt.datetime | None = None,
) -> list[Finding]:
    """Audit CVE SLA remediation windows (SLSA-014), OpenVEX suppressions (SLSA-015),
    reproducible builds (SLSA-016), and SLA governance ownership/retention (SLSA-020)."""
    findings: list[Finding] = []
    eval_time = _parse_iso_dt(data.get("evaluation_time")) or reference_time or _dt.datetime.now(_dt.timezone.utc)

    # Index VEX statements and validate them (SLSA-015)
    valid_suppressed_cves: set[str] = set()
    vex_statements = data.get("vex_statements") or data.get("statements") or []
    if isinstance(vex_statements, list):
        for stmt in vex_statements:
            if not isinstance(stmt, dict):
                continue
            vuln = stmt.get("vulnerability")
            cve_id = vuln.get("name", "") if isinstance(vuln, dict) else str(stmt.get("cve_id") or vuln or "")
            status = str(stmt.get("status", "")).lower()
            justification = str(stmt.get("justification", "")).strip()
            expires_at = _parse_iso_dt(stmt.get("expires_at"))

            if status == "not_affected":
                if justification not in VALID_VEX_JUSTIFICATIONS:
                    findings.append(
                        _make_finding(
                            "SLSA-015",
                            f"VEX not_affected suppression for {cve_id or 'unknown'} lacks a valid OpenVEX justification ('{justification or 'empty'}').",
                            file_path,
                            resource=cve_id or "vex",
                            evidence={"justification": justification},
                        )
                    )
                    continue
                if expires_at and eval_time > expires_at:
                    findings.append(
                        _make_finding(
                            "SLSA-015",
                            f"VEX suppression for {cve_id or 'unknown'} expired on {expires_at.isoformat()}.",
                            file_path,
                            resource=cve_id or "vex",
                        )
                    )
                    continue
                if cve_id:
                    valid_suppressed_cves.add(cve_id)
            elif status == "fixed" and cve_id:
                valid_suppressed_cves.add(cve_id)

    # CVE SLA remediation audit (SLSA-014)
    sla_policy = dict(DEFAULT_CVE_SLA_DAYS)
    if isinstance(data.get("sla_windows_days"), dict):
        for k, v in data["sla_windows_days"].items():
            if isinstance(v, (int, float)):
                sla_policy[str(k).upper()] = int(v)

    vulns = data.get("vulnerabilities") or []
    if isinstance(vulns, list):
        for v in vulns:
            if not isinstance(v, dict):
                continue
            cve = str(v.get("id") or v.get("cve_id") or "CVE-UNKNOWN")
            if cve in valid_suppressed_cves or str(v.get("status", "")).lower() == "fixed":
                continue
            sev = str(v.get("severity", "HIGH")).upper()
            detected = _parse_iso_dt(v.get("detected_at") or v.get("published_at"))
            if not detected:
                continue
            elapsed_days = (eval_time - detected).total_seconds() / 86400.0
            allowed = sla_policy.get(sev, 30)
            if elapsed_days > allowed:
                findings.append(
                    _make_finding(
                        "SLSA-014",
                        f"{sev} vulnerability {cve} open for {elapsed_days:.1f} days, breaching {allowed}-day SLA window.",
                        file_path,
                        resource=cve,
                        evidence={"cve": cve, "severity": sev, "elapsed_days": round(elapsed_days, 2), "sla_days": allowed},
                    )
                )

    # SLSA-016: Reproducible build comparison
    rebuilds = data.get("reproducible_builds")
    if isinstance(rebuilds, list) and len(rebuilds) >= 2:
        by_key: dict[tuple[str, str], set[str]] = {}
        for rb in rebuilds:
            if not isinstance(rb, dict):
                continue
            key = (str(rb.get("source_commit", "")), str(rb.get("artifact", "default")))
            dig = str(rb.get("sha256", "")).lower()
            if key[0] and dig:
                by_key.setdefault(key, set()).add(dig)
        for (commit, art), digests in by_key.items():
            if len(digests) > 1:
                findings.append(
                    _make_finding(
                        "SLSA-016",
                        f"Reproducible build divergence for '{art}' at commit {commit[:12]}: {len(digests)} distinct SHA-256 digests.",
                        file_path,
                        resource=art,
                        evidence={"commit": commit, "digests": sorted(digests)},
                    )
                )

    # SLSA-020: Supply-chain SLA governance metadata
    gov = data.get("sla_governance")
    if isinstance(gov, dict):
        owner = str(gov.get("security_owner") or "").strip()
        escalation = str(gov.get("escalation_channel") or "").strip()
        retention_days = gov.get("attestation_retention_days", 0)
        break_glass_audit = gov.get("break_glass_audit_logging") is True
        missing_bits = []
        if not owner:
            missing_bits.append("security_owner")
        if not escalation:
            missing_bits.append("escalation_channel")
        if not isinstance(retention_days, (int, float)) or retention_days < 365:
            missing_bits.append("attestation_retention_days>=365")
        if not break_glass_audit:
            missing_bits.append("break_glass_audit_logging=true")
        if missing_bits:
            findings.append(
                _make_finding(
                    "SLSA-020",
                    f"Supply-chain SLA governance policy missing required controls: {', '.join(missing_bits)}.",
                    file_path,
                    resource="sla.governance",
                    evidence={"missing": missing_bits},
                )
            )

    return findings


def audit_github_workflow_yaml(text: str, file_path: str) -> list[Finding]:
    """Zero-dependency line/block analyzer for GitHub Actions workflows (.yml/.yaml)."""
    findings: list[Finding] = []
    lines = text.splitlines()

    # SLSA-004: Unpinned uses: directives
    uses_re = re.compile(r"^\s*(?:-\s*)?uses:\s*['\"]?([^'\"\s#]+)['\"]?")
    for idx, line in enumerate(lines, start=1):
        m = uses_re.match(line)
        if not m:
            continue
        ref_val = m.group(1)
        if ref_val.startswith(("./", "docker://")):
            if ref_val.startswith("docker://") and "@sha256:" not in ref_val:
                findings.append(
                    _make_finding(
                        "SLSA-005",
                        f"Workflow container action '{ref_val}' lacks immutable @sha256 digest.",
                        file_path,
                        line=idx,
                        resource=ref_val,
                    )
                )
            continue
        if "@" not in ref_val:
            findings.append(
                _make_finding(
                    "SLSA-004",
                    f"GitHub Action '{ref_val}' omits commit SHA pinning.",
                    file_path,
                    line=idx,
                    resource=ref_val,
                )
            )
            continue
        action_name, version_part = ref_val.rsplit("@", 1)
        if not SHA1_40_RE.match(version_part):
            findings.append(
                _make_finding(
                    "SLSA-004",
                    f"GitHub Action '{action_name}@{version_part}' is pinned to mutable ref '{version_part}' instead of a 40-char commit SHA.",
                    file_path,
                    line=idx,
                    resource=action_name,
                    evidence={"ref": version_part},
                )
            )

    # SLSA-005: Mutable container image references in workflow
    img_re = re.compile(r"^\s*(?:-\s*)?image:\s*['\"]?([^'\"\s#]+)['\"]?")
    for idx, line in enumerate(lines, start=1):
        m = img_re.match(line)
        if not m:
            continue
        img = m.group(1)
        if "${{" in img:
            continue
        if "@sha256:" not in img or img.endswith(":latest"):
            findings.append(
                _make_finding(
                    "SLSA-005",
                    f"Workflow container image '{img}' is not pinned to an immutable @sha256 digest.",
                    file_path,
                    line=idx,
                    resource=img,
                )
            )

    # SLSA-008: Non-hermetic curl/wget pipe to shell in workflow
    pipe_re = re.compile(r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash)\b")
    for idx, line in enumerate(lines, start=1):
        if pipe_re.search(line):
            findings.append(
                _make_finding(
                    "SLSA-008",
                    "Workflow step pipes remote script directly into shell (curl/wget | sh), breaking build hermeticity.",
                    file_path,
                    line=idx,
                    resource="workflow.run",
                )
            )
            break

    # SLSA-009: pull_request_target + untrusted PR head checkout OR unvalidated input interpolation
    has_prt = bool(re.search(r"\bpull_request_target\b", text))
    checks_pr_head = bool(re.search(r"github\.event\.pull_request\.head\.(?:sha|ref)", text))
    if has_prt and checks_pr_head:
        findings.append(
            _make_finding(
                "SLSA-009",
                "Workflow combines pull_request_target trigger with checkout of untrusted PR head ref/sha.",
                file_path,
                resource="workflow.on.pull_request_target",
            )
        )
    if re.search(r"run:.*\$\{\{\s*github\.event\.(?:issue\.title|pull_request\.title|comment\.body|inputs\.)", text):
        findings.append(
            _make_finding(
                "SLSA-009",
                "Workflow interpolates untrusted event/input expression directly into shell run: block.",
                file_path,
                resource="workflow.run",
            )
        )

    # SLSA-010: Over-privileged GITHUB_TOKEN permissions
    has_top_permissions = bool(re.search(r"(?m)^permissions\s*:", text))
    if re.search(r"(?m)^\s*permissions\s*:\s*write-all\b", text):
        findings.append(
            _make_finding(
                "SLSA-010",
                "Workflow sets permissions: write-all, granting excessive GITHUB_TOKEN scopes.",
                file_path,
                resource="workflow.permissions",
            )
        )
    elif not has_top_permissions and ("jobs:" in text):
        findings.append(
            _make_finding(
                "SLSA-010",
                "Workflow omits explicit top-level least-privilege 'permissions:' declaration.",
                file_path,
                resource="workflow.permissions",
            )
        )

    # SLSA-011: Persistent self-hosted runner without ephemeral marker
    for idx, line in enumerate(lines, start=1):
        if re.search(r"^\s*runs-on\s*:.*self-hosted", line) and "ephemeral" not in line.lower():
            findings.append(
                _make_finding(
                    "SLSA-011",
                    "Job uses non-ephemeral 'self-hosted' runner without ephemeral isolation label.",
                    file_path,
                    line=idx,
                    resource="workflow.runs-on",
                )
            )
            break

    # SLSA-017: Unpinned dependency install commands
    for idx, line in enumerate(lines, start=1):
        if re.search(r"\bnpm\s+install\b(?!.*--frozen-lockfile)", line):
            findings.append(
                _make_finding(
                    "SLSA-017",
                    "Workflow uses 'npm install' instead of lockfile-enforced 'npm ci'.",
                    file_path,
                    line=idx,
                    resource="workflow.dependencies",
                )
            )
            break
        if re.search(r"\bpip3?\s+install\b", line) and "--require-hashes" not in line and "-r " in line:
            findings.append(
                _make_finding(
                    "SLSA-017",
                    "Workflow runs 'pip install -r' without '--require-hashes' cryptographic verification.",
                    file_path,
                    line=idx,
                    resource="workflow.dependencies",
                )
            )
            break

    return findings


def audit_dockerfile(text: str, file_path: str) -> list[Finding]:
    """Audit Dockerfiles for mutable base images (SLSA-005) and curl|sh (SLSA-008)."""
    findings: list[Finding] = []
    for idx, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = re.match(r"^FROM\s+(?:--platform=\S+\s+)?([^\s]+)", line, re.IGNORECASE)
        if m:
            img = m.group(1)
            if img.lower() == "scratch" or img.startswith("$"):
                continue
            if "@sha256:" not in img or img.endswith(":latest"):
                findings.append(
                    _make_finding(
                        "SLSA-005",
                        f"Dockerfile base image '{img}' is not pinned to an immutable @sha256 digest.",
                        file_path,
                        line=idx,
                        resource=img,
                    )
                )
        if re.search(r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:sh|bash)\b", line):
            findings.append(
                _make_finding(
                    "SLSA-008",
                    "Dockerfile pipes remote script directly into shell (curl/wget | sh).",
                    file_path,
                    line=idx,
                    resource="dockerfile.RUN",
                )
            )
    return findings


def audit_file(
    path: Path,
    reference_time: _dt.datetime | None = None,
    min_slsa_level: int = 2,
) -> tuple[list[Finding], int | None]:
    """Audit a single supply-chain artifact file. Returns (findings, optional_slsa_level)."""
    file_str = str(path)
    name_low = path.name.lower()
    suffix = path.suffix.lower()

    try:
        raw = path.read_text(encoding="utf-8")
    except OSError:
        return [], None

    if name_low.startswith("dockerfile") or suffix == ".dockerfile":
        return audit_dockerfile(raw, file_str), None

    if suffix in (".yml", ".yaml"):
        if "jobs:" in raw or "uses:" in raw or "runs-on:" in raw:
            return audit_github_workflow_yaml(raw, file_str), None
        return [], None

    if suffix in (".json", ".jsonl") or name_low.endswith(".intoto.jsonl"):
        findings: list[Finding] = []
        best_level: int | None = None
        docs: list[dict[str, Any]] = []
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                docs.append(parsed)
        except json.JSONDecodeError:
            # Support newline-delimited JSON (.intoto.jsonl)
            for line in raw.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    item = json.loads(line)
                    if isinstance(item, dict):
                        docs.append(item)
                except json.JSONDecodeError:
                    continue

        for doc in docs:
            if any(k in doc for k in ("payloadType", "dsseEnvelope", "predicateType", "_type", "verificationMaterial")):
                f_slsa, lvl = audit_slsa_provenance(doc, file_str, reference_time=reference_time, min_slsa_level=min_slsa_level)
                findings.extend(f_slsa)
                best_level = lvl if best_level is None else min(best_level, lvl)
            if doc.get("bomFormat") == "CycloneDX" or "spdxVersion" in doc:
                findings.extend(audit_sbom_payload(doc, file_str))
            if any(k in doc for k in ("vulnerabilities", "vex_statements", "statements", "reproducible_builds", "sla_governance")):
                findings.extend(audit_vex_and_cve_sla(doc, file_str, reference_time=reference_time))

        return findings, best_level

    return [], None


def audit_target(
    target: Path,
    reference_time: _dt.datetime | None = None,
    min_slsa_level: int = 2,
) -> dict[str, Any]:
    """Audit a file or recursively scan a directory for SLSA, SBOM, VEX, and CI/CD artifacts."""
    findings: list[Finding] = []
    scanned_files: list[str] = []
    slsa_levels: list[int] = []

    if target.is_file():
        scanned_files.append(str(target))
        f_list, lvl = audit_file(target, reference_time=reference_time, min_slsa_level=min_slsa_level)
        findings.extend(f_list)
        if lvl is not None:
            slsa_levels.append(lvl)
    elif target.is_dir():
        for root, dirs, files in os.walk(target):
            dirs[:] = sorted(d for d in dirs if d not in (".git", ".terraform", "__pycache__", "node_modules"))
            for fname in sorted(files):
                fpath = Path(root) / fname
                low = fname.lower()
                if (
                    fpath.suffix.lower() in (".json", ".jsonl", ".yml", ".yaml", ".dockerfile")
                    or low.startswith("dockerfile")
                ):
                    scanned_files.append(str(fpath))
                    f_list, lvl = audit_file(fpath, reference_time=reference_time, min_slsa_level=min_slsa_level)
                    findings.extend(f_list)
                    if lvl is not None:
                        slsa_levels.append(lvl)

    seen: set[tuple[str, str, str, str]] = set()
    unique_findings: list[Finding] = []
    for f in findings:
        key = (f.rule_id, f.file_path, f.resource, f.message)
        if key not in seen:
            seen.add(key)
            unique_findings.append(f)

    unique_findings.sort(key=lambda x: (-SEVERITY_ORDER.get(x.severity, 0), x.rule_id, x.file_path, x.line))

    counts = {sev: 0 for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}
    for f in unique_findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    risk_score = min(100, sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in unique_findings))
    return {
        "auditor": "slsa_supply_chain_auditor",
        "companion": "LS-86 / SupplyChainSLAGuard Pro / tool_166",
        "target": str(target),
        "scanned_files": len(scanned_files),
        "observed_min_slsa_level": min(slsa_levels) if slsa_levels else None,
        "risk_score": risk_score,
        "severity_counts": counts,
        "total_findings": len(unique_findings),
        "findings": [f.to_dict() for f in unique_findings],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Book161 SLSA v1.0 Provenance & Supply-Chain SLA Auditor (SLSA-001..SLSA-020)."
    )
    parser.add_argument("target", help="Path to provenance/SBOM/VEX/workflow/Dockerfile or directory")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit structured JSON output")
    parser.add_argument(
        "--min-slsa-level",
        type=int,
        choices=(0, 1, 2, 3),
        default=2,
        help="Minimum required SLSA v1.0 Build Level (default: 2)",
    )
    parser.add_argument(
        "--fail-on",
        choices=("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"),
        default="NONE",
        help="Exit with code 2 if any finding meets or exceeds severity",
    )
    args = parser.parse_args(argv)

    target_path = Path(args.target)
    if not target_path.exists():
        print(f"ERROR: Target path does not exist: {target_path}", file=sys.stderr)
        return 1

    report = audit_target(target_path, min_slsa_level=args.min_slsa_level)
    if args.as_json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(
            f"[SLSA] Scanned {report['scanned_files']} file(s) | "
            f"Findings: {report['total_findings']} | Risk Score: {report['risk_score']}/100 | "
            f"Min SLSA Level: {report['observed_min_slsa_level']}"
        )
        for item in report["findings"]:
            print(
                f"  - [{item['severity']}] {item['rule_id']} ({item['resource'] or item['file_path']}): "
                f"{item['message']}"
            )

    if args.fail_on != "NONE":
        threshold = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER.get(f["severity"], 0) >= threshold for f in report["findings"]):
            return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
