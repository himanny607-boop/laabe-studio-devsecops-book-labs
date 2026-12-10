#!/usr/bin/env python3
"""Zero-dependency SLSA v1.0 Provenance, Sigstore Fulcio & SBOM Auditor (SLSA-001..SLSA-015).

Verifies in-toto DSSE envelopes, SLSA v1.0 provenance predicates, builder identity
allowlists, source commit & dependency digest pinning, Sigstore Fulcio OIDC
certificate claims, Rekor transparency-log metadata, CycloneDX/SPDX SBOM bindings,
and container base image digest pinning. Pure Python 3.11+ standard library only.
"""
from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass, asdict
from typing import Any, Dict, Iterable, List, Optional, Set


@dataclass(frozen=True)
class ProvenanceFinding:
    rule_id: str
    severity: str
    category: str
    title: str
    detail: str
    remediation: str
    file_path: str
    location: str
    cwe: str = "CWE-345"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


DEFAULT_TRUSTED_BUILDERS: Set[str] = {
    "https://github.com/slsa-framework/slsa-github-generator/.github/workflows/generator_generic_slsa3.yml",
    "https://github.com/actions/runner/github-hosted",
    "https://cloudbuild.googleapis.com/GoogleHostedWorker",
}

SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
SHA512_RE = re.compile(r"^[0-9a-fA-F]{128}$")
COMMIT_RE = re.compile(r"^[0-9a-fA-F]{40}$")


def audit_slsa_provenance(
    raw_json: str,
    file_path: str = "provenance.intoto.jsonl",
    trusted_builders: Optional[Iterable[str]] = None,
    expected_repo_prefix: Optional[str] = None,
) -> List[ProvenanceFinding]:
    """Audit DSSE + SLSA v1.0 provenance JSON (SLSA-001..SLSA-010)."""
    findings: List[ProvenanceFinding] = []
    doc = json.loads(raw_json)
    if not isinstance(doc, dict):
        return findings

    builders = set(trusted_builders) if trusted_builders is not None else DEFAULT_TRUSTED_BUILDERS

    # Unwrap DSSE envelope if present
    statement: Dict[str, Any]
    if "payload" in doc and "payloadType" in doc:
        # SLSA-001: DSSE envelope missing signatures
        sigs = doc.get("signatures")
        if not isinstance(sigs, list) or not sigs or not any(
            isinstance(s, dict) and s.get("sig") for s in sigs
        ):
            findings.append(ProvenanceFinding(
                rule_id="SLSA-001",
                severity="CRITICAL",
                category="dsse-signature",
                title="Unsigned in-toto DSSE Provenance Envelope",
                detail="DSSE envelope contains zero valid signature entries.",
                remediation="Sign provenance attestations via Sigstore Cosign/Fulcio or an HSM-backed builder key.",
                file_path=file_path,
                location="signatures",
            ))
        # SLSA-002: Unexpected DSSE payloadType
        if doc.get("payloadType") != "application/vnd.in-toto+json":
            findings.append(ProvenanceFinding(
                rule_id="SLSA-002",
                severity="HIGH",
                category="dsse-schema",
                title="Unexpected DSSE payloadType",
                detail=f"payloadType='{doc.get('payloadType')}' (expected 'application/vnd.in-toto+json').",
                remediation="Emit standard in-toto v1 statements with payloadType 'application/vnd.in-toto+json'.",
                file_path=file_path,
                location="payloadType",
            ))
        try:
            decoded = base64.b64decode(doc["payload"]).decode("utf-8")
            statement = json.loads(decoded)
        except Exception as exc:
            findings.append(ProvenanceFinding(
                rule_id="SLSA-003",
                severity="CRITICAL",
                category="dsse-schema",
                title="Corrupt or Non-JSON DSSE Base64 Payload",
                detail=f"Failed decoding DSSE payload: {exc}",
                remediation="Ensure DSSE payload is valid base64-encoded UTF-8 in-toto JSON.",
                file_path=file_path,
                location="payload",
            ))
            return findings
    else:
        statement = doc

    # SLSA-003: Statement _type & predicateType must be SLSA v1.0+
    stmt_type = str(statement.get("_type", ""))
    pred_type = str(statement.get("predicateType", ""))
    if stmt_type != "https://in-toto.io/Statement/v1":
        findings.append(ProvenanceFinding(
            rule_id="SLSA-003",
            severity="MEDIUM",
            category="slsa-version",
            title="Legacy or Invalid in-toto Statement Type",
            detail=f"_type='{stmt_type}' (expected 'https://in-toto.io/Statement/v1').",
            remediation="Upgrade attestation generator to in-toto Statement v1.",
            file_path=file_path,
            location="_type",
        ))
    if not pred_type.startswith("https://slsa.dev/provenance/v1"):
        findings.append(ProvenanceFinding(
            rule_id="SLSA-004",
            severity="HIGH",
            category="slsa-version",
            title="Deprecated or Unrecognized SLSA Predicate Version",
            detail=f"predicateType='{pred_type}' does not conform to SLSA Provenance v1.x.",
            remediation="Migrate provenance generation to https://slsa.dev/provenance/v1.",
            file_path=file_path,
            location="predicateType",
        ))

    # SLSA-005: Subject artifact digest verification
    subjects = statement.get("subject", [])
    if not isinstance(subjects, list) or not subjects:
        findings.append(ProvenanceFinding(
            rule_id="SLSA-005",
            severity="CRITICAL",
            category="slsa-subject",
            title="Provenance Statement Contains No Artifact Subjects",
            detail="subject[] is empty; provenance binds to no build artifact.",
            remediation="Include exact artifact names and sha256/sha512 digests in subject[].",
            file_path=file_path,
            location="subject",
        ))
    else:
        for idx, sub in enumerate(subjects):
            dig = sub.get("digest", {}) if isinstance(sub, dict) else {}
            sha256 = str(dig.get("sha256", ""))
            sha512 = str(dig.get("sha512", ""))
            if not (SHA256_RE.match(sha256) or SHA512_RE.match(sha512)):
                findings.append(ProvenanceFinding(
                    rule_id="SLSA-005",
                    severity="CRITICAL",
                    category="slsa-subject",
                    title="Missing or Weak Artifact Digest in Provenance Subject",
                    detail=f"subject[{idx}] ('{sub.get('name', '<unnamed>')}') lacks a valid sha256/sha512 hex digest.",
                    remediation="Compute and record full 64-hex sha256 or 128-hex sha512 digests for every release artifact.",
                    file_path=file_path,
                    location=f"subject[{idx}]",
                    cwe="CWE-354",
                ))

    pred = statement.get("predicate", {}) if isinstance(statement.get("predicate"), dict) else {}
    build_def = pred.get("buildDefinition", {}) if isinstance(pred.get("buildDefinition"), dict) else {}
    run_det = pred.get("runDetails", {}) if isinstance(pred.get("runDetails"), dict) else {}

    # SLSA-006: Untrusted or missing builder.id
    builder_id = str((run_det.get("builder") or {}).get("id", ""))
    if not builder_id or not any(builder_id == b or builder_id.startswith(b + "@") for b in builders):
        findings.append(ProvenanceFinding(
            rule_id="SLSA-006",
            severity="CRITICAL",
            category="slsa-builder",
            title="Untrusted or Unallowlisted SLSA Builder Identity",
            detail=f"runDetails.builder.id='{builder_id}' is not in the trusted isolated builder allowlist.",
            remediation="Build release artifacts exclusively on isolated, hosted SLSA Level 3 builders.",
            file_path=file_path,
            location="predicate.runDetails.builder.id",
        ))

    # SLSA-007: External parameters source repository mismatch / missing buildType
    if not build_def.get("buildType"):
        findings.append(ProvenanceFinding(
            rule_id="SLSA-007",
            severity="HIGH",
            category="slsa-builddef",
            title="Missing buildDefinition.buildType",
            detail="Provenance omits buildType, preventing deterministic build verification.",
            remediation="Populate buildDefinition.buildType with a versioned builder URI.",
            file_path=file_path,
            location="predicate.buildDefinition.buildType",
        ))
    ext_params = build_def.get("externalParameters", {}) if isinstance(build_def.get("externalParameters"), dict) else {}
    workflow_repo = str(ext_params.get("workflow", {}).get("repository", ext_params.get("source", "")))
    if expected_repo_prefix and workflow_repo and not workflow_repo.startswith(expected_repo_prefix):
        findings.append(ProvenanceFinding(
            rule_id="SLSA-007",
            severity="CRITICAL",
            category="slsa-source",
            title="Provenance Source Repository Mismatch",
            detail=f"Artifact built from '{workflow_repo}', outside expected organization '{expected_repo_prefix}'.",
            remediation="Reject artifacts built from forks or unapproved repositories.",
            file_path=file_path,
            location="predicate.buildDefinition.externalParameters",
        ))

    # SLSA-008: Missing resolvedDependencies or unpinned source commit SHA
    resolved_deps = build_def.get("resolvedDependencies", [])
    if not isinstance(resolved_deps, list) or not resolved_deps:
        findings.append(ProvenanceFinding(
            rule_id="SLSA-008",
            severity="HIGH",
            category="slsa-deps",
            title="Missing resolvedDependencies in SLSA Provenance",
            detail="buildDefinition.resolvedDependencies is empty; source commit and build inputs are unverified.",
            remediation="Record source gitCommit / sha256 digests in resolvedDependencies[].",
            file_path=file_path,
            location="predicate.buildDefinition.resolvedDependencies",
        ))
    else:
        for idx, dep in enumerate(resolved_deps):
            if not isinstance(dep, dict):
                continue
            dig = dep.get("digest", {}) if isinstance(dep.get("digest"), dict) else {}
            if not any(
                (k == "gitCommit" and COMMIT_RE.match(str(v))) or
                (k == "sha1" and COMMIT_RE.match(str(v))) or
                (k == "sha256" and SHA256_RE.match(str(v)))
                for k, v in dig.items()
            ):
                findings.append(ProvenanceFinding(
                    rule_id="SLSA-008",
                    severity="HIGH",
                    category="slsa-deps",
                    title="Unpinned Dependency Digest in resolvedDependencies",
                    detail=f"resolvedDependencies[{idx}] ('{dep.get('uri', '')}') lacks a valid gitCommit or sha256 digest.",
                    remediation="Ensure every resolved dependency records an immutable cryptographic digest.",
                    file_path=file_path,
                    location=f"predicate.buildDefinition.resolvedDependencies[{idx}]",
                ))

    # SLSA-009: Missing metadata invocationId or timestamps
    meta = run_det.get("metadata", {}) if isinstance(run_det.get("metadata"), dict) else {}
    if not meta.get("invocationId") or not meta.get("startedOn") or not meta.get("finishedOn"):
        findings.append(ProvenanceFinding(
            rule_id="SLSA-009",
            severity="LOW",
            category="slsa-auditability",
            title="Incomplete Build Metadata Timestamps or Invocation ID",
            detail="runDetails.metadata is missing invocationId, startedOn, or finishedOn.",
            remediation="Include immutable invocationId and RFC 3339 timestamps for forensic traceability.",
            file_path=file_path,
            location="predicate.runDetails.metadata",
        ))

    # SLSA-010: Sigstore Fulcio OIDC certificate & Rekor log verification metadata
    sigstore = doc.get("sigstoreBundle") or pred.get("sigstoreBundle")
    if isinstance(sigstore, dict):
        cert = sigstore.get("fulcioCertificate", {})
        if not isinstance(cert, dict) or not str(cert.get("oidcIssuer", "")).startswith("https://"):
            findings.append(ProvenanceFinding(
                rule_id="SLSA-010",
                severity="HIGH",
                category="sigstore",
                title="Missing or Insecure Fulcio OIDC Issuer Claim",
                detail="Sigstore bundle lacks an HTTPS Fulcio OIDC issuer extension.",
                remediation="Verify Fulcio OID 1.3.6.1.4.1.57264.1.1 (Issuer) and SAN workflow URI.",
                file_path=file_path,
                location="sigstoreBundle.fulcioCertificate",
            ))
        rekor = sigstore.get("rekorEntry", {})
        if not isinstance(rekor, dict) or not rekor.get("logIndex") or not rekor.get("inclusionProof"):
            findings.append(ProvenanceFinding(
                rule_id="SLSA-011",
                severity="HIGH",
                category="sigstore",
                title="Missing Rekor Transparency Log Inclusion Proof",
                detail="Sigstore bundle lacks verified Rekor logIndex or Merkle inclusionProof.",
                remediation="Require offline-verifiable Rekor transparency log inclusion proofs in admission gates.",
                file_path=file_path,
                location="sigstoreBundle.rekorEntry",
            ))

    return findings


def audit_sbom_and_containers(
    raw_json: str,
    file_path: str = "sbom.cdx.json",
) -> List[ProvenanceFinding]:
    """Audit CycloneDX/SPDX SBOM integrity and container digest pinning (SLSA-012..SLSA-015)."""
    findings: List[ProvenanceFinding] = []
    doc = json.loads(raw_json)
    if not isinstance(doc, dict):
        return findings

    # CycloneDX SBOM checks
    if doc.get("bomFormat") == "CycloneDX" or "components" in doc:
        spec_ver = str(doc.get("specVersion", ""))
        # SLSA-012: Outdated CycloneDX spec version (< 1.4)
        if spec_ver in ("1.0", "1.1", "1.2", "1.3", ""):
            findings.append(ProvenanceFinding(
                rule_id="SLSA-012",
                severity="LOW",
                category="sbom-schema",
                title="Outdated or Missing CycloneDX specVersion",
                detail=f"specVersion='{spec_ver}' (recommend CycloneDX 1.5 or 1.6).",
                remediation="Generate SBOMs using CycloneDX >= 1.5 with full component hashes and PURLs.",
                file_path=file_path,
                location="specVersion",
            ))
        comps = doc.get("components", [])
        if isinstance(comps, list):
            for idx, comp in enumerate(comps):
                if not isinstance(comp, dict):
                    continue
                cname = str(comp.get("name", f"component[{idx}]"))
                purl = str(comp.get("purl", ""))
                hashes = comp.get("hashes", [])
                # SLSA-013: SBOM component missing Package URL (purl)
                if not purl or not purl.startswith("pkg:"):
                    findings.append(ProvenanceFinding(
                        rule_id="SLSA-013",
                        severity="MEDIUM",
                        category="sbom-identity",
                        title="SBOM Component Missing Package URL (purl)",
                        detail=f"Component '{cname}' lacks a canonical 'pkg:' PURL for vulnerability correlation.",
                        remediation="Include exact PURLs for every SBOM component.",
                        file_path=file_path,
                        location=f"components[{idx}]",
                    ))
                # SLSA-014: SBOM component missing SHA-256/SHA-512 hash
                has_strong_hash = isinstance(hashes, list) and any(
                    isinstance(h, dict) and str(h.get("alg", "")).upper() in ("SHA-256", "SHA-512") and len(str(h.get("content", ""))) >= 64
                    for h in hashes
                )
                if not has_strong_hash:
                    findings.append(ProvenanceFinding(
                        rule_id="SLSA-014",
                        severity="MEDIUM",
                        category="sbom-integrity",
                        title="SBOM Component Missing Cryptographic Hash",
                        detail=f"Component '{cname}' omits SHA-256/SHA-512 content hash.",
                        remediation="Populate component hashes[] during CI build to detect silent artifact substitution.",
                        file_path=file_path,
                        location=f"components[{idx}]",
                        cwe="CWE-354",
                    ))

    # SLSA-015: Mutable container base image references (missing @sha256:...)
    images = doc.get("baseImages") or doc.get("images") or []
    if isinstance(images, list):
        for idx, img in enumerate(images):
            ref = str(img)
            if "@sha256:" not in ref:
                findings.append(ProvenanceFinding(
                    rule_id="SLSA-015",
                    severity="HIGH",
                    category="container-pinning",
                    title="Mutable Container Image Tag Without Immutable SHA-256 Digest",
                    detail=f"Image reference '{ref}' relies on a mutable tag instead of '@sha256:...'.",
                    remediation="Pin all container base and runtime images by immutable SHA-256 manifest digest.",
                    file_path=file_path,
                    location=f"images[{idx}]",
                ))

    return findings
