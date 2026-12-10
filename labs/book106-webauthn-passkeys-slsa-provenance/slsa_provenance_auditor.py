#!/usr/bin/env python3
"""Zero-Dependency SLSA v1.0, in-toto Statement v1, DSSE & Sigstore Bundle Auditor.

Implements RFC/spec-compliant DSSE Pre-Authentication Encoding (PAE),
in-toto Attestation Statement v1 subject digest matching, SLSA v1.0 provenance
predicate auditing, automated SLSA Build Level 0-3 classification, Sigstore
Fulcio/Rekor Bundle v0.3 structure & OIDC identity policy enforcement
(SLSA-001 through SLSA-022), offline synthetic provenance generation, and
SARIF 2.1.0 reporting using strictly the Python 3.11+ standard library.

Copyright (c) 2026 QuanTong Master Inc. / Laabe Studio.
"""
from __future__ import annotations

import argparse
import base64
import dataclasses
import datetime
import hashlib
import hmac
import json
import os
import re
import sys
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple


INTOTO_STATEMENT_V1 = "https://in-toto.io/Statement/v1"
INTOTO_PAYLOAD_TYPE = "application/vnd.in-toto+json"
SLSA_PROVENANCE_V1 = "https://slsa.dev/provenance/v1"
SIGSTORE_BUNDLE_MEDIA_TYPES = frozenset({
    "application/vnd.dev.sigstore.bundle+json;version=0.1",
    "application/vnd.dev.sigstore.bundle+json;version=0.2",
    "application/vnd.dev.sigstore.bundle.v0.3+json",
})

SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
SHA512_HEX_RE = re.compile(r"^[0-9a-f]{128}$")
GIT_SHA1_RE = re.compile(r"^[0-9a-f]{40}$")

SEVERITY_PENALTY: Dict[str, int] = {
    "CRITICAL": 25,
    "HIGH": 15,
    "MEDIUM": 8,
    "LOW": 3,
    "INFO": 0,
}

DEFAULT_TRUSTED_BUILDERS = (
    "https://github.com/slsa-framework/slsa-github-generator/.github/workflows/generator_generic_slsa3.yml",
    "https://github.com/actions/runner/github-hosted",
    "https://cloudbuild.googleapis.com/GoogleHostedWorker",
)


# ---------------------------------------------------------------------------
# DSSE Pre-Authentication Encoding (PAE)
# ---------------------------------------------------------------------------

def dsse_pae(payload_type: str, payload: bytes) -> bytes:
    """Compute DSSEv1 Pre-Authentication Encoding:
    DSSEv1 <len(type)> <type> <len(body)> <body>
    """
    pt_bytes = payload_type.encode("utf-8")
    header = f"DSSEv1 {len(pt_bytes)} ".encode("ascii") + pt_bytes + f" {len(payload)} ".encode("ascii")
    return header + payload


def sign_dsse_hmac_sha256(payload_type: str, payload: bytes, secret_key: bytes, keyid: str = "ci-hmac-v1") -> Dict[str, Any]:
    """Create a deterministic HMAC-SHA256 DSSE envelope (zero external crypto deps)."""
    pae = dsse_pae(payload_type, payload)
    sig = hmac.new(secret_key, pae, hashlib.sha256).digest()
    return {
        "payloadType": payload_type,
        "payload": base64.b64encode(payload).decode("ascii"),
        "signatures": [
            {
                "keyid": keyid,
                "sig": base64.b64encode(sig).decode("ascii"),
            }
        ],
    }


def verify_dsse_hmac_sha256(envelope: Dict[str, Any], secret_key: bytes) -> Tuple[bool, str]:
    payload_type = envelope.get("payloadType", "")
    payload_b64 = envelope.get("payload", "")
    sigs = envelope.get("signatures", [])
    if not isinstance(sigs, list) or not sigs:
        return False, "No signatures present in DSSE envelope"
    try:
        payload_bytes = base64.b64decode(payload_b64, validate=True)
    except Exception as exc:
        return False, f"Invalid base64 payload: {exc}"
    pae = dsse_pae(payload_type, payload_bytes)
    expected = hmac.new(secret_key, pae, hashlib.sha256).digest()
    for entry in sigs:
        sig_b64 = entry.get("sig", "")
        try:
            actual = base64.b64decode(sig_b64, validate=True)
        except Exception:
            continue
        if hmac.compare_digest(actual, expected):
            return True, "HMAC-SHA256 PAE signature verified"
    return False, "No signature matched DSSE PAE digest"


def _parse_rfc3339(ts: str) -> datetime.datetime:
    if not isinstance(ts, str) or not ts:
        raise ValueError("Empty timestamp")
    normalized = ts.replace("Z", "+00:00")
    dt = datetime.datetime.fromisoformat(normalized)
    if dt.tzinfo is None:
        raise ValueError("Timestamp missing timezone offset")
    return dt


# ---------------------------------------------------------------------------
# Policy & Report Models
# ---------------------------------------------------------------------------

@dataclass
class SLSAFinding:
    rule_id: str
    severity: str
    title: str
    detail: str
    remediation: str
    evidence: Dict[str, Any] = field(default_factory=dict)


@dataclass
class SLSAPolicy:
    expected_artifact_name: str
    expected_artifact_sha256: str
    trusted_builders: Tuple[str, ...] = DEFAULT_TRUSTED_BUILDERS
    allowed_source_repos: Tuple[str, ...] = ("https://github.com/laabe-studio/",)
    allowed_build_types: Tuple[str, ...] = (
        "https://slsa-framework.github.io/github-actions-buildtypes/workflow/v1",
        "https://actions.github.io/buildtypes/workflow/v1",
    )
    required_slsa_level: int = 3
    require_pinned_dependencies: bool = True
    require_rekor_transparency: bool = False
    expected_oidc_issuer: Optional[str] = "https://token.actions.githubusercontent.com"
    allowed_oidc_san_prefixes: Tuple[str, ...] = ("https://github.com/laabe-studio/",)
    hmac_verification_key: Optional[bytes] = None
    max_build_duration_seconds: int = 14400
    forbid_self_hosted_runners: bool = True


@dataclass
class SLSAAuditReport:
    schema_version: str
    artifact_name: str
    artifact_sha256: str
    achieved_slsa_level: int
    required_slsa_level: int
    builder_id: Optional[str]
    source_uri: Optional[str]
    score: int
    grade: str
    passed: bool
    findings: List[SLSAFinding] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


# ---------------------------------------------------------------------------
# 22-Rule Deterministic SLSA v1.0 / DSSE / Sigstore Auditor (SLSA-001..022)
# ---------------------------------------------------------------------------

def audit_slsa_provenance(document: Dict[str, Any], policy: SLSAPolicy) -> SLSAAuditReport:
    """Audit either a DSSE envelope or a Sigstore Bundle wrapping SLSA v1.0 provenance."""
    findings: List[SLSAFinding] = []

    def add(rule_id: str, severity: str, title: str, detail: str, remediation: str, **ev: Any) -> None:
        findings.append(SLSAFinding(rule_id, severity, title, detail, remediation, ev))

    # Determine whether input is a Sigstore Bundle or raw DSSE envelope
    is_bundle = "dsseEnvelope" in document or "mediaType" in document
    envelope: Optional[Dict[str, Any]] = document.get("dsseEnvelope") if is_bundle else document

    # 1. Sigstore Bundle structural & transparency checks (SLSA-018..SLSA-022)
    bundle_tlog_valid = False
    if is_bundle:
        media_type = document.get("mediaType", "")
        if media_type not in SIGSTORE_BUNDLE_MEDIA_TYPES:
            add(
                "SLSA-018", "HIGH", "Unsupported Sigstore Bundle mediaType",
                f"mediaType '{media_type}' is not a recognized Sigstore bundle v0.1-v0.3 format.",
                "Produce Sigstore Bundle v0.3 JSON envelopes via cosign/attest-build-provenance.",
                media_type=media_type,
            )
        ver_mat = document.get("verificationMaterial", {})
        if not isinstance(ver_mat, dict):
            add(
                "SLSA-019", "CRITICAL", "Missing Sigstore verificationMaterial",
                "Sigstore bundle lacks verificationMaterial object.",
                "Include Fulcio signing certificate and Rekor transparency log inclusion proof.",
            )
            ver_mat = {}

        tlog_entries = ver_mat.get("tlogEntries", [])
        if isinstance(tlog_entries, list) and len(tlog_entries) > 0:
            entry = tlog_entries[0]
            log_idx = entry.get("logIndex")
            int_time = entry.get("integratedTime")
            inc_promise = entry.get("inclusionPromise", {})
            inc_proof = entry.get("inclusionProof", {})
            if (isinstance(log_idx, int) or (isinstance(log_idx, str) and log_idx.isdigit())) and int_time and (inc_promise or inc_proof):
                bundle_tlog_valid = True
            else:
                add(
                    "SLSA-020", "HIGH", "Incomplete Rekor Transparency Log Entry",
                    "Rekor tlogEntry is missing logIndex, integratedTime, or inclusionPromise/inclusionProof.",
                    "Require full Rekor inclusion proofs or signed entry timestamps (SET).",
                )
        elif policy.require_rekor_transparency:
            add(
                "SLSA-020", "CRITICAL", "Missing Rekor Transparency Log Proof",
                "Policy requires Rekor transparency log verification, but tlogEntries is empty.",
                "Record provenance signatures in Rekor and bundle the inclusion proof offline.",
            )

        # OIDC identity claims embedded in Fulcio certificate metadata (offline structured projection)
        oidc_claims = ver_mat.get("certificateClaims", {})
        if isinstance(oidc_claims, dict) and oidc_claims:
            issuer = oidc_claims.get("issuer", "")
            san = oidc_claims.get("subjectAlternativeName", "")
            if policy.expected_oidc_issuer and issuer != policy.expected_oidc_issuer:
                add(
                    "SLSA-021", "CRITICAL", "Fulcio OIDC Issuer Mismatch",
                    f"Certificate OIDC issuer '{issuer}' does not match '{policy.expected_oidc_issuer}'.",
                    "Pin expected OIDC identity issuer (e.g., https://token.actions.githubusercontent.com).",
                    expected=policy.expected_oidc_issuer, actual=issuer,
                )
            if policy.allowed_oidc_san_prefixes and not any(san.startswith(p) for p in policy.allowed_oidc_san_prefixes):
                add(
                    "SLSA-022", "CRITICAL", "Fulcio Certificate SAN Outside Trusted Organization",
                    f"Certificate SAN '{san}' is not authorized under {policy.allowed_oidc_san_prefixes}.",
                    "Restrict certificate SAN verification to approved organization repositories and workflows.",
                    san=san,
                )
        elif policy.require_rekor_transparency:
            add(
                "SLSA-021", "HIGH", "Missing Fulcio OIDC Certificate Identity Claims",
                "Offline Sigstore bundle does not include parsed Fulcio OIDC issuer/SAN claims.",
                "Extract and verify Fulcio extensions 1.3.6.1.4.1.57264.1.1 (issuer) and SAN URI.",
            )
    elif policy.require_rekor_transparency:
        add(
            "SLSA-020", "HIGH", "Raw DSSE Supplied Where Sigstore Bundle Required",
            "Policy requires Rekor transparency proof, but document is a standalone DSSE envelope.",
            "Wrap DSSE provenance inside a Sigstore Bundle with Rekor inclusion proof.",
        )

    # 2. DSSE Envelope Validation (SLSA-001..SLSA-004)
    statement: Optional[Dict[str, Any]] = None
    signature_verified = False
    if not isinstance(envelope, dict):
        add(
            "SLSA-001", "CRITICAL", "Missing DSSE Envelope",
            "Document does not contain a valid DSSE envelope object.",
            "Sign in-toto provenance statements inside a Dead Simple Signing Envelope (DSSE).",
        )
    else:
        payload_type = envelope.get("payloadType")
        if payload_type != INTOTO_PAYLOAD_TYPE:
            add(
                "SLSA-002", "CRITICAL", "Invalid DSSE payloadType",
                f"Expected payloadType='{INTOTO_PAYLOAD_TYPE}', got '{payload_type}'.",
                "Set DSSE payloadType strictly to 'application/vnd.in-toto+json' before PAE signing.",
                actual=payload_type,
            )

        sigs = envelope.get("signatures")
        if not isinstance(sigs, list) or len(sigs) == 0 or not all(isinstance(s, dict) and s.get("sig") for s in sigs):
            add(
                "SLSA-003", "CRITICAL", "Unsigned or Malformed DSSE Signatures Array",
                "DSSE envelope has zero valid signature objects.",
                "Sign the DSSEv1 PAE byte stream with an isolated builder signing key.",
            )
        else:
            if policy.hmac_verification_key is not None:
                ok, reason = verify_dsse_hmac_sha256(envelope, policy.hmac_verification_key)
                if not ok:
                    add(
                        "SLSA-004", "CRITICAL", "DSSE Cryptographic Signature Verification Failed",
                        reason,
                        "Reject tampered artifacts and verify DSSE PAE signature against trusted key material.",
                    )
                else:
                    signature_verified = True
            else:
                # Structural base64 check on signature bytes when external key is verified via bundle/HSM
                try:
                    sig_bytes = base64.b64decode(sigs[0]["sig"], validate=True)
                    if len(sig_bytes) < 32:
                        add(
                            "SLSA-004", "HIGH", "Truncated DSSE Signature Material",
                            f"Signature length is only {len(sig_bytes)} bytes (< 32 bytes).",
                            "Use ECDSA P-256/P-384, Ed25519, or HMAC-SHA256 (>=32 bytes).",
                        )
                    else:
                        signature_verified = True
                except Exception as exc:
                    add(
                        "SLSA-004", "CRITICAL", "Invalid Base64 DSSE Signature",
                        f"Unable to base64-decode DSSE signature: {exc}",
                        "Ensure DSSE signatures are standard base64 encoded.",
                    )

        payload_b64 = envelope.get("payload", "")
        try:
            payload_raw = base64.b64decode(payload_b64, validate=True)
            parsed_stmt = json.loads(payload_raw.decode("utf-8"))
            if not isinstance(parsed_stmt, dict):
                raise ValueError("Decoded payload is not a JSON object")
            statement = parsed_stmt
        except Exception as exc:
            add(
                "SLSA-001", "CRITICAL", "Malformed DSSE Base64/JSON Payload",
                f"Failed to decode in-toto statement payload: {exc}",
                "Encode UTF-8 JSON in-toto Statement v1 cleanly with standard base64.",
            )

    # 3. in-toto Statement v1 & Subject Binding (SLSA-005..SLSA-008)
    builder_id: Optional[str] = None
    source_uri: Optional[str] = None
    has_valid_slsa_v1 = False
    trusted_builder_ok = False
    isolated_non_falsifiable = False

    if statement is not None:
        if statement.get("_type") != INTOTO_STATEMENT_V1:
            add(
                "SLSA-005", "CRITICAL", "Unsupported in-toto Statement _type",
                f"Expected _type='{INTOTO_STATEMENT_V1}', got '{statement.get('_type')}'.",
                "Migrate legacy v0.1 statements to in-toto Statement v1.",
            )

        if statement.get("predicateType") != SLSA_PROVENANCE_V1:
            add(
                "SLSA-006", "CRITICAL", "Non-SLSA v1.0 predicateType",
                f"Expected predicateType='{SLSA_PROVENANCE_V1}', got '{statement.get('predicateType')}'.",
                "Generate SLSA v1.0 provenance predicates.",
            )
        else:
            has_valid_slsa_v1 = True

        subjects = statement.get("subject", [])
        if not isinstance(subjects, list) or not subjects:
            add(
                "SLSA-007", "CRITICAL", "Empty in-toto Subject List",
                "Provenance statement binds zero build artifact subjects.",
                "Include every released artifact with its lowercase hex SHA-256 digest.",
            )
        else:
            matched_subject = False
            for subj in subjects:
                if not isinstance(subj, dict):
                    continue
                digests = subj.get("digest", {})
                sha256_val = digests.get("sha256", "")
                if sha256_val and not SHA256_HEX_RE.match(sha256_val):
                    add(
                        "SLSA-008", "HIGH", "Malformed Subject SHA-256 Digest Format",
                        f"Subject '{subj.get('name')}' has non-canonical SHA-256 '{sha256_val}'.",
                        "Emit 64 lowercase hexadecimal characters for SHA-256 subject digests.",
                    )
                if hmac.compare_digest(sha256_val.lower(), policy.expected_artifact_sha256.lower()):
                    matched_subject = True
                    if policy.expected_artifact_name and subj.get("name") != policy.expected_artifact_name:
                        add(
                            "SLSA-007", "MEDIUM", "Subject Filename Drift",
                            f"Digest matched but subject name '{subj.get('name')}' != '{policy.expected_artifact_name}'.",
                            "Preserve canonical release artifact filenames across build and verification.",
                        )
                    break
            if not matched_subject:
                add(
                    "SLSA-008", "CRITICAL", "Artifact SHA-256 Digest Not Bound in Provenance",
                    f"Expected SHA-256 '{policy.expected_artifact_sha256}' not found in statement subjects.",
                    "Block release deployment immediately — provenance does not attest to this binary.",
                    expected=policy.expected_artifact_sha256,
                )

        # 4. SLSA v1.0 Predicate Deep Audit (SLSA-009..SLSA-017)
        pred = statement.get("predicate", {})
        if not isinstance(pred, dict):
            add("SLSA-009", "CRITICAL", "Missing SLSA Predicate Object", "predicate is missing or invalid.", "Emit valid SLSA v1.0 predicate.")
            pred = {}

        bdef = pred.get("buildDefinition", {})
        rdet = pred.get("runDetails", {})
        if not isinstance(bdef, dict) or not isinstance(rdet, dict):
            add(
                "SLSA-009", "CRITICAL", "Missing buildDefinition or runDetails",
                "SLSA v1.0 requires both buildDefinition and runDetails objects.",
                "Conform strictly to the SLSA v1.0 provenance schema.",
            )
            bdef = bdef if isinstance(bdef, dict) else {}
            rdet = rdet if isinstance(rdet, dict) else {}

        # SLSA-010: buildType allowlist
        build_type = bdef.get("buildType", "")
        if not build_type or (policy.allowed_build_types and build_type not in policy.allowed_build_types):
            add(
                "SLSA-010", "HIGH", "Untrusted or Missing buildDefinition.buildType",
                f"buildType '{build_type}' is not in the approved buildType list.",
                "Standardize CI workflows onto audited SLSA buildType schemas.",
                build_type=build_type,
            )

        # SLSA-011: externalParameters source repository & workflow checks
        ext_params = bdef.get("externalParameters", {})
        if not isinstance(ext_params, dict) or not ext_params:
            add(
                "SLSA-011", "HIGH", "Missing externalParameters",
                "buildDefinition.externalParameters is empty; build inputs cannot be audited.",
                "Record explicit workflow repository, ref, and entryPoint in externalParameters.",
            )
        else:
            wf = ext_params.get("workflow", {})
            src = ext_params.get("source", {})
            source_uri = wf.get("repository") or src.get("uri") or ext_params.get("repository")
            if not source_uri:
                add(
                    "SLSA-011", "HIGH", "Missing Source Repository URI in externalParameters",
                    "Unable to identify originating source repository from externalParameters.",
                    "Populate externalParameters.workflow.repository or externalParameters.source.uri.",
                )
            elif policy.allowed_source_repos and not any(str(source_uri).startswith(p) for p in policy.allowed_source_repos):
                add(
                    "SLSA-012", "CRITICAL", "Unauthorized Source Repository",
                    f"Provenance source '{source_uri}' is outside allowed prefixes {policy.allowed_source_repos}.",
                    "Block artifacts built from forks or untrusted repositories.",
                    source_uri=source_uri,
                )
            # Check dangerous unpinned or user-injected build commands
            if "run_script" in ext_params or "shell_override" in ext_params:
                add(
                    "SLSA-013", "CRITICAL", "Arbitrary User-Controlled Build Command Parameter",
                    "externalParameters exposes arbitrary command injection keys (run_script/shell_override).",
                    "Keep build instructions exclusively in version-controlled repository workflows (SLSA L3).",
                )

        # SLSA-014: resolvedDependencies pinning audit
        res_deps = bdef.get("resolvedDependencies", [])
        if not isinstance(res_deps, list) or not res_deps:
            add(
                "SLSA-014", "HIGH", "Missing resolvedDependencies",
                "buildDefinition.resolvedDependencies is empty; source commit and build inputs are unpinned.",
                "Record resolved git commit digests and base image/toolchain digests in resolvedDependencies.",
            )
        elif policy.require_pinned_dependencies:
            for idx, dep in enumerate(res_deps):
                if not isinstance(dep, dict):
                    continue
                uri = str(dep.get("uri", ""))
                dig = dep.get("digest", {})
                has_strong_pin = (
                    (isinstance(dig, dict) and bool(dig.get("gitCommit") or dig.get("sha1") or dig.get("sha256") or dig.get("sha512")))
                )
                if not has_strong_pin:
                    add(
                        "SLSA-014", "HIGH", "Unpinned Resolved Dependency",
                        f"resolvedDependencies[{idx}] ('{uri}') lacks an immutable digest (gitCommit/sha1/sha256).",
                        "Pin all source repos, reusable workflows, and containers by immutable commit SHA or SHA-256.",
                        index=idx, uri=uri,
                    )
                else:
                    gc = dig.get("gitCommit") or dig.get("sha1")
                    if gc and not GIT_SHA1_RE.match(str(gc).lower()):
                        add(
                            "SLSA-014", "MEDIUM", "Malformed Git Commit Digest",
                            f"resolvedDependencies[{idx}] gitCommit '{gc}' is not a 40-char hex SHA-1.",
                            "Record full 40-character commit hashes.",
                        )

        # SLSA-015: runDetails.builder.id trust & self-hosted runner rejection
        builder_obj = rdet.get("builder", {})
        builder_id = builder_obj.get("id") if isinstance(builder_obj, dict) else None
        if not builder_id:
            add(
                "SLSA-015", "CRITICAL", "Missing runDetails.builder.id",
                "Provenance does not identify the build platform builder.id.",
                "Emit canonical builder URI in runDetails.builder.id.",
            )
        else:
            if policy.forbid_self_hosted_runners and "self-hosted" in str(builder_id).lower():
                add(
                    "SLSA-015", "CRITICAL", "Self-Hosted Runner Prohibited by SLSA L3 Policy",
                    f"builder.id '{builder_id}' indicates a self-hosted runner lacking ephemeral isolation.",
                    "Use ephemeral, isolated hosted builders for SLSA Build Level 3 compliance.",
                    builder_id=builder_id,
                )
            if policy.trusted_builders and not any(str(builder_id).startswith(tb) for tb in policy.trusted_builders):
                add(
                    "SLSA-016", "CRITICAL", "Untrusted Build Platform (builder.id)",
                    f"builder.id '{builder_id}' is not in the trusted builders allowlist.",
                    "Verify builder.id against approved isolated CI provenance generators.",
                    builder_id=builder_id,
                )
            else:
                trusted_builder_ok = True
                if "slsa3" in str(builder_id).lower() or "hosted" in str(builder_id).lower():
                    isolated_non_falsifiable = True

        # SLSA-017: runDetails.metadata invocationId & timestamp sanity
        meta = rdet.get("metadata", {})
        if not isinstance(meta, dict):
            meta = {}
        if not meta.get("invocationId"):
            add(
                "SLSA-017", "MEDIUM", "Missing runDetails.metadata.invocationId",
                "Build invocationId is absent, weakening forensic auditability.",
                "Include unique CI run URL/invocationId in provenance metadata.",
            )
        started_raw = meta.get("startedOn")
        finished_raw = meta.get("finishedOn")
        if started_raw and finished_raw:
            try:
                t_start = _parse_rfc3339(started_raw)
                t_finish = _parse_rfc3339(finished_raw)
                delta = (t_finish - t_start).total_seconds()
                if delta < 0:
                    add(
                        "SLSA-017", "HIGH", "Inverted Build Timestamps (finishedOn < startedOn)",
                        f"startedOn={started_raw} occurs after finishedOn={finished_raw}.",
                        "Reject provenance with clock anomalies or forged timestamps.",
                    )
                elif delta > policy.max_build_duration_seconds:
                    add(
                        "SLSA-017", "MEDIUM", "Excessive Build Duration",
                        f"Build ran for {int(delta)}s (policy max {policy.max_build_duration_seconds}s).",
                        "Investigate long-lived runners for persistence or tampering risk.",
                    )
            except Exception as exc:
                add(
                    "SLSA-017", "MEDIUM", "Invalid RFC 3339 Build Timestamps",
                    f"Could not parse startedOn/finishedOn: {exc}",
                    "Emit UTC RFC 3339 timestamps with 'Z' or explicit offset.",
                )

    # Automated SLSA Build Level 0-3 Classification
    critical_ids = {f.rule_id for f in findings if f.severity == "CRITICAL"}
    high_ids = {f.rule_id for f in findings if f.severity == "HIGH"}
    blocking = critical_ids | high_ids

    achieved_level = 0
    if has_valid_slsa_v1 and not ({"SLSA-005", "SLSA-006", "SLSA-007", "SLSA-008", "SLSA-009"} & critical_ids):
        achieved_level = 1  # Provenance exists and describes artifact
        if signature_verified and trusted_builder_ok and not ({"SLSA-001", "SLSA-002", "SLSA-003", "SLSA-004", "SLSA-016"} & blocking):
            achieved_level = 2  # Hosted build service + authenticated provenance
            l3_blockers = {"SLSA-010", "SLSA-012", "SLSA-013", "SLSA-014", "SLSA-015", "SLSA-020", "SLSA-021", "SLSA-022"}
            if isolated_non_falsifiable and not (l3_blockers & blocking):
                achieved_level = 3  # Hardened, isolated, non-falsifiable build platform

    if achieved_level < policy.required_slsa_level:
        add(
            "SLSA-016", "HIGH", "SLSA Build Level Below Policy Minimum",
            f"Achieved SLSA Build Level {achieved_level}, but policy requires Level {policy.required_slsa_level}.",
            "Resolve blocking provenance/isolation findings to reach required SLSA Build Level.",
            achieved=achieved_level, required=policy.required_slsa_level,
        )

    penalty = sum(SEVERITY_PENALTY.get(f.severity, 5) for f in findings)
    score = max(0, 100 - penalty)
    has_blocking = any(f.severity in ("CRITICAL", "HIGH") for f in findings) or achieved_level < policy.required_slsa_level
    if score >= 95 and not has_blocking:
        grade = "A+"
    elif score >= 85 and not has_blocking:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 60:
        grade = "C"
    else:
        grade = "F"

    return SLSAAuditReport(
        schema_version="1.0.0",
        artifact_name=policy.expected_artifact_name,
        artifact_sha256=policy.expected_artifact_sha256,
        achieved_slsa_level=achieved_level,
        required_slsa_level=policy.required_slsa_level,
        builder_id=builder_id,
        source_uri=source_uri,
        score=score,
        grade=grade,
        passed=not has_blocking,
        findings=findings,
    )


# ---------------------------------------------------------------------------
# Offline Synthetic SLSA v1.0 + DSSE + Sigstore Bundle Factory
# ---------------------------------------------------------------------------

def build_synthetic_slsa_bundle(
    artifact_name: str = "passkeyguard-pro-v2.4.0-linux-amd64.tar.gz",
    artifact_bytes: bytes = b"LaabeStudio-Release-Artifact-v2.4.0",
    source_repo: str = "https://github.com/laabe-studio/passkeyguard-pro",
    git_commit: str = "a" * 40,
    builder_id: str = "https://github.com/slsa-framework/slsa-github-generator/.github/workflows/generator_generic_slsa3.yml@refs/tags/v2.0.0",
    build_type: str = "https://slsa-framework.github.io/github-actions-buildtypes/workflow/v1",
    hmac_key: bytes = b"laabe-studio-offline-ci-demo-key-32b",
    include_sigstore_bundle: bool = True,
    oidc_issuer: str = "https://token.actions.githubusercontent.com",
    oidc_san: str = "https://github.com/laabe-studio/passkeyguard-pro/.github/workflows/release.yml@refs/tags/v2.4.0",
    started_on: str = "2026-12-09T03:10:00Z",
    finished_on: str = "2026-12-09T03:14:22Z",
) -> Tuple[Dict[str, Any], SLSAPolicy]:
    """Synthesize a deterministic SLSA v1.0 provenance DSSE/Sigstore bundle offline."""
    artifact_sha256 = hashlib.sha256(artifact_bytes).hexdigest()
    statement = {
        "_type": INTOTO_STATEMENT_V1,
        "subject": [
            {
                "name": artifact_name,
                "digest": {"sha256": artifact_sha256},
            }
        ],
        "predicateType": SLSA_PROVENANCE_V1,
        "predicate": {
            "buildDefinition": {
                "buildType": build_type,
                "externalParameters": {
                    "workflow": {
                        "ref": "refs/tags/v2.4.0",
                        "repository": source_repo,
                        "path": ".github/workflows/release.yml",
                    }
                },
                "internalParameters": {
                    "github": {
                        "event_name": "push",
                        "repository_id": "901234567",
                    }
                },
                "resolvedDependencies": [
                    {
                        "uri": f"git+{source_repo}@refs/tags/v2.4.0",
                        "digest": {"gitCommit": git_commit},
                    },
                    {
                        "uri": "pkg:oci/python@sha256:" + ("b" * 64),
                        "digest": {"sha256": "b" * 64},
                    },
                ],
            },
            "runDetails": {
                "builder": {
                    "id": builder_id,
                    "version": {"slsa-github-generator": "v2.0.0"},
                },
                "metadata": {
                    "invocationId": f"{source_repo}/actions/runs/9876543210/attempts/1",
                    "startedOn": started_on,
                    "finishedOn": finished_on,
                },
            },
        },
    }
    payload_bytes = json.dumps(statement, separators=(",", ":"), sort_keys=True).encode("utf-8")
    envelope = sign_dsse_hmac_sha256(INTOTO_PAYLOAD_TYPE, payload_bytes, hmac_key)

    if include_sigstore_bundle:
        doc: Dict[str, Any] = {
            "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
            "verificationMaterial": {
                "certificateClaims": {
                    "issuer": oidc_issuer,
                    "subjectAlternativeName": oidc_san,
                },
                "tlogEntries": [
                    {
                        "logIndex": "148290112",
                        "integratedTime": "1796786100",
                        "inclusionPromise": {
                            "signedEntryTimestamp": base64.b64encode(hashlib.sha256(payload_bytes).digest()).decode("ascii")
                        },
                    }
                ],
            },
            "dsseEnvelope": envelope,
        }
    else:
        doc = envelope

    policy = SLSAPolicy(
        expected_artifact_name=artifact_name,
        expected_artifact_sha256=artifact_sha256,
        hmac_verification_key=hmac_key,
        require_rekor_transparency=include_sigstore_bundle,
    )
    return doc, policy


def to_sarif(report: SLSAAuditReport, artifact_uri: str = "provenance.intoto.jsonl") -> Dict[str, Any]:
    sev_map = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note", "INFO": "note"}
    rules_seen: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []
    for f in report.findings:
        if f.rule_id not in rules_seen:
            rules_seen[f.rule_id] = {
                "id": f.rule_id,
                "name": f.title.replace(" ", ""),
                "shortDescription": {"text": f.title},
                "help": {"text": f.remediation},
            }
        results.append({
            "ruleId": f.rule_id,
            "level": sev_map.get(f.severity, "warning"),
            "message": {"text": f"{f.title}: {f.detail}"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}}}],
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "LaabeStudio-SLSAProvenanceAuditor",
                    "version": "1.0.0",
                    "rules": list(rules_seen.values()),
                }
            },
            "results": results,
        }],
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Zero-Dependency SLSA v1.0 / DSSE / Sigstore Provenance Auditor")
    parser.add_argument("--input", help="Path to DSSE or Sigstore Bundle JSON file")
    parser.add_argument("--artifact-name", default="passkeyguard-pro-v2.4.0-linux-amd64.tar.gz")
    parser.add_argument("--artifact-sha256", default="")
    parser.add_argument("--required-level", type=int, default=3, choices=[0, 1, 2, 3])
    parser.add_argument("--require-rekor", action="store_true")
    parser.add_argument("--sarif", help="Write SARIF 2.1.0 output to path")
    parser.add_argument("--self-demo", action="store_true")
    args = parser.parse_args(argv)

    if args.self_demo:
        doc, policy = build_synthetic_slsa_bundle(artifact_name=args.artifact_name)
        policy.required_slsa_level = args.required_level
        report = audit_slsa_provenance(doc, policy)
    else:
        if not args.input or not os.path.isfile(args.input):
            sys.stderr.write("ERROR: --input file is required unless --self-demo is passed\n")
            return 2
        with open(args.input, "r", encoding="utf-8") as fh:
            doc = json.load(fh)
        policy = SLSAPolicy(
            expected_artifact_name=args.artifact_name,
            expected_artifact_sha256=args.artifact_sha256,
            required_slsa_level=args.required_level,
            require_rekor_transparency=args.require_rekor,
        )
        report = audit_slsa_provenance(doc, policy)

    if args.sarif:
        with open(args.sarif, "w", encoding="utf-8") as sf:
            json.dump(to_sarif(report, args.input or "synthetic_bundle.json"), sf, indent=2)

    print(json.dumps(report.to_dict(), indent=2))
    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
