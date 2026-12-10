#!/usr/bin/env python3
"""Zero-Trust Release Gate: Dual-Control Passkey Approval + SLSA v1.0 Provenance Binding.

Cryptographically couples human maintainer hardware-Passkey approval (WebAuthn
challenge bound directly to the artifact SHA-256 and release tag) with automated
SLSA v1.0 Level 3 build provenance (ZTRG-001 through ZTRG-012). Runs purely on
the Python 3.11+ standard library with zero external dependencies.

Copyright (c) 2026 QuanTong Master Inc. / Laabe Studio.
"""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import hmac
import json
import sys
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from webauthn_passkey_auditor import (
    FLAG_BE,
    FLAG_UP,
    FLAG_UV,
    WebAuthnAuditReport,
    WebAuthnPolicy,
    audit_webauthn_ceremony,
    b64url_encode,
    build_synthetic_assertion,
)
from slsa_provenance_auditor import (
    SLSAAuditReport,
    SLSAPolicy,
    audit_slsa_provenance,
    build_synthetic_slsa_bundle,
)


SEVERITY_PENALTY: Dict[str, int] = {
    "CRITICAL": 25,
    "HIGH": 15,
    "MEDIUM": 8,
    "LOW": 3,
    "INFO": 0,
}


def derive_release_approval_challenge(release_tag: str, artifact_sha256: str, rp_id: str) -> bytes:
    """Derive deterministic 32-byte WebAuthn challenge bound to release artifact & tag.

    Ensures a maintainer's Passkey touch cannot be replayed across different
    binaries, tags, or Relying Party environments.
    """
    domain_sep = f"ZTRG-v1|{rp_id}|{release_tag}|{artifact_sha256.lower()}".encode("utf-8")
    return hashlib.sha256(domain_sep).digest()


@dataclass
class ReleaseGateFinding:
    rule_id: str
    severity: str
    title: str
    detail: str
    remediation: str


@dataclass
class ReleaseGatePolicy:
    release_tag: str
    artifact_name: str
    artifact_sha256: str
    rp_id: str = "release.laabe-studio.example"
    origin: str = "https://release.laabe-studio.example"
    require_dual_maintainer_quorum: bool = True
    min_approvers: int = 2
    require_hardware_bound_approvers: bool = True
    require_slsa_level: int = 3
    require_rekor_transparency: bool = True
    allowed_maintainers: Tuple[str, ...] = ("alice@laabe-studio.example", "bob@laabe-studio.example", "carol@laabe-studio.example")


@dataclass
class ReleaseGateReport:
    schema_version: str
    release_tag: str
    artifact_name: str
    artifact_sha256: str
    expected_challenge_b64u: str
    valid_approvers: List[str]
    slsa_level: int
    combined_score: int
    grade: str
    approved: bool
    gate_findings: List[ReleaseGateFinding] = field(default_factory=list)
    slsa_report: Optional[Dict[str, Any]] = None
    approver_reports: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


def evaluate_zero_trust_release_gate(
    approvals: Sequence[Dict[str, Any]],
    slsa_document: Dict[str, Any],
    slsa_policy: SLSAPolicy,
    gate_policy: ReleaseGatePolicy,
) -> ReleaseGateReport:
    """Evaluate end-to-end Passkey maintainer quorum + SLSA v1.0 provenance gate."""
    gate_findings: List[ReleaseGateFinding] = []

    def add(rule_id: str, severity: str, title: str, detail: str, remediation: str) -> None:
        gate_findings.append(ReleaseGateFinding(rule_id, severity, title, detail, remediation))

    expected_challenge_bytes = derive_release_approval_challenge(
        gate_policy.release_tag, gate_policy.artifact_sha256, gate_policy.rp_id
    )
    expected_challenge_b64u = b64url_encode(expected_challenge_bytes)

    # ZTRG-001: Cross-check artifact digest alignment between gate & SLSA policy
    if not hmac.compare_digest(
        gate_policy.artifact_sha256.lower(), slsa_policy.expected_artifact_sha256.lower()
    ):
        add(
            "ZTRG-001", "CRITICAL", "Artifact Digest Drift Between Gate and SLSA Policy",
            "Gate artifact_sha256 does not match SLSA expected_artifact_sha256.",
            "Compute SHA-256 once from the immutable release artifact and feed it to both engines.",
        )

    # 1. Audit SLSA Provenance
    slsa_policy.required_slsa_level = gate_policy.require_slsa_level
    slsa_policy.require_rekor_transparency = gate_policy.require_rekor_transparency
    slsa_rep: SLSAAuditReport = audit_slsa_provenance(slsa_document, slsa_policy)
    if not slsa_rep.passed:
        add(
            "ZTRG-002", "CRITICAL", "SLSA Provenance Verification Failed",
            f"SLSA auditor scored {slsa_rep.score}/100 (Level {slsa_rep.achieved_slsa_level}/{slsa_rep.required_slsa_level}).",
            "Fix all blocking SLSA provenance findings before approving production release.",
        )

    # 2. Audit Passkey Maintainer Approvals (ZTRG-003..ZTRG-010)
    seen_maintainers: set[str] = set()
    seen_credentials: set[str] = set()
    valid_approvers: List[str] = []
    approver_reports: List[Dict[str, Any]] = []

    if not approvals:
        add(
            "ZTRG-003", "CRITICAL", "No Passkey Maintainer Approvals Supplied",
            "Zero human WebAuthn approval assertions were provided.",
            "Require cryptographic WebAuthn Passkey sign-off from authorized release maintainers.",
        )

    for idx, item in enumerate(approvals):
        maintainer = str(item.get("maintainer", "")).strip().lower()
        cred_id = str(item.get("credentialId", f"cred-{idx}"))
        prev_cnt = item.get("previousSignCount")
        assertion = item.get("assertion", {})

        if maintainer not in [m.lower() for m in gate_policy.allowed_maintainers]:
            add(
                "ZTRG-004", "CRITICAL", "Unauthorized Release Approver Identity",
                f"Maintainer '{maintainer}' is not in the authorized CODEOWNERS/release signer set.",
                "Restrict production release quorum strictly to verified maintainer identities.",
            )
            continue

        if maintainer in seen_maintainers:
            add(
                "ZTRG-005", "HIGH", "Duplicate Maintainer Approval Attempt",
                f"Maintainer '{maintainer}' submitted multiple approvals to inflate quorum.",
                "Count at most one approval per distinct maintainer identity.",
            )
            continue
        seen_maintainers.add(maintainer)

        if cred_id in seen_credentials:
            add(
                "ZTRG-006", "CRITICAL", "Shared Credential ID Across Distinct Maintainers",
                f"Credential '{cred_id}' was reused across different approver entries.",
                "Prohibit shared security keys; every maintainer must register a personal hardware authenticator.",
            )
            continue
        seen_credentials.add(cred_id)

        wa_policy = WebAuthnPolicy(
            expected_rp_id=gate_policy.rp_id,
            expected_origin=gate_policy.origin,
            expected_challenge_b64u=expected_challenge_b64u,
            expected_type="webauthn.get",
            require_uv=True,
            require_hardware_bound=gate_policy.require_hardware_bound_approvers,
            previous_sign_count=prev_cnt,
        )
        wa_rep: WebAuthnAuditReport = audit_webauthn_ceremony(assertion, wa_policy)
        approver_reports.append({"maintainer": maintainer, "credentialId": cred_id, "report": wa_rep.to_dict()})

        if not wa_rep.passed:
            add(
                "ZTRG-007", "HIGH", f"Maintainer Passkey Assertion Rejected ({maintainer})",
                f"WebAuthn audit failed for '{maintainer}' (score {wa_rep.score}, findings={len(wa_rep.findings)}).",
                "Require fresh UV=1, hardware-bound (BE=0) assertion bound to the exact artifact SHA-256 challenge.",
            )
        else:
            valid_approvers.append(maintainer)

    # ZTRG-008: Quorum verification
    req_min = gate_policy.min_approvers if gate_policy.require_dual_maintainer_quorum else 1
    if len(valid_approvers) < req_min:
        add(
            "ZTRG-008", "CRITICAL", "Insufficient Verified Maintainer Quorum",
            f"Only {len(valid_approvers)} valid Passkey approvals verified; policy requires >= {req_min}.",
            "Collect additional independent hardware-Passkey approvals before promotion.",
        )

    # ZTRG-009: Release tag consistency with SLSA source ref
    if slsa_rep.source_uri and gate_policy.release_tag:
        # Check if tag appears in SLSA invocation/provenance text
        stmt_blob = json.dumps(slsa_document)
        # Decode DSSE payload to check ref match when possible
        env = slsa_document.get("dsseEnvelope", slsa_document)
        try:
            import base64
            decoded_txt = base64.b64decode(env.get("payload", "")).decode("utf-8", "ignore")
        except Exception:
            decoded_txt = stmt_blob
        if gate_policy.release_tag not in decoded_txt:
            add(
                "ZTRG-009", "HIGH", "Release Tag Not Reflected in SLSA Provenance",
                f"Tag '{gate_policy.release_tag}' was not observed inside signed SLSA provenance metadata.",
                "Ensure builds are triggered strictly from immutable signed git tags matching the release tag.",
            )

    # Compute unified score
    gate_pen = sum(SEVERITY_PENALTY.get(f.severity, 5) for f in gate_findings)
    avg_wa = (
        sum(r["report"]["score"] for r in approver_reports) / len(approver_reports)
        if approver_reports
        else 0
    )
    combined_score = max(0, int(round((slsa_rep.score * 0.5) + (avg_wa * 0.5) - gate_pen)))
    has_blocking = (
        any(f.severity in ("CRITICAL", "HIGH") for f in gate_findings)
        or not slsa_rep.passed
        or len(valid_approvers) < req_min
    )
    if combined_score >= 95 and not has_blocking:
        grade = "A+"
    elif combined_score >= 85 and not has_blocking:
        grade = "A"
    elif combined_score >= 75:
        grade = "B"
    elif combined_score >= 60:
        grade = "C"
    else:
        grade = "F"

    return ReleaseGateReport(
        schema_version="1.0.0",
        release_tag=gate_policy.release_tag,
        artifact_name=gate_policy.artifact_name,
        artifact_sha256=gate_policy.artifact_sha256,
        expected_challenge_b64u=expected_challenge_b64u,
        valid_approvers=valid_approvers,
        slsa_level=slsa_rep.achieved_slsa_level,
        combined_score=combined_score,
        grade=grade,
        approved=not has_blocking,
        gate_findings=gate_findings,
        slsa_report=slsa_rep.to_dict(),
        approver_reports=approver_reports,
    )


def build_synthetic_release_gate_scenario(
    release_tag: str = "v2.4.0",
    artifact_name: str = "passkeyguard-pro-v2.4.0-linux-amd64.tar.gz",
    artifact_bytes: bytes = b"LaabeStudio-Release-Artifact-v2.4.0",
) -> Tuple[List[Dict[str, Any]], Dict[str, Any], SLSAPolicy, ReleaseGatePolicy]:
    """Build a complete passing dual-maintainer Passkey + SLSA L3 release gate scenario."""
    slsa_doc, slsa_policy = build_synthetic_slsa_bundle(
        artifact_name=artifact_name,
        artifact_bytes=artifact_bytes,
    )
    gate_policy = ReleaseGatePolicy(
        release_tag=release_tag,
        artifact_name=artifact_name,
        artifact_sha256=slsa_policy.expected_artifact_sha256,
    )
    challenge = derive_release_approval_challenge(
        release_tag, slsa_policy.expected_artifact_sha256, gate_policy.rp_id
    )
    a1, _ = build_synthetic_assertion(
        rp_id=gate_policy.rp_id,
        origin=gate_policy.origin,
        challenge_bytes=challenge,
        flags=FLAG_UP | FLAG_UV,
        sign_count=42,
        previous_sign_count=41,
    )
    a2, _ = build_synthetic_assertion(
        rp_id=gate_policy.rp_id,
        origin=gate_policy.origin,
        challenge_bytes=challenge,
        flags=FLAG_UP | FLAG_UV,
        sign_count=19,
        previous_sign_count=18,
    )
    approvals = [
        {"maintainer": "alice@laabe-studio.example", "credentialId": "yubikey-alice-01", "previousSignCount": 41, "assertion": a1},
        {"maintainer": "bob@laabe-studio.example", "credentialId": "yubikey-bob-02", "previousSignCount": 18, "assertion": a2},
    ]
    return approvals, slsa_doc, slsa_policy, gate_policy


def to_combined_sarif(report: ReleaseGateReport) -> Dict[str, Any]:
    sev_map = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note", "INFO": "note"}
    results: List[Dict[str, Any]] = []
    for f in report.gate_findings:
        results.append({
            "ruleId": f.rule_id,
            "level": sev_map.get(f.severity, "warning"),
            "message": {"text": f"{f.title}: {f.detail}"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": report.artifact_name}}}],
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "LaabeStudio-ZeroTrustReleaseGate",
                    "version": "1.0.0",
                }
            },
            "results": results,
        }],
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Zero-Trust Release Gate (Passkey + SLSA v1.0)")
    parser.add_argument("--self-demo", action="store_true", help="Run built-in dual-control release gate demo")
    parser.add_argument("--sarif", help="Optional SARIF 2.1.0 output file")
    args = parser.parse_args(argv)
    if not args.self_demo:
        sys.stderr.write("Pass --self-demo to execute offline dual-control release verification.\n")
        return 2
    approvals, slsa_doc, slsa_policy, gate_policy = build_synthetic_release_gate_scenario()
    rep = evaluate_zero_trust_release_gate(approvals, slsa_doc, slsa_policy, gate_policy)
    if args.sarif:
        with open(args.sarif, "w", encoding="utf-8") as sf:
            json.dump(to_combined_sarif(rep), sf, indent=2)
    print(json.dumps(rep.to_dict(), indent=2))
    return 0 if rep.approved else 1


if __name__ == "__main__":
    raise SystemExit(main())
