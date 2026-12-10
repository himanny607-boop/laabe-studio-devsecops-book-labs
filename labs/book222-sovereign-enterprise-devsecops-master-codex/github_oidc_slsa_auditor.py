"""Domain 2 Auditor: GitHub Actions Ephemeral OIDC Federation, SHA-Pinned Actions,
Script-Injection Defense, SLSA Build Level 3 Isolated Builders, Sigstore Cosign,
Rekor Transparency Logs, and Immutable Artifact Registry Admission Gates.

Implements 12 deterministic rules: SLSA-L3-001 through SLSA-L3-012.
Zero third-party dependencies. Compatible with Python 3.11+.
"""

from __future__ import annotations

import re
from typing import Any

from core_engine import (
    FW_EU_AI_ACT,
    FW_EU_DORA,
    FW_EU_NIS2,
    FW_ISO27001,
    FW_PCI_DSS,
    FW_SOC2,
    Finding,
    FrameworkControl,
    Severity,
)

DOMAIN_NAME = "GITHUB_OIDC_SLSA_L3"

STATIC_CLOUD_SECRET_PATTERNS = re.compile(
    r"(AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|GCP_SA_KEY|GOOGLE_CREDENTIALS|"
    r"AZURE_CREDENTIALS|CLOUDFLARE_API_KEY|STATIC_DEPLOY_TOKEN)",
    re.IGNORECASE,
)
COMMIT_SHA_RE = re.compile(r"@[0-9a-fA-F]{40}$")
UNTRUSTED_EXPR_RE = re.compile(
    r"\$\{\{\s*github\.event\.(issue\.title|issue\.body|pull_request\.title|pull_request\.body|"
    r"comment\.body|review\.body|head_commit\.message|commits\[\d+\]\.message)|"
    r"\$\{\{\s*github\.head_ref\s*\}\}",
    re.IGNORECASE,
)
IMMUTABLE_DIGEST_RE = re.compile(r"@sha256:[0-9a-fA-F]{64}$")


def audit_github_oidc_slsa(config: dict[str, Any]) -> list[Finding]:
    """Audit GitHub Actions workflows, OIDC trust policies, SLSA L3 provenance, and Cosign/Rekor gates."""
    findings: list[Finding] = []
    section = config.get("github_oidc_slsa", config)
    file_path = str(section.get("source_file", ".github/workflows/sovereign-release.yml"))

    workflows = section.get("workflows", [])
    oidc_policies = section.get("oidc_trust_policies", [])
    slsa_release = section.get("slsa_release", {})
    registry_gate = section.get("registry_admission", {})

    # SLSA-L3-001, 003, 004, 005, 006 per workflow
    for idx, wf in enumerate(workflows, start=1):
        wf_name = str(wf.get("name", f"workflow-{idx}"))
        wf_file = str(wf.get("path", file_path))
        secrets_referenced = [str(s) for s in wf.get("secrets_referenced", [])]
        permissions = wf.get("permissions", {})
        uses_actions = [str(u) for u in wf.get("uses", [])]
        run_scripts = [str(r) for r in wf.get("run_scripts", [])]
        triggers = [str(t) for t in wf.get("triggers", [])]
        uses_oidc = bool(wf.get("uses_oidc_federation", False))
        runner_type = str(wf.get("runner_type", "github-hosted")).lower()
        runner_ephemeral = bool(wf.get("runner_ephemeral", True))
        checks_out_pr_head = bool(wf.get("checks_out_untrusted_pr_head", False))

        # SLSA-L3-001: Static long-lived cloud secrets instead of ephemeral OIDC
        static_secrets = [s for s in secrets_referenced if STATIC_CLOUD_SECRET_PATTERNS.search(s)]
        if static_secrets or (bool(wf.get("deploys_to_cloud", False)) and not uses_oidc):
            findings.append(
                Finding(
                    rule_id="SLSA-L3-001",
                    domain=DOMAIN_NAME,
                    title="Static Long-Lived Cloud Credentials Used Instead of Ephemeral GitHub OIDC",
                    severity=Severity.CRITICAL,
                    resource=f"workflow/{wf_name}",
                    message=(
                        f"Workflow '{wf_name}' references static cloud credentials {static_secrets} "
                        f"or deploys without ephemeral OIDC federation (uses_oidc={uses_oidc})."
                    ),
                    remediation=(
                        "Delete long-lived cloud keys from GitHub Secrets, configure job-level "
                        "'permissions: { id-token: write, contents: read }', and exchange short-lived OIDC JWTs."
                    ),
                    file_path=wf_file,
                    line=idx * 10,
                    frameworks=(
                        FrameworkControl(FW_SOC2, "CC6.1", "Eliminate static privileged credentials"),
                        FrameworkControl(FW_ISO27001, "A.5.17", "Authentication information lifecycle management"),
                        FrameworkControl(FW_EU_DORA, "Art.9(4)(c)", "Strict identity and access governance"),
                        FrameworkControl(FW_PCI_DSS, "Req.8.2", "Strong credential management for CI/CD identities"),
                    ),
                )
            )

        # SLSA-L3-003: Overbroad top-level workflow permissions
        broad_perms = False
        if isinstance(permissions, str) and permissions.lower() in {"write-all", "write"}:
            broad_perms = True
        elif isinstance(permissions, dict):
            if not permissions:
                broad_perms = True
            else:
                write_scopes = [k for k, v in permissions.items() if str(v).lower() == "write"]
                if len(write_scopes) > 2 or "contents" in write_scopes and bool(wf.get("top_level_permissions", True)):
                    broad_perms = True
        if broad_perms:
            findings.append(
                Finding(
                    rule_id="SLSA-L3-003",
                    domain=DOMAIN_NAME,
                    title="Overbroad Top-Level GitHub Actions GITHUB_TOKEN Permissions",
                    severity=Severity.HIGH,
                    resource=f"workflow/{wf_name}",
                    message=(
                        f"Workflow '{wf_name}' declares overly permissive or unspecified top-level "
                        f"permissions ({permissions})."
                    ),
                    remediation=(
                        "Set top-level 'permissions: {}' (or 'contents: read') and grant narrow write scopes "
                        "(e.g., 'id-token: write', 'attestations: write') strictly on individual jobs."
                    ),
                    file_path=wf_file,
                    line=idx * 10 + 2,
                    frameworks=(
                        FrameworkControl(FW_SOC2, "CC6.3", "Least-privilege CI/CD token authorization"),
                        FrameworkControl(FW_ISO27001, "A.8.2", "Privileged access rights restriction"),
                        FrameworkControl(FW_EU_NIS2, "Art.21(2)(i)", "Access control and pipeline least privilege"),
                    ),
                )
            )

        # SLSA-L3-004: Unpinned mutable GitHub Actions (@v4 / @main instead of 40-hex commit SHA)
        unpinned = [
            act for act in uses_actions
            if not act.startswith("./") and not act.startswith("docker://") and not COMMIT_SHA_RE.search(act)
        ]
        if unpinned:
            findings.append(
                Finding(
                    rule_id="SLSA-L3-004",
                    domain=DOMAIN_NAME,
                    title="Mutable Third-Party GitHub Actions Reference Not Pinned to 40-Hex Commit SHA",
                    severity=Severity.HIGH,
                    resource=f"workflow/{wf_name}",
                    message=(
                        f"Workflow '{wf_name}' invokes mutable action tags/branches: {', '.join(unpinned)}."
                    ),
                    remediation=(
                        "Pin every third-party GitHub Action to its full 40-character immutable Git commit SHA "
                        "(e.g., actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11 # v4.1.1)."
                    ),
                    file_path=wf_file,
                    line=idx * 10 + 4,
                    frameworks=(
                        FrameworkControl(FW_EU_NIS2, "Art.21(2)(d)", "Software supply-chain integrity controls"),
                        FrameworkControl(FW_EU_DORA, "Art.28", "Third-party ICT dependency risk mitigation"),
                        FrameworkControl(FW_ISO27001, "A.5.21", "Managing information security in ICT supply chain"),
                    ),
                )
            )

        # SLSA-L3-005: Expression script-injection in run: blocks
        injected_scripts = [s for s in run_scripts if UNTRUSTED_EXPR_RE.search(s)]
        if injected_scripts:
            findings.append(
                Finding(
                    rule_id="SLSA-L3-005",
                    domain=DOMAIN_NAME,
                    title="GitHub Actions Untrusted Expression Script-Injection Vector in Shell Step",
                    severity=Severity.CRITICAL,
                    resource=f"workflow/{wf_name}",
                    message=(
                        f"Workflow '{wf_name}' interpolates attacker-controlled GitHub context directly into "
                        f"a shell 'run:' block ({len(injected_scripts)} vulnerable step(s))."
                    ),
                    remediation=(
                        "Pass untrusted GitHub event fields exclusively through intermediate 'env:' variables "
                        "and quote them safely (\"$UNTRUSTED_TITLE\") instead of raw ${{ ... }} shell interpolation."
                    ),
                    file_path=wf_file,
                    line=idx * 10 + 6,
                    frameworks=(
                        FrameworkControl(FW_PCI_DSS, "Req.6.2.4", "Prevent command injection in build automation"),
                        FrameworkControl(FW_SOC2, "CC8.1", "Protect build pipelines against unauthorized code execution"),
                        FrameworkControl(FW_ISO27001, "A.8.28", "Secure development and command sanitization"),
                    ),
                )
            )

        # SLSA-L3-006: Unsafe pull_request_target or persistent self-hosted runner
        pwn_request = "pull_request_target" in triggers and checks_out_pr_head
        persistent_self_hosted = runner_type == "self-hosted" and not runner_ephemeral
        if pwn_request or persistent_self_hosted:
            findings.append(
                Finding(
                    rule_id="SLSA-L3-006",
                    domain=DOMAIN_NAME,
                    title="Unisolated Persistent Self-Hosted Runner or Vulnerable pull_request_target Checkout",
                    severity=Severity.CRITICAL,
                    resource=f"workflow/{wf_name}",
                    message=(
                        f"Workflow '{wf_name}' exposes runner isolation risk "
                        f"(pwn_request={pwn_request}, persistent_self_hosted={persistent_self_hosted})."
                    ),
                    remediation=(
                        "Never checkout untrusted PR head code inside 'pull_request_target' workflows, "
                        "and provision strictly ephemeral single-use microVM runners (e.g., ARC ephemeral pods)."
                    ),
                    file_path=wf_file,
                    line=idx * 10 + 8,
                    frameworks=(
                        FrameworkControl(FW_EU_DORA, "Art.9(2)", "Isolated build execution environments"),
                        FrameworkControl(FW_ISO27001, "A.8.25", "Secure development lifecycle isolation"),
                        FrameworkControl(FW_SOC2, "CC6.6", "Prevent lateral movement across CI/CD build runners"),
                    ),
                )
            )

    # SLSA-L3-002: OIDC Trust Policy Subject Claim Pinning
    for idx, pol in enumerate(oidc_policies, start=1):
        role_name = str(pol.get("role_name", f"oidc-role-{idx}"))
        sub_claims = [str(c) for c in pol.get("allowed_sub_claims", [])]
        aud = str(pol.get("audience", ""))
        weak_sub = (
            not sub_claims
            or any(c.strip() in {"*", "repo:*", "repo:*/*"} or c.endswith(":*") for c in sub_claims)
            or not any(":environment:" in c or ":ref:refs/heads/" in c or ":ref:refs/tags/" in c for c in sub_claims)
        )
        if weak_sub or not aud:
            findings.append(
                Finding(
                    rule_id="SLSA-L3-002",
                    domain=DOMAIN_NAME,
                    title="GitHub OIDC Trust Policy Missing Strict Repository, Environment, or Ref Pinning",
                    severity=Severity.CRITICAL,
                    resource=f"oidc-role/{role_name}",
                    message=(
                        f"OIDC trust role '{role_name}' allows wildcard or unpinned subject claims "
                        f"{sub_claims} (audience='{aud or 'missing'}')."
                    ),
                    remediation=(
                        "Pin cloud IAM trust conditions to exact 'repo:<org>/<repo>:environment:production' "
                        "or protected tag refs and verify 'aud' matches the exact STS/Cloudflare audience."
                    ),
                    file_path=file_path,
                    line=150 + idx,
                    frameworks=(
                        FrameworkControl(FW_SOC2, "CC6.1", "Strict federated identity trust boundaries"),
                        FrameworkControl(FW_ISO27001, "A.5.15", "Access control policy for external federation"),
                        FrameworkControl(FW_PCI_DSS, "Req.7.2", "Restrict cloud role assumption by exact subject claim"),
                        FrameworkControl(FW_EU_NIS2, "Art.21(2)(i)", "Strong identity federation scoping"),
                    ),
                )
            )

    # SLSA-L3-007..010: SLSA Build Level 3 Isolated Builder, Provenance, Cosign & Rekor
    if slsa_release:
        rel_name = str(slsa_release.get("pipeline_name", "sovereign-release"))
        isolated_builder = bool(slsa_release.get("isolated_reusable_builder", False))
        slsa_level = int(slsa_release.get("slsa_build_level", 0))
        provenance_signed = bool(slsa_release.get("in_toto_provenance_v1_signed", False))
        cosign_keyless = bool(slsa_release.get("sigstore_cosign_keyless", False))
        static_signing_key = bool(slsa_release.get("static_cosign_private_key_in_secret", False))
        rekor_enforced = bool(slsa_release.get("rekor_transparency_log_verified", False))
        issuer_pinned = bool(slsa_release.get("cosign_certificate_oidc_issuer_pinned", False))

        # SLSA-L3-007: Isolated SLSA Build Level 3 Builder
        if not isolated_builder or slsa_level < 3:
            findings.append(
                Finding(
                    rule_id="SLSA-L3-007",
                    domain=DOMAIN_NAME,
                    title="SLSA Build Level 3 Isolated Reusable Builder Not Enforced",
                    severity=Severity.HIGH,
                    resource=f"slsa/{rel_name}",
                    message=(
                        f"Release pipeline '{rel_name}' runs at SLSA Build Level {slsa_level} "
                        f"(isolated_reusable_builder={isolated_builder}); Level 3 requires hardened isolated build/provenance separation."
                    ),
                    remediation=(
                        "Delegate artifact compilation and provenance signing to an isolated, immutable "
                        "reusable SLSA Level 3 builder workflow (e.g., slsa-github-generator or GitHub Artifact Attestations)."
                    ),
                    file_path=file_path,
                    line=210,
                    frameworks=(
                        FrameworkControl(FW_EU_NIS2, "Art.21(2)(d)", "Hardened supply-chain build provenance"),
                        FrameworkControl(FW_EU_DORA, "Art.9(3)", "Tamper-resistant software release generation"),
                        FrameworkControl(FW_SOC2, "CC8.1", "Segregation of duties in build and signing"),
                    ),
                )
            )

        # SLSA-L3-008: Non-falsifiable in-toto v1 / SLSA v1.0 Provenance
        if not provenance_signed:
            findings.append(
                Finding(
                    rule_id="SLSA-L3-008",
                    domain=DOMAIN_NAME,
                    title="Non-Falsifiable Signed SLSA v1.0 / in-toto Provenance Attestation Missing",
                    severity=Severity.HIGH,
                    resource=f"slsa/{rel_name}",
                    message=(
                        f"Release pipeline '{rel_name}' publishes artifacts without cryptographically "
                        "signed in-toto v1 / SLSA provenance attestations."
                    ),
                    remediation=(
                        "Generate signed SLSA v1.0 provenance attestations binding source commit SHA, "
                        "builder identity, and artifact SHA-256 digest before registry promotion."
                    ),
                    file_path=file_path,
                    line=215,
                    frameworks=(
                        FrameworkControl(FW_EU_AI_ACT, "Art.12", "Traceable artifact and model build lineage"),
                        FrameworkControl(FW_EU_NIS2, "Art.21(2)(d)", "Verifiable component provenance"),
                        FrameworkControl(FW_ISO27001, "A.8.32", "Change management cryptographic traceability"),
                    ),
                )
            )

        # SLSA-L3-009: Sigstore Cosign Keyless Signing
        if not cosign_keyless or static_signing_key:
            findings.append(
                Finding(
                    rule_id="SLSA-L3-009",
                    domain=DOMAIN_NAME,
                    title="Sigstore Cosign Keyless OIDC Signing Disabled or Static Private Key Stored",
                    severity=Severity.HIGH,
                    resource=f"slsa/{rel_name}",
                    message=(
                        f"Release pipeline '{rel_name}' has sigstore_cosign_keyless={cosign_keyless} "
                        f"and static_cosign_private_key_in_secret={static_signing_key}."
                    ),
                    remediation=(
                        "Adopt Sigstore Cosign keyless signing backed by Fulcio short-lived OIDC certificates "
                        "or HSM-backed sovereign KMS keys; eliminate raw private keys in CI secrets."
                    ),
                    file_path=file_path,
                    line=220,
                    frameworks=(
                        FrameworkControl(FW_ISO27001, "A.8.24", "Cryptographic key protection for artifact signing"),
                        FrameworkControl(FW_SOC2, "CC6.1", "Eliminate extractable static signing keys"),
                        FrameworkControl(FW_PCI_DSS, "Req.6.3", "Code signing integrity for production releases"),
                    ),
                )
            )

        # SLSA-L3-010: Rekor Transparency Log & Certificate Issuer Verification
        if not rekor_enforced or not issuer_pinned:
            findings.append(
                Finding(
                    rule_id="SLSA-L3-010",
                    domain=DOMAIN_NAME,
                    title="Rekor Transparency Log Verification or OIDC Certificate Issuer Pinning Disabled",
                    severity=Severity.HIGH,
                    resource=f"slsa/{rel_name}",
                    message=(
                        f"Release verification for '{rel_name}' skips Rekor inclusion proof ({rekor_enforced}) "
                        f"or lacks strict --certificate-oidc-issuer / --certificate-identity pinning ({issuer_pinned})."
                    ),
                    remediation=(
                        "Require Rekor transparency log verification (no --insecure-ignore-tlog) and pin "
                        "--certificate-oidc-issuer=https://token.actions.githubusercontent.com plus exact workflow URI."
                    ),
                    file_path=file_path,
                    line=225,
                    frameworks=(
                        FrameworkControl(FW_EU_DORA, "Art.10", "Immutable public/private transparency verification"),
                        FrameworkControl(FW_SOC2, "CC7.2", "Detect unauthorized artifact signing attempts"),
                        FrameworkControl(FW_ISO27001, "A.8.15", "Tamper-evident signing log verification"),
                    ),
                )
            )

    # SLSA-L3-011 & SLSA-L3-012: Registry Admission Digest Pinning, SBOM & Protected Release Controls
    if registry_gate:
        reg_name = str(registry_gate.get("registry", "ghcr.io/sovereign-enterprise"))
        images = [str(i) for i in registry_gate.get("deployed_images", [])]
        enforce_digest = bool(registry_gate.get("enforce_sha256_digest", False))
        sbom_attested = bool(registry_gate.get("sbom_attestation_required", False))
        signed_commits_required = bool(registry_gate.get("branch_protection_signed_commits", False))
        dual_review_required = bool(registry_gate.get("dual_reviewer_environment_gate", False))

        mutable_images = [img for img in images if not IMMUTABLE_DIGEST_RE.search(img)]
        # SLSA-L3-011: Mutable image tags instead of immutable @sha256 digests
        if not enforce_digest or mutable_images:
            findings.append(
                Finding(
                    rule_id="SLSA-L3-011",
                    domain=DOMAIN_NAME,
                    title="Container or Artifact Admission Gate Allows Mutable Tags Without SHA-256 Digest",
                    severity=Severity.HIGH,
                    resource=f"registry/{reg_name}",
                    message=(
                        f"Registry admission policy on '{reg_name}' allows mutable tags "
                        f"(enforce_sha256_digest={enforce_digest}, mutable_images={mutable_images})."
                    ),
                    remediation=(
                        "Reject mutable tags (e.g., :latest, :v1.2) at admission control and enforce immutable "
                        "@sha256:<64-hex> digest references verified against Cosign/SLSA attestations."
                    ),
                    file_path=file_path,
                    line=260,
                    frameworks=(
                        FrameworkControl(FW_PCI_DSS, "Req.6.5", "Prevent unauthorized modification of deployed binaries"),
                        FrameworkControl(FW_ISO27001, "A.8.32", "Immutable production artifact deployment"),
                        FrameworkControl(FW_EU_NIS2, "Art.21(2)(d)", "Integrity verification at deployment boundary"),
                    ),
                )
            )

        # SLSA-L3-012: SBOM attestation & protected branch/environment governance
        if not sbom_attested or not signed_commits_required or not dual_review_required:
            findings.append(
                Finding(
                    rule_id="SLSA-L3-012",
                    domain=DOMAIN_NAME,
                    title="Missing SBOM Attestation, Signed Commits, or Dual-Reviewer Production Gate",
                    severity=Severity.MEDIUM if sbom_attested else Severity.HIGH,
                    resource=f"registry/{reg_name}",
                    message=(
                        f"Release governance on '{reg_name}' is incomplete: sbom_attested={sbom_attested}, "
                        f"signed_commits={signed_commits_required}, dual_review={dual_review_required}."
                    ),
                    remediation=(
                        "Attach signed CycloneDX/SPDX SBOM attestations to every release artifact, require "
                        "cryptographically signed Git commits, and mandate two-person review on production environments."
                    ),
                    file_path=file_path,
                    line=270,
                    frameworks=(
                        FrameworkControl(FW_SOC2, "CC8.1", "Dual-reviewer approval and verified change provenance"),
                        FrameworkControl(FW_EU_DORA, "Art.9(4)(e)", "Change control and software bill of materials"),
                        FrameworkControl(FW_EU_AI_ACT, "Art.11", "Technical documentation of third-party software components"),
                        FrameworkControl(FW_ISO27001, "A.8.32", "Formal production release approval controls"),
                    ),
                )
            )

    return findings
