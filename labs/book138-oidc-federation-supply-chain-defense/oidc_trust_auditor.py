#!/usr/bin/env python3
"""Zero-dependency OIDC Federation & Cloud Trust Policy Static Auditor (OIDC-001..OIDC-020).

Audits AWS IAM AssumeRoleWithWebIdentity trust documents, GCP Workload Identity
Federation (WIF) provider configs, Azure AD Federated Identity Credentials,
Kubernetes OIDC issuer specs, and application JWT/JWKS verifier configurations.
Pure Python 3.11+ standard library only.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, asdict
from typing import Any, Dict, List, Optional


@dataclass(frozen=True)
class AuditFinding:
    rule_id: str
    severity: str       # CRITICAL, HIGH, MEDIUM, LOW
    category: str
    title: str
    detail: str
    remediation: str
    file_path: str
    location: str
    cwe: str = "CWE-287"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


KNOWN_CI_ISSUERS = (
    "token.actions.githubusercontent.com",
    "gitlab.com",
    "oidc.circleci.com",
    "app.terraform.io",
    "accounts.google.com",
    "sts.windows.net",
    "login.microsoftonline.com",
)

DANGEROUS_WILD_SUBS = (
    "*",
    "repo:*",
    "repo:*/*",
    "project_path:*",
)


def _as_list(val: Any) -> List[Any]:
    if val is None:
        return []
    return val if isinstance(val, list) else [val]


def _extract_conditions(stmt: Dict[str, Any]) -> Dict[str, Dict[str, List[str]]]:
    out: Dict[str, Dict[str, List[str]]] = {}
    cond = stmt.get("Condition")
    if not isinstance(cond, dict):
        return out
    for op, mapping in cond.items():
        if not isinstance(mapping, dict):
            continue
        op_map: Dict[str, List[str]] = {}
        for k, v in mapping.items():
            op_map[k] = [str(x) for x in _as_list(v)]
        out[op] = op_map
    return out


def audit_aws_oidc_trust(doc: Dict[str, Any], file_path: str = "<memory>") -> List[AuditFinding]:
    """Audit an AWS IAM Role Trust Policy JSON document (OIDC-001..OIDC-012)."""
    findings: List[AuditFinding] = []
    stmts = _as_list(doc.get("Statement"))
    max_session = doc.get("MaxSessionDuration")
    if isinstance(max_session, int) and max_session > 3600:
        findings.append(AuditFinding(
            rule_id="OIDC-009",
            severity="MEDIUM",
            category="oidc-session",
            title="Excessive OIDC IAM Role MaxSessionDuration",
            detail=f"MaxSessionDuration is {max_session}s (> 3600s limit for ephemeral CI/CD OIDC roles).",
            remediation="Set MaxSessionDuration to 3600 seconds (1 hour) or less for federated CI roles.",
            file_path=file_path,
            location="MaxSessionDuration",
            cwe="CWE-613",
        ))

    for idx, stmt in enumerate(stmts):
        if not isinstance(stmt, dict):
            continue
        if str(stmt.get("Effect", "")).lower() != "allow":
            continue
        loc = f"Statement[{idx}]"
        actions = [str(a).lower() for a in _as_list(stmt.get("Action"))]
        principal = stmt.get("Principal")

        # OIDC-001: Wildcard Principal
        if principal == "*" or (isinstance(principal, dict) and any(
            "*" in [str(x) for x in _as_list(v)] for v in principal.values()
        )):
            findings.append(AuditFinding(
                rule_id="OIDC-001",
                severity="CRITICAL",
                category="oidc-trust",
                title="Wildcard Principal in IAM Trust Policy",
                detail="Trust statement grants Principal '*' enabling arbitrary external role assumption.",
                remediation="Restrict Principal.Federated to a specific IAM OIDC provider ARN.",
                file_path=file_path,
                location=loc,
                cwe="CWE-284",
            ))

        is_web_id = any("assumerolewithwebidentity" in a or a == "sts:*" or a == "*" for a in actions)
        fed_principals: List[str] = []
        if isinstance(principal, dict) and "Federated" in principal:
            fed_principals = [str(x) for x in _as_list(principal["Federated"])]
            is_web_id = True

        if not is_web_id:
            continue

        # OIDC-002: Overly broad sts:* action instead of sts:AssumeRoleWithWebIdentity
        if any(a in ("sts:*", "*") for a in actions):
            findings.append(AuditFinding(
                rule_id="OIDC-002",
                severity="HIGH",
                category="oidc-trust",
                title="Overly Broad STS Action in OIDC Trust Policy",
                detail=f"Action list {actions} allows wildcard STS calls instead of sts:AssumeRoleWithWebIdentity.",
                remediation="Restrict Action strictly to 'sts:AssumeRoleWithWebIdentity'.",
                file_path=file_path,
                location=loc,
                cwe="CWE-250",
            ))

        # OIDC-003: Unencrypted HTTP or malformed Federated OIDC Provider ARN
        for fp in fed_principals:
            if fp.startswith("http://") or ":oidc-provider/http://" in fp:
                findings.append(AuditFinding(
                    rule_id="OIDC-003",
                    severity="CRITICAL",
                    category="oidc-transport",
                    title="Unencrypted HTTP OIDC Issuer Provider",
                    detail=f"Federated provider '{fp}' uses cleartext HTTP vulnerable to MITM JWKS spoofing.",
                    remediation="Enforce HTTPS-only OIDC issuers with TLS 1.3 and verified thumbprints.",
                    file_path=file_path,
                    location=loc,
                    cwe="CWE-319",
                ))

        conds = _extract_conditions(stmt)
        all_keys: Dict[str, List[str]] = {}
        like_keys: Dict[str, List[str]] = {}
        for op, kv in conds.items():
            for k, vals in kv.items():
                all_keys.setdefault(k, []).extend(vals)
                if "like" in op.lower():
                    like_keys.setdefault(k, []).extend(vals)

        aud_vals = [v for k, vs in all_keys.items() if k.endswith(":aud") for v in vs]
        sub_vals = [v for k, vs in all_keys.items() if k.endswith(":sub") for v in vs]
        sub_like_vals = [v for k, vs in like_keys.items() if k.endswith(":sub") for v in vs]

        # OIDC-004: Missing audience (:aud) claim validation
        if not aud_vals:
            findings.append(AuditFinding(
                rule_id="OIDC-004",
                severity="HIGH",
                category="oidc-claims",
                title="Missing OIDC Audience (:aud) Condition",
                detail="Trust policy lacks ':aud' condition (e.g., sts.amazonaws.com), permitting confused-deputy token replay.",
                remediation="Require StringEquals on '<issuer>:aud': 'sts.amazonaws.com'.",
                file_path=file_path,
                location=loc,
                cwe="CWE-287",
            ))
        elif any("*" in v for v in aud_vals):
            findings.append(AuditFinding(
                rule_id="OIDC-004",
                severity="HIGH",
                category="oidc-claims",
                title="Wildcard OIDC Audience (:aud) Claim",
                detail=f"Audience condition contains wildcard: {aud_vals}.",
                remediation="Pin ':aud' with StringEquals to 'sts.amazonaws.com' or exact application URI.",
                file_path=file_path,
                location=loc,
                cwe="CWE-287",
            ))

        # OIDC-005: Missing subject (:sub) claim completely
        if not sub_vals:
            findings.append(AuditFinding(
                rule_id="OIDC-005",
                severity="CRITICAL",
                category="oidc-claims",
                title="Missing OIDC Subject (:sub) Claim Restriction",
                detail="Any repository, tenant, or workload on the entire OIDC identity provider can assume this role!",
                remediation="Pin ':sub' to an exact repository and protected branch or deployment environment.",
                file_path=file_path,
                location=loc,
                cwe="CWE-285",
            ))

        # OIDC-006: Unrestricted wildcard subject or org-wide wildcard
        for sv in sub_vals:
            sv_clean = sv.strip()
            if sv_clean in DANGEROUS_WILD_SUBS or re.match(r"^repo:[^/:]+/\*(:.*)?$", sv_clean):
                findings.append(AuditFinding(
                    rule_id="OIDC-006",
                    severity="CRITICAL",
                    category="oidc-claims",
                    title="Overly Permissive Wildcard OIDC Subject Claim",
                    detail=f"Subject pattern '{sv_clean}' allows any repository in the organization or provider to assume this role.",
                    remediation="Scope ':sub' to a single repository and protected ref or environment (e.g., repo:org/app:environment:prod).",
                    file_path=file_path,
                    location=loc,
                    cwe="CWE-285",
                ))
            # OIDC-007: Repo-level wildcard allowing any branch or pull_request
            elif re.match(r"^repo:[^/:]+/[^/:]+:\*$", sv_clean):
                findings.append(AuditFinding(
                    rule_id="OIDC-007",
                    severity="HIGH",
                    category="oidc-claims",
                    title="Unscoped Repository Wildcard Allows Any Branch or PR",
                    detail=f"Subject '{sv_clean}' permits untrusted feature branches and pull_request jobs to assume the cloud role.",
                    remediation="Replace trailing ':*' with ':ref:refs/heads/main' or ':environment:production'.",
                    file_path=file_path,
                    location=loc,
                    cwe="CWE-285",
                ))
            # OIDC-008: Explicit pull_request allowed in trust subject
            if ":pull_request" in sv_clean:
                findings.append(AuditFinding(
                    rule_id="OIDC-008",
                    severity="HIGH",
                    category="oidc-claims",
                    title="OIDC Trust Policy Explicitly Permits pull_request Triggers",
                    detail=f"Subject '{sv_clean}' authorizes untrusted PR workflows to assume federated IAM credentials.",
                    remediation="Restrict cloud-credential roles to protected branches or gated deployment environments.",
                    file_path=file_path,
                    location=loc,
                    cwe="CWE-863",
                ))

        # OIDC-010: StringLike used on :sub without wildcard or with risky trailing/middle wildcards
        for slv in sub_like_vals:
            if "*" in slv and not re.match(r"^repo:[^/:*]+/[^/:*]+:ref:refs/tags/v\d+\.\*$", slv):
                if not any(f.rule_id in ("OIDC-006", "OIDC-007") and f.location == loc for f in findings):
                    findings.append(AuditFinding(
                        rule_id="OIDC-010",
                        severity="MEDIUM",
                        category="oidc-claims",
                        title="StringLike Wildcard Used on OIDC Subject Claim",
                        detail=f"StringLike subject '{slv}' risks prefix/suffix collision bypasses.",
                        remediation="Prefer StringEquals with exact repo + environment or exact protected ref.",
                        file_path=file_path,
                        location=loc,
                        cwe="CWE-285",
                    ))

        # OIDC-011: Missing job_workflow_ref or reusable workflow pinning for GitHub prod roles
        is_github = any("token.actions.githubusercontent.com" in fp for fp in fed_principals) or any(
            "token.actions.githubusercontent.com" in k for k in all_keys
        )
        has_wf_ref = any("job_workflow_ref" in k for k in all_keys)
        if is_github and any(":environment:prod" in v or ":ref:refs/heads/main" in v for v in sub_vals) and not has_wf_ref:
            findings.append(AuditFinding(
                rule_id="OIDC-011",
                severity="LOW",
                category="oidc-hardening",
                title="Production GitHub OIDC Trust Missing job_workflow_ref Pinning",
                detail="Trust policy validates :sub but does not pin job_workflow_ref to an audited release workflow.",
                remediation="Add StringEquals on 'token.actions.githubusercontent.com:job_workflow_ref' when using custom OIDC claim templates.",
                file_path=file_path,
                location=loc,
                cwe="CWE-345",
            ))

        # OIDC-012: Missing aws:SourceAccount / SourceArn when combining cross-account sts:AssumeRole
        if any(a == "sts:assumerole" for a in actions) and not any(
            k.lower() in ("aws:sourceaccount", "aws:sourcearn", "sts:externalid") for k in all_keys
        ):
            findings.append(AuditFinding(
                rule_id="OIDC-012",
                severity="HIGH",
                category="oidc-confused-deputy",
                title="Cross-Account AssumeRole Without ExternalId or SourceAccount",
                detail="Statement mixes sts:AssumeRole without aws:SourceAccount, aws:SourceArn, or sts:ExternalId.",
                remediation="Require sts:ExternalId or aws:SourceAccount to prevent confused-deputy attacks.",
                file_path=file_path,
                location=loc,
                cwe="CWE-441",
            ))

    return findings


def audit_gcp_azure_oidc(doc: Dict[str, Any], file_path: str = "<memory>") -> List[AuditFinding]:
    """Audit GCP Workload Identity Federation (WIF) & Azure Federated Identity JSON/dict specs (OIDC-013..OIDC-016)."""
    findings: List[AuditFinding] = []

    # GCP WIF provider detection
    if "attributeCondition" in doc or "attributeMapping" in doc or "oidc" in doc:
        oidc_cfg = doc.get("oidc", {}) if isinstance(doc.get("oidc"), dict) else {}
        issuer = str(oidc_cfg.get("issuerUri", doc.get("issuerUri", "")))
        attr_cond = str(doc.get("attributeCondition", "")).strip()
        allowed_aud = _as_list(oidc_cfg.get("allowedAudiences", doc.get("allowedAudiences")))

        if issuer.startswith("http://"):
            findings.append(AuditFinding(
                rule_id="OIDC-003",
                severity="CRITICAL",
                category="oidc-transport",
                title="Unencrypted HTTP GCP WIF OIDC Issuer",
                detail=f"GCP WIF issuerUri '{issuer}' uses cleartext HTTP.",
                remediation="Use HTTPS issuerUri (e.g., https://token.actions.githubusercontent.com).",
                file_path=file_path,
                location="oidc.issuerUri",
                cwe="CWE-319",
            ))

        # OIDC-013: Missing attributeCondition in GCP WIF provider
        if not attr_cond:
            findings.append(AuditFinding(
                rule_id="OIDC-013",
                severity="CRITICAL",
                category="oidc-gcp-wif",
                title="GCP Workload Identity Provider Missing attributeCondition",
                detail="Without an attributeCondition CEL filter, ANY identity from the external OIDC issuer can authenticate to the pool.",
                remediation="Add a strict CEL attributeCondition such as \"assertion.repository_owner == 'my-org' && assertion.ref == 'refs/heads/main'\".",
                file_path=file_path,
                location="attributeCondition",
                cwe="CWE-285",
            ))
        elif "==" not in attr_cond and ".startsWith(" not in attr_cond:
            findings.append(AuditFinding(
                rule_id="OIDC-013",
                severity="HIGH",
                category="oidc-gcp-wif",
                title="Weak GCP WIF attributeCondition Without Strict Equality Check",
                detail=f"attributeCondition '{attr_cond}' does not enforce strict equality on org/repo claims.",
                remediation="Enforce exact equality (==) on assertion.repository_owner_id and assertion.repository_id.",
                file_path=file_path,
                location="attributeCondition",
                cwe="CWE-285",
            ))

        # OIDC-014: GCP WIF missing allowedAudiences pinning
        if not allowed_aud or any("*" in str(a) for a in allowed_aud):
            findings.append(AuditFinding(
                rule_id="OIDC-014",
                severity="MEDIUM",
                category="oidc-gcp-wif",
                title="GCP WIF Provider Missing Explicit allowedAudiences",
                detail="allowedAudiences is empty or wildcarded; explicit audience binding strengthens token isolation.",
                remediation="Pin oidc.allowedAudiences to the dedicated Workload Identity Pool provider URI.",
                file_path=file_path,
                location="oidc.allowedAudiences",
                cwe="CWE-287",
            ))

    # Azure Federated Identity Credential detection
    if "audiences" in doc and "subject" in doc and "issuer" in doc:
        az_issuer = str(doc.get("issuer", ""))
        az_sub = str(doc.get("subject", ""))
        az_auds = [str(a) for a in _as_list(doc.get("audiences"))]
        if az_issuer.startswith("http://"):
            findings.append(AuditFinding(
                rule_id="OIDC-003",
                severity="CRITICAL",
                category="oidc-transport",
                title="Unencrypted HTTP Azure Federated Credential Issuer",
                detail=f"Azure FIC issuer '{az_issuer}' uses HTTP.",
                remediation="Use HTTPS issuer URL.",
                file_path=file_path,
                location="issuer",
                cwe="CWE-319",
            ))
        # OIDC-015: Azure FIC overly permissive subject or pull_request trigger
        if "*" in az_sub or ":pull_request" in az_sub:
            findings.append(AuditFinding(
                rule_id="OIDC-015",
                severity="HIGH",
                category="oidc-azure-fic",
                title="Unsafe Azure Federated Identity Credential Subject",
                detail=f"Azure FIC subject '{az_sub}' contains wildcard or pull_request trigger.",
                remediation="Bind Azure FIC subject strictly to a protected environment or main branch.",
                file_path=file_path,
                location="subject",
                cwe="CWE-285",
            ))
        # OIDC-016: Azure FIC missing api://AzureADTokenExchange audience
        if "api://AzureADTokenExchange" not in az_auds:
            findings.append(AuditFinding(
                rule_id="OIDC-016",
                severity="MEDIUM",
                category="oidc-azure-fic",
                title="Non-Standard Azure Federated Identity Audience",
                detail=f"Azure FIC audiences {az_auds} omit 'api://AzureADTokenExchange'.",
                remediation="Pin audiences strictly to ['api://AzureADTokenExchange'].",
                file_path=file_path,
                location="audiences",
                cwe="CWE-287",
            ))

    return findings


def audit_jwt_verifier_config(doc: Dict[str, Any], file_path: str = "<memory>") -> List[AuditFinding]:
    """Audit application/gateway OIDC JWT & JWKS verifier configurations (OIDC-017..OIDC-020)."""
    findings: List[AuditFinding] = []
    if not any(k in doc for k in ("algorithms", "jwks_uri", "verify_signature", "verify_exp", "issuer", "leeway_seconds", "clock_skew_seconds", "require_nonce")):
        return findings

    algs = [str(a).upper() for a in _as_list(doc.get("algorithms"))]
    # OIDC-017: alg:none or symmetric HS* mixed with asymmetric RS*/ES*/EdDSA in OIDC verifier
    if "NONE" in algs or doc.get("verify_signature") is False:
        findings.append(AuditFinding(
            rule_id="OIDC-017",
            severity="CRITICAL",
            category="oidc-jwt",
            title="JWT Signature Verification Disabled or 'none' Algorithm Allowed",
            detail=f"Verifier config allows algorithms={algs} or verify_signature={doc.get('verify_signature')}.",
            remediation="Enforce verify_signature=true and pin explicit asymmetric algorithms (RS256, ES256, EdDSA).",
            file_path=file_path,
            location="algorithms",
            cwe="CWE-347",
        ))
    elif any(a.startswith("HS") for a in algs) and any(a.startswith(("RS", "ES", "PS", "ED")) for a in algs):
        findings.append(AuditFinding(
            rule_id="OIDC-017",
            severity="CRITICAL",
            category="oidc-jwt",
            title="Algorithm Confusion Risk: HMAC Mixed With Asymmetric OIDC Keys",
            detail=f"Mixing symmetric and asymmetric algorithms {algs} enables RS256-to-HS256 public-key forgery.",
            remediation="Allow only asymmetric signature algorithms (e.g., ['RS256'] or ['ES256']) for JWKS verification.",
            file_path=file_path,
            location="algorithms",
            cwe="CWE-327",
        ))

    # OIDC-018: Insecure JWKS URI or dynamic jku/x5u header trust
    jwks_uri = str(doc.get("jwks_uri", ""))
    if jwks_uri.startswith("http://") or doc.get("trust_jku_header") is True or doc.get("trust_x5u_header") is True:
        findings.append(AuditFinding(
            rule_id="OIDC-018",
            severity="CRITICAL",
            category="oidc-jwks",
            title="Insecure JWKS Resolution or Untrusted jku/x5u Header",
            detail=f"jwks_uri='{jwks_uri}', trust_jku_header={doc.get('trust_jku_header')}, trust_x5u_header={doc.get('trust_x5u_header')}.",
            remediation="Fetch JWKS strictly from a pinned HTTPS discovery URL and ignore token-supplied jku/x5u headers.",
            file_path=file_path,
            location="jwks_uri",
            cwe="CWE-345",
        ))

    # OIDC-019: Disabled exp/nbf validation or excessive clock skew (> 120s)
    skew = doc.get("clock_skew_seconds", doc.get("leeway_seconds", 0))
    if doc.get("verify_exp") is False or (isinstance(skew, (int, float)) and skew > 120):
        findings.append(AuditFinding(
            rule_id="OIDC-019",
            severity="HIGH",
            category="oidc-jwt",
            title="Missing Expiration Check or Excessive JWT Clock Skew",
            detail=f"verify_exp={doc.get('verify_exp', True)}, clock_skew_seconds={skew}.",
            remediation="Enable verify_exp=true and cap clock skew leeway at <= 60 seconds.",
            file_path=file_path,
            location="verify_exp",
            cwe="CWE-613",
        ))

    # OIDC-020: Missing replay protection (nonce / jti) or unpinned issuer/audience in verifier
    if doc.get("verify_iss") is False or doc.get("verify_aud") is False or doc.get("require_nonce") is False:
        findings.append(AuditFinding(
            rule_id="OIDC-020",
            severity="HIGH",
            category="oidc-replay",
            title="OIDC Verifier Disables Issuer, Audience, or Nonce Replay Protection",
            detail=f"verify_iss={doc.get('verify_iss', True)}, verify_aud={doc.get('verify_aud', True)}, require_nonce={doc.get('require_nonce', True)}.",
            remediation="Require strict issuer, audience, and cryptographic nonce/jti replay verification.",
            file_path=file_path,
            location="verifier_flags",
            cwe="CWE-294",
        ))

    return findings


def audit_oidc_json_text(raw_json: str, file_path: str = "<memory>") -> List[AuditFinding]:
    """Parse and run all OIDC trust & verifier rules against a JSON document."""
    doc = json.loads(raw_json)
    if not isinstance(doc, dict):
        return []
    findings: List[AuditFinding] = []
    if "Statement" in doc or "MaxSessionDuration" in doc:
        findings.extend(audit_aws_oidc_trust(doc, file_path))
    findings.extend(audit_gcp_azure_oidc(doc, file_path))
    findings.extend(audit_jwt_verifier_config(doc, file_path))
    return findings
