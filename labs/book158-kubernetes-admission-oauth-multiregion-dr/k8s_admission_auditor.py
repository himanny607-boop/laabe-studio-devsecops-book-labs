#!/usr/bin/env python3
"""
Book158 Pillar 1 Auditor: Kubernetes Admission Control, Kyverno, CEL, PSA & Image Verification
Aligned with Companion Tooling: LS-82 / tool_157

Zero-dependency Python 3.11+ standard library only.
Implements 20 deterministic rules (ADMIT-001 through ADMIT-020) covering:
  - Kyverno ClusterPolicy / Policy enforcement, background scanning, exclusions, verifyImages, Rekor, mutate/generate
  - Kubernetes ValidatingAdmissionPolicy (CEL) & ValidatingAdmissionPolicyBinding
  - ValidatingWebhookConfiguration & MutatingWebhookConfiguration (failurePolicy, timeoutSeconds, selectors, TLS, sideEffects)
  - Namespace Pod Security Admission (PSA) labels and minor-version pinning
  - Admission control RBAC privilege boundaries and controller HA/hardening

Usage:
  PYTHONDONTWRITEBYTECODE=1 python3 -B k8s_admission_auditor.py <path> [--json]
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import pathlib
import re
import sys
from typing import Any


PILLAR_NAME = "KubernetesAdmission"
TOOL_ID = "LS-82/tool_157"

ADMIT_RULE_CATALOG: dict[str, dict[str, str]] = {
    "ADMIT-001": {
        "title": "Kyverno Policy Set to Audit Mode Instead of Enforce",
        "severity": "HIGH",
        "category": "Policy Enforcement",
        "remediation": "Set spec.validationFailureAction: Enforce on production Kyverno ClusterPolicy/Policy resources.",
    },
    "ADMIT-002": {
        "title": "Kyverno Policy Background Drift Scanning Disabled",
        "severity": "MEDIUM",
        "category": "Continuous Compliance",
        "remediation": "Set spec.background: true so existing cluster resources are continuously audited for drift.",
    },
    "ADMIT-003": {
        "title": "Kyverno Policy Contains Overbroad Wildcard Exclusion",
        "severity": "HIGH",
        "category": "Access Control",
        "remediation": "Replace wildcard namespace or subject exclusions ('*', 'system:authenticated') with explicit scoped namespaces or service accounts.",
    },
    "ADMIT-004": {
        "title": "Kyverno verifyImages Missing Digest Verification or Digest Mutation",
        "severity": "CRITICAL",
        "category": "Supply Chain Integrity",
        "remediation": "Enable verifyDigest: true and mutateDigest: true inside verifyImages rules to prevent mutable tag substitution.",
    },
    "ADMIT-005": {
        "title": "Kyverno verifyImages Disables Rekor / Transparency Log Verification",
        "severity": "HIGH",
        "category": "Supply Chain Integrity",
        "remediation": "Remove ignoreTlog: true / ignoreSCT: true and configure a verified Rekor transparency log URL.",
    },
    "ADMIT-006": {
        "title": "Kyverno verifyImages Allows Optional Attestor Bypass or Unscoped Keyless Subject",
        "severity": "CRITICAL",
        "category": "Supply Chain Integrity",
        "remediation": "Set required: true and pin exact OIDC keyless issuer and subject patterns (no wildcard '*' issuer/subject).",
    },
    "ADMIT-007": {
        "title": "ValidatingAdmissionPolicy Uses Fail-Open failurePolicy: Ignore",
        "severity": "CRITICAL",
        "category": "Policy Enforcement",
        "remediation": "Set spec.failurePolicy: Fail on ValidatingAdmissionPolicy resources so CEL evaluation errors fail closed.",
    },
    "ADMIT-008": {
        "title": "ValidatingAdmissionPolicy CEL Expression Tautology or Missing matchConstraints",
        "severity": "HIGH",
        "category": "Policy Logic",
        "remediation": "Eliminate tautological CEL expressions (e.g., 'true') and define explicit spec.matchConstraints.resourceRules.",
    },
    "ADMIT-009": {
        "title": "ValidatingAdmissionPolicyBinding Missing Deny Validation Action",
        "severity": "HIGH",
        "category": "Policy Enforcement",
        "remediation": "Include 'Deny' in spec.validationActions alongside 'Audit' or 'Warn' for enforcing policy bindings.",
    },
    "ADMIT-010": {
        "title": "Admission Webhook Configured Fail-Open (failurePolicy: Ignore)",
        "severity": "CRITICAL",
        "category": "Webhook Reliability",
        "remediation": "Set failurePolicy: Fail on security-critical ValidatingWebhookConfiguration and MutatingWebhookConfiguration entries.",
    },
    "ADMIT-011": {
        "title": "Admission Webhook timeoutSeconds Out of Safe Operational Bounds",
        "severity": "MEDIUM",
        "category": "Webhook Reliability",
        "remediation": "Configure timeoutSeconds between 2 and 10 seconds to prevent API server latency cascades and premature timeouts.",
    },
    "ADMIT-012": {
        "title": "Admission Webhook Missing kube-system Exclusion or Using Wildcard API Scope",
        "severity": "HIGH",
        "category": "Webhook Reliability",
        "remediation": "Exclude kube-system via namespaceSelector matchExpressions and replace wildcard apiGroups/resources with explicit GVKs.",
    },
    "ADMIT-013": {
        "title": "Admission Webhook clientConfig Missing TLS caBundle or Using Plaintext HTTP",
        "severity": "CRITICAL",
        "category": "Transport Security",
        "remediation": "Serve admission webhooks strictly over HTTPS with a valid non-empty base64 caBundle (managed via cert-manager).",
    },
    "ADMIT-014": {
        "title": "Admission Webhook Unsafe sideEffects or Legacy admissionReviewVersions",
        "severity": "MEDIUM",
        "category": "Webhook Reliability",
        "remediation": "Set sideEffects: None (or NoneOnDryRun) and include 'v1' in admissionReviewVersions.",
    },
    "ADMIT-015": {
        "title": "Namespace Pod Security Admission Missing Enforce Label or Set to Privileged",
        "severity": "CRITICAL",
        "category": "Pod Security Admission",
        "remediation": "Apply pod-security.kubernetes.io/enforce: restricted on workload namespaces.",
    },
    "ADMIT-016": {
        "title": "Namespace Pod Security Admission Enforces Baseline Instead of Restricted",
        "severity": "HIGH",
        "category": "Pod Security Admission",
        "remediation": "Upgrade pod-security.kubernetes.io/enforce from baseline to restricted and enable audit/warn restricted labels.",
    },
    "ADMIT-017": {
        "title": "Namespace Pod Security Admission Version Unpinned (latest or Omitted)",
        "severity": "MEDIUM",
        "category": "Pod Security Admission",
        "remediation": "Pin pod-security.kubernetes.io/enforce-version to an explicit Kubernetes minor release (e.g., v1.30).",
    },
    "ADMIT-018": {
        "title": "RBAC ClusterRole Grants Broad Mutating Privileges Over Admission Configurations",
        "severity": "CRITICAL",
        "category": "Access Control",
        "remediation": "Restrict update/patch/delete/create verbs on webhook configurations and Kyverno policies to break-glass platform controllers.",
    },
    "ADMIT-019": {
        "title": "Kyverno Mutate/Generate Rule Injects Privileged Defaults or Omits Synchronization",
        "severity": "HIGH",
        "category": "Policy Logic",
        "remediation": "Never inject privileged: true or runAsUser: 0 in mutate patches, and set synchronize: true on security generate rules.",
    },
    "ADMIT-020": {
        "title": "Admission Controller Deployment Lacks High Availability or Non-Root Hardening",
        "severity": "HIGH",
        "category": "Control Plane Availability",
        "remediation": "Run admission controllers with replicas >= 2, runAsNonRoot: true, and readOnlyRootFilesystem: true.",
    },
}


@dataclasses.dataclass(frozen=True)
class AuditFinding:
    rule_id: str
    pillar: str
    severity: str
    title: str
    file_path: str
    line: int
    evidence: str
    remediation: str
    category: str

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


def _split_yaml_docs(text: str) -> list[tuple[int, str]]:
    """Split a multi-document YAML stream into (start_line, doc_text) chunks."""
    docs: list[tuple[int, str]] = []
    lines = text.splitlines()
    buf: list[str] = []
    start_line = 1
    for idx, line in enumerate(lines, start=1):
        if re.match(r"^\s*---\s*(#.*)?$", line):
            if any(l.strip() and not l.strip().startswith("#") for l in buf):
                docs.append((start_line, "\n".join(buf)))
            buf = []
            start_line = idx + 1
        else:
            buf.append(line)
    if any(l.strip() and not l.strip().startswith("#") for l in buf):
        docs.append((start_line, "\n".join(buf)))
    return docs


def _find_line(doc_text: str, start_line: int, pattern: str) -> int:
    for offset, line in enumerate(doc_text.splitlines()):
        if re.search(pattern, line):
            return start_line + offset
    return start_line


def _extract_scalar(doc_text: str, key: str) -> str | None:
    m = re.search(rf"^\s*{re.escape(key)}\s*:\s*['\"]?([^'\"#\n]+?)['\"]?\s*(?:#.*)?$", doc_text, re.M)
    return m.group(1).strip() if m else None


def _make_finding(
    rule_id: str,
    file_path: str,
    line: int,
    evidence: str,
) -> AuditFinding:
    meta = ADMIT_RULE_CATALOG[rule_id]
    return AuditFinding(
        rule_id=rule_id,
        pillar=PILLAR_NAME,
        severity=meta["severity"],
        title=meta["title"],
        file_path=file_path,
        line=max(1, line),
        evidence=evidence[:220],
        remediation=meta["remediation"],
        category=meta["category"],
    )


def _audit_kyverno_policy(doc_text: str, start_line: int, file_path: str) -> list[AuditFinding]:
    findings: list[AuditFinding] = []
    # ADMIT-001: validationFailureAction: Audit (case-insensitive)
    vfa = _extract_scalar(doc_text, "validationFailureAction")
    if vfa and vfa.lower() == "audit":
        ln = _find_line(doc_text, start_line, r"validationFailureAction\s*:")
        findings.append(_make_finding("ADMIT-001", file_path, ln, f"validationFailureAction: {vfa}"))
    elif not vfa and re.search(r"^\s*validate\s*:", doc_text, re.M):
        ln = _find_line(doc_text, start_line, r"^\s*validate\s*:")
        findings.append(_make_finding("ADMIT-001", file_path, ln, "Missing validationFailureAction (defaults to Audit in Kyverno)"))

    # ADMIT-002: background: false
    bg = _extract_scalar(doc_text, "background")
    if bg is not None and bg.lower() == "false":
        ln = _find_line(doc_text, start_line, r"background\s*:")
        findings.append(_make_finding("ADMIT-002", file_path, ln, "spec.background: false"))

    # ADMIT-003: wildcard exclusion inside exclude block
    exclude_match = re.search(r"^\s*exclude\s*:.*?(?=^\s*(?:validate|mutate|generate|verifyImages|match)\s*:|\Z)", doc_text, re.M | re.S)
    if exclude_match:
        ex_block = exclude_match.group(0)
        if re.search(r"(?:namespaces\s*:\s*\[\s*['\"]?\*['\"]?\s*\]|-\s*['\"]?\*['\"]?\s*$|system:authenticated|clusterRoles\s*:\s*\[\s*['\"]?\*['\"]?\s*\])", ex_block, re.M):
            ln = _find_line(doc_text, start_line, r"exclude\s*:")
            findings.append(_make_finding("ADMIT-003", file_path, ln, "Overbroad wildcard exclusion in Kyverno exclude block"))

    # ADMIT-004, ADMIT-005, ADMIT-006: verifyImages rules
    if re.search(r"^\s*verifyImages\s*:", doc_text, re.M):
        ln_vi = _find_line(doc_text, start_line, r"verifyImages\s*:")
        mutate_digest = _extract_scalar(doc_text, "mutateDigest")
        verify_digest = _extract_scalar(doc_text, "verifyDigest")
        if (mutate_digest and mutate_digest.lower() == "false") or (verify_digest and verify_digest.lower() == "false"):
            findings.append(_make_finding("ADMIT-004", file_path, ln_vi, f"verifyImages digest enforcement disabled (verifyDigest={verify_digest}, mutateDigest={mutate_digest})"))
        elif mutate_digest is None and verify_digest is None:
            findings.append(_make_finding("ADMIT-004", file_path, ln_vi, "verifyImages rule omits explicit verifyDigest: true and mutateDigest: true"))

        # ADMIT-005: Rekor / Tlog bypass
        if re.search(r"ignoreTlog\s*:\s*true|ignoreSCT\s*:\s*true|rekor\s*:\s*\{\s*\}", doc_text, re.I):
            ln_tl = _find_line(doc_text, start_line, r"ignoreTlog|ignoreSCT|rekor")
            findings.append(_make_finding("ADMIT-005", file_path, ln_tl, "Transparency log verification bypassed (ignoreTlog/ignoreSCT)"))

        # ADMIT-006: required: false or wildcard keyless issuer/subject
        req_val = _extract_scalar(doc_text, "required")
        if req_val and req_val.lower() == "false":
            ln_req = _find_line(doc_text, start_line, r"required\s*:")
            findings.append(_make_finding("ADMIT-006", file_path, ln_req, "verifyImages required: false permits unsigned images"))
        elif re.search(r"(?:subject|issuer)\s*:\s*['\"]?\*['\"]?\s*$", doc_text, re.M):
            ln_sub = _find_line(doc_text, start_line, r"(?:subject|issuer)\s*:\s*['\"]?\*['\"]?")
            findings.append(_make_finding("ADMIT-006", file_path, ln_sub, "Keyless attestor uses wildcard '*' subject or issuer"))

    # ADMIT-019: mutate injects privileged/root or generate missing synchronize: true
    if re.search(r"^\s*mutate\s*:", doc_text, re.M):
        if re.search(r"privileged\s*:\s*true|runAsUser\s*:\s*0\b|allowPrivilegeEscalation\s*:\s*true", doc_text):
            ln_m = _find_line(doc_text, start_line, r"privileged\s*:\s*true|runAsUser\s*:\s*0\b|allowPrivilegeEscalation\s*:\s*true")
            findings.append(_make_finding("ADMIT-019", file_path, ln_m, "Kyverno mutate rule injects privileged or root securityContext"))
    if re.search(r"^\s*generate\s*:", doc_text, re.M):
        sync_val = _extract_scalar(doc_text, "synchronize")
        if sync_val is None or sync_val.lower() == "false":
            ln_g = _find_line(doc_text, start_line, r"^\s*generate\s*:")
            findings.append(_make_finding("ADMIT-019", file_path, ln_g, f"Kyverno generate rule lacks synchronize: true (got {sync_val})"))

    return findings


def _audit_vap(doc_text: str, start_line: int, file_path: str) -> list[AuditFinding]:
    findings: list[AuditFinding] = []
    fp = _extract_scalar(doc_text, "failurePolicy")
    if fp and fp.lower() == "ignore":
        ln = _find_line(doc_text, start_line, r"failurePolicy\s*:")
        findings.append(_make_finding("ADMIT-007", file_path, ln, "ValidatingAdmissionPolicy failurePolicy: Ignore"))

    # ADMIT-008: tautological CEL expression or missing matchConstraints
    if re.search(r"expression\s*:\s*['\"]?\s*(?:true|1\s*==\s*1)\s*['\"]?\s*$", doc_text, re.M):
        ln = _find_line(doc_text, start_line, r"expression\s*:")
        findings.append(_make_finding("ADMIT-008", file_path, ln, "Tautological CEL expression always evaluates true"))
    elif not re.search(r"^\s*matchConstraints\s*:", doc_text, re.M):
        findings.append(_make_finding("ADMIT-008", file_path, start_line, "ValidatingAdmissionPolicy missing spec.matchConstraints"))
    return findings


def _audit_vap_binding(doc_text: str, start_line: int, file_path: str) -> list[AuditFinding]:
    findings: list[AuditFinding] = []
    # Check validationActions contains Deny
    va_block = re.search(r"validationActions\s*:(.*?)(?=^\s*[a-zA-Z0-9_-]+\s*:|\Z)", doc_text, re.M | re.S)
    if not va_block or not re.search(r"\bDeny\b", va_block.group(1)):
        ln = _find_line(doc_text, start_line, r"validationActions\s*:")
        findings.append(_make_finding("ADMIT-009", file_path, ln, "ValidatingAdmissionPolicyBinding omits Deny in validationActions"))
    return findings


def _audit_webhook(doc_text: str, start_line: int, file_path: str) -> list[AuditFinding]:
    findings: list[AuditFinding] = []
    # ADMIT-010: failurePolicy: Ignore
    if re.search(r"^\s*failurePolicy\s*:\s*['\"]?Ignore['\"]?", doc_text, re.M):
        ln = _find_line(doc_text, start_line, r"failurePolicy\s*:\s*['\"]?Ignore['\"]?")
        findings.append(_make_finding("ADMIT-010", file_path, ln, "Webhook failurePolicy: Ignore permits fail-open bypass"))

    # ADMIT-011: timeoutSeconds > 15 or < 1
    tm = _extract_scalar(doc_text, "timeoutSeconds")
    if tm is not None:
        try:
            t_val = int(tm)
            if t_val > 15 or t_val < 1:
                ln = _find_line(doc_text, start_line, r"timeoutSeconds\s*:")
                findings.append(_make_finding("ADMIT-011", file_path, ln, f"Webhook timeoutSeconds={t_val} outside safe bounds [1..15]"))
        except ValueError:
            ln = _find_line(doc_text, start_line, r"timeoutSeconds\s*:")
            findings.append(_make_finding("ADMIT-011", file_path, ln, f"Non-integer timeoutSeconds={tm}"))

    # ADMIT-012: missing kube-system exclusion or wildcard apiGroups/resources
    has_ns_excl = bool(re.search(r"kube-system", doc_text) and re.search(r"NotIn|DoesNotExist", doc_text))
    has_wildcard_scope = bool(
        re.search(r"apiGroups\s*:\s*\[\s*['\"]?\*['\"]?\s*\]", doc_text)
        and re.search(r"resources\s*:\s*\[\s*['\"]?\*['\"]?\s*\]", doc_text)
    )
    if not has_ns_excl or has_wildcard_scope:
        reason = "Wildcard apiGroups/resources scope" if has_wildcard_scope else "Missing kube-system namespaceSelector exclusion"
        ln = _find_line(doc_text, start_line, r"namespaceSelector|apiGroups|webhooks")
        findings.append(_make_finding("ADMIT-012", file_path, ln, reason))

    # ADMIT-013: plaintext http:// URL or empty/missing caBundle
    if re.search(r"url\s*:\s*['\"]?http://", doc_text, re.I):
        ln = _find_line(doc_text, start_line, r"url\s*:\s*['\"]?http://")
        findings.append(_make_finding("ADMIT-013", file_path, ln, "Webhook clientConfig.url uses plaintext http://"))
    else:
        has_ca = bool(re.search(r"caBundle\s*:\s*['\"]?[A-Za-z0-9+/=]{16,}['\"]?", doc_text))
        has_cm_inject = bool(re.search(r"cert-manager\.io/inject-ca-from", doc_text))
        if not has_ca and not has_cm_inject:
            ln = _find_line(doc_text, start_line, r"clientConfig|caBundle")
            findings.append(_make_finding("ADMIT-013", file_path, ln, "Webhook clientConfig lacks valid caBundle or cert-manager CA injection"))

    # ADMIT-014: sideEffects != None/NoneOnDryRun or missing v1 admissionReviewVersions
    se = _extract_scalar(doc_text, "sideEffects")
    has_v1 = bool(re.search(r"admissionReviewVersions\s*:.*?\bv1\b", doc_text, re.S))
    if (se is None or se not in {"None", "NoneOnDryRun"}) or not has_v1:
        ln = _find_line(doc_text, start_line, r"sideEffects|admissionReviewVersions|webhooks")
        findings.append(_make_finding("ADMIT-014", file_path, ln, f"sideEffects={se}, has_v1_review={has_v1}"))

    return findings


def _audit_namespace_psa(doc_text: str, start_line: int, file_path: str) -> list[AuditFinding]:
    findings: list[AuditFinding] = []
    ns_name = _extract_scalar(doc_text, "name") or ""
    if ns_name in {"kube-system", "kube-public", "kube-node-lease"}:
        return findings

    enforce = _extract_scalar(doc_text, "pod-security.kubernetes.io/enforce")
    enforce_ver = _extract_scalar(doc_text, "pod-security.kubernetes.io/enforce-version")

    # ADMIT-015: missing enforce or privileged
    if enforce is None or enforce.lower() == "privileged":
        ln = _find_line(doc_text, start_line, r"pod-security\.kubernetes\.io/enforce|labels\s*:|metadata\s*:")
        findings.append(_make_finding("ADMIT-015", file_path, ln, f"Namespace '{ns_name}' PSA enforce={enforce}"))
    elif enforce.lower() == "baseline":
        # ADMIT-016: baseline instead of restricted
        ln = _find_line(doc_text, start_line, r"pod-security\.kubernetes\.io/enforce")
        findings.append(_make_finding("ADMIT-016", file_path, ln, f"Namespace '{ns_name}' enforces baseline instead of restricted"))

    # ADMIT-017: enforce-version unpinned or latest
    if enforce is not None and enforce.lower() in {"baseline", "restricted"}:
        if enforce_ver is None or enforce_ver.lower() == "latest" or not re.match(r"^v1\.\d{2,}$", enforce_ver):
            ln = _find_line(doc_text, start_line, r"enforce-version|pod-security\.kubernetes\.io/enforce")
            findings.append(_make_finding("ADMIT-017", file_path, ln, f"Namespace '{ns_name}' PSA enforce-version={enforce_ver} is unpinned"))

    return findings


def _audit_rbac_clusterrole(doc_text: str, start_line: int, file_path: str) -> list[AuditFinding]:
    findings: list[AuditFinding] = []
    name = (_extract_scalar(doc_text, "name") or "").lower()
    # Allow explicit system/platform controller roles only if not granting wildcard verbs to generic roles
    targets_admission = bool(re.search(
        r"validatingwebhookconfigurations|mutatingwebhookconfigurations|validatingadmissionpolicies|clusterpolicies",
        doc_text,
        re.I,
    ))
    has_mutating_verb = bool(re.search(r"\b(delete|update|patch|create|\*)\b", doc_text))
    if targets_admission and has_mutating_verb and not name.startswith("system:"):
        ln = _find_line(doc_text, start_line, r"validatingwebhookconfigurations|mutatingwebhookconfigurations|clusterpolicies|validatingadmissionpolicies")
        findings.append(_make_finding("ADMIT-018", file_path, ln, f"ClusterRole '{name}' grants mutating verbs on admission control resources"))
    return findings


def _audit_admission_deployment(doc_text: str, start_line: int, file_path: str) -> list[AuditFinding]:
    findings: list[AuditFinding] = []
    name = (_extract_scalar(doc_text, "name") or "").lower()
    is_admission_ctrl = any(tok in name for tok in ("kyverno", "admission", "webhook", "gatekeeper", "policy-controller"))
    if not is_admission_ctrl:
        return findings

    rep = _extract_scalar(doc_text, "replicas")
    low_replicas = False
    if rep is not None:
        try:
            low_replicas = int(rep) < 2
        except ValueError:
            low_replicas = True
    else:
        low_replicas = True

    missing_nonroot = not bool(re.search(r"runAsNonRoot\s*:\s*true", doc_text))
    missing_rofs = not bool(re.search(r"readOnlyRootFilesystem\s*:\s*true", doc_text))
    if low_replicas or missing_nonroot or missing_rofs:
        ln = _find_line(doc_text, start_line, r"replicas\s*:|securityContext\s*:|kind\s*:")
        findings.append(_make_finding(
            "ADMIT-020",
            file_path,
            ln,
            f"Admission Deployment '{name}' hardening gap (replicas={rep}, nonRoot={not missing_nonroot}, roFS={not missing_rofs})",
        ))
    return findings


def audit_k8s_admission_text(text: str, file_path: str = "<memory>") -> list[AuditFinding]:
    """Audit a Kubernetes YAML/JSON manifest string for ADMIT-001..ADMIT-020."""
    if not text or not text.strip():
        return []
    findings: list[AuditFinding] = []
    for start_line, doc in _split_yaml_docs(text):
        kind = _extract_scalar(doc, "kind")
        if not kind:
            continue
        if kind in {"ClusterPolicy", "Policy"} and re.search(r"kyverno\.io", doc):
            findings.extend(_audit_kyverno_policy(doc, start_line, file_path))
        elif kind == "ValidatingAdmissionPolicy":
            findings.extend(_audit_vap(doc, start_line, file_path))
        elif kind == "ValidatingAdmissionPolicyBinding":
            findings.extend(_audit_vap_binding(doc, start_line, file_path))
        elif kind in {"ValidatingWebhookConfiguration", "MutatingWebhookConfiguration"}:
            findings.extend(_audit_webhook(doc, start_line, file_path))
        elif kind == "Namespace":
            findings.extend(_audit_namespace_psa(doc, start_line, file_path))
        elif kind in {"ClusterRole", "Role"}:
            findings.extend(_audit_rbac_clusterrole(doc, start_line, file_path))
        elif kind == "Deployment":
            findings.extend(_audit_admission_deployment(doc, start_line, file_path))
    return findings


def audit_path(target: str | pathlib.Path) -> list[AuditFinding]:
    """Audit a single file or recursively scan a directory of YAML/JSON manifests."""
    p = pathlib.Path(target)
    if not p.exists():
        raise FileNotFoundError(f"Target path not found: {p}")
    files = [p] if p.is_file() else sorted(
        f for f in p.rglob("*")
        if f.is_file() and f.suffix.lower() in {".yaml", ".yml", ".json"}
    )
    results: list[AuditFinding] = []
    for fpath in files:
        try:
            content = fpath.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        results.extend(audit_k8s_admission_text(content, str(fpath)))
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Book158 Pillar 1: Kubernetes Admission, Kyverno, CEL & PSA Auditor (LS-82 / tool_157)"
    )
    parser.add_argument("target", help="YAML/JSON manifest file or directory to audit")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")
    args = parser.parse_args(argv)
    try:
        findings = audit_path(args.target)
    except FileNotFoundError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.as_json:
        print(json.dumps({"tool": TOOL_ID, "pillar": PILLAR_NAME, "count": len(findings), "findings": [f.to_dict() for f in findings]}, indent=2))
    else:
        for f in findings:
            print(f"[{f.severity}] {f.rule_id} {f.file_path}:{f.line} — {f.title} ({f.evidence})")
        print(f"Total findings ({TOOL_ID}): {len(findings)}")
    return 2 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
