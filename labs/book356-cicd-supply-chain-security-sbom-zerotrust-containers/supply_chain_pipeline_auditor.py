#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 356 Companion Lab (Lab #131) — CI/CD Supply Chain Security & Zero-Trust Container Auditor
18 deterministic Supply-Chain-as-Code rules (SCSC001-SCSC018) with OASIS SARIF 2.1.0 export.
Zero third-party dependencies. MIT License.
"""
from __future__ import annotations

import copy
from typing import Any, Dict, List

RULE_CATALOG: Dict[str, Dict[str, str]] = {
    "SCSC001": {"title": "All third-party CI actions pinned to immutable 40-char commit SHAs", "severity": "error", "domain": "pipeline"},
    "SCSC002": {"title": "Short-lived OIDC federation replaces static cloud deploy keys", "severity": "error", "domain": "identity"},
    "SCSC003": {"title": "SLSA Build Level 3 signed provenance generated on isolated builder", "severity": "error", "domain": "provenance"},
    "SCSC004": {"title": "Signed CycloneDX 1.6 / SPDX SBOM attached to every release", "severity": "error", "domain": "sbom"},
    "SCSC005": {"title": "Sigstore Cosign signature verified against OCI digest before deploy", "severity": "error", "domain": "signing"},
    "SCSC006": {"title": "Distroless or scratch base image with non-root UID >= 1000", "severity": "error", "domain": "container"},
    "SCSC007": {"title": "Zero reachable Critical CVEs after VEX exploitability filtering", "severity": "error", "domain": "vulnerability"},
    "SCSC008": {"title": "Lockfile integrity hashes enforced (--require-hashes / frozen)", "severity": "error", "domain": "dependencies"},
    "SCSC009": {"title": "Ephemeral single-use CI runners wiped after every job", "severity": "error", "domain": "runner"},
    "SCSC010": {"title": "Least-privilege GITHUB_TOKEN defaults to contents: read", "severity": "error", "domain": "identity"},
    "SCSC011": {"title": "Pre-commit and CI push-protection secret scanning active", "severity": "error", "domain": "secrets"},
    "SCSC012": {"title": "Dependency review gate blocks GPL-3.0/AGPL or high-risk PR bumps", "severity": "warning", "domain": "dependencies"},
    "SCSC013": {"title": "Production pods reference immutable sha256 image digests only", "severity": "error", "domain": "container"},
    "SCSC014": {"title": "Kubernetes admission controller rejects unsigned OCI artifacts", "severity": "error", "domain": "admission"},
    "SCSC015": {"title": "Rekor transparency log inclusion proof verified for artifacts", "severity": "warning", "domain": "provenance"},
    "SCSC016": {"title": "Hermetic network-disabled build step guarantees reproducibility", "severity": "warning", "domain": "pipeline"},
    "SCSC017": {"title": "Third-party Action & container registry allowlist enforced", "severity": "warning", "domain": "governance"},
    "SCSC018": {"title": "Read-only root filesystem & dropped Linux capabilities in containers", "severity": "error", "domain": "container"},
}


def build_hardened_supply_chain_policy() -> Dict[str, Any]:
    """Return a hardened Zero-Trust CI/CD & container policy passing all 18 SCSC rules."""
    return {
        "pipeline": {"actions_sha_pinned_ratio": 1.0, "ephemeral_runners_enforced": True, "github_token_default_read_only": True, "hermetic_build_no_egress": True, "action_allowlist_enforced": True, "secret_push_protection_enabled": True},
        "provenance_and_sbom": {"oidc_short_lived_ttl_minutes": 15, "static_cloud_keys_count": 0, "slsa_level": 3, "sbom_format": "CycloneDX-1.6", "sbom_signed": True, "cosign_signature_verified": True, "rekor_inclusion_verified": True},
        "dependencies_and_cve": {"lockfile_hashes_enforced": True, "reachable_critical_cves": 0, "dependency_review_gate_enabled": True, "forbidden_licenses_detected": 0},
        "container_runtime": {"distroless_or_scratch": True, "run_as_uid": 65532, "immutable_sha256_digest_only": True, "admission_signature_gate_enabled": True, "read_only_root_fs": True, "drop_all_capabilities": True},
    }


def _evaluate_rules(policy: Dict[str, Any]) -> List[Dict[str, str]]:
    p = policy.get("pipeline", {})
    ps = policy.get("provenance_and_sbom", {})
    dc = policy.get("dependencies_and_cve", {})
    cr = policy.get("container_runtime", {})
    findings: List[Dict[str, str]] = []

    def fail(rid: str, msg: str) -> None:
        meta = RULE_CATALOG[rid]
        findings.append({"rule_id": rid, "severity": meta["severity"], "domain": meta["domain"], "title": meta["title"], "message": msg})

    if float(p.get("actions_sha_pinned_ratio", 0.0)) < 1.0:
        fail("SCSC001", "Mutable GitHub Action tag detected; require 100% 40-char SHA pinning.")
    if int(ps.get("static_cloud_keys_count", 99)) > 0 or int(ps.get("oidc_short_lived_ttl_minutes", 999)) > 30:
        fail("SCSC002", "Static cloud credentials present or OIDC token TTL exceeds 30 minutes.")
    if int(ps.get("slsa_level", 0)) < 3:
        fail("SCSC003", "SLSA Build Level below 3; isolated provenance attestation required.")
    if not ps.get("sbom_signed", False) or ps.get("sbom_format", "") not in ("CycloneDX-1.6", "SPDX-2.3"):
        fail("SCSC004", "Signed CycloneDX-1.6 or SPDX-2.3 SBOM missing.")
    if not ps.get("cosign_signature_verified", False):
        fail("SCSC005", "OCI container artifact lacks verified Sigstore Cosign signature.")
    if not cr.get("distroless_or_scratch", False) or int(cr.get("run_as_uid", 0)) < 1000:
        fail("SCSC006", "Container must use distroless/scratch base and non-root UID >= 1000.")
    if int(dc.get("reachable_critical_cves", 99)) > 0:
        fail("SCSC007", "Reachable Critical CVE detected after VEX triage.")
    if not dc.get("lockfile_hashes_enforced", False):
        fail("SCSC008", "Lockfile cryptographic hash verification disabled.")
    if not p.get("ephemeral_runners_enforced", False):
        fail("SCSC009", "Persistent self-hosted CI runners risk cross-build poisoning.")
    if not p.get("github_token_default_read_only", False):
        fail("SCSC010", "GITHUB_TOKEN lacks default contents: read least-privilege scope.")
    if not p.get("secret_push_protection_enabled", False):
        fail("SCSC011", "Pre-receive secret push protection is disabled.")
    if not dc.get("dependency_review_gate_enabled", False) or int(dc.get("forbidden_licenses_detected", 0)) > 0:
        fail("SCSC012", "PR dependency review gate disabled or forbidden copyleft license found.")
    if not cr.get("immutable_sha256_digest_only", False):
        fail("SCSC013", "Mutable image tags (:latest) disallowed; pin immutable @sha256 digests.")
    if not cr.get("admission_signature_gate_enabled", False):
        fail("SCSC014", "Kubernetes admission controller signature verification disabled.")
    if not ps.get("rekor_inclusion_verified", False):
        fail("SCSC015", "Rekor transparency log inclusion proof not verified.")
    if not p.get("hermetic_build_no_egress", False):
        fail("SCSC016", "Build step allows arbitrary outbound internet egress.")
    if not p.get("action_allowlist_enforced", False):
        fail("SCSC017", "Third-party Action & registry allowlist enforcement disabled.")
    if not cr.get("read_only_root_fs", False) or not cr.get("drop_all_capabilities", False):
        fail("SCSC018", "Container lacks readOnlyRootFilesystem or drop ALL capabilities.")

    return findings


def _to_sarif(findings: List[Dict[str, str]]) -> Dict[str, Any]:
    rules = [{"id": rid, "name": meta["title"], "shortDescription": {"text": meta["title"]}, "defaultConfiguration": {"level": "error" if meta["severity"] == "error" else "warning"}} for rid, meta in sorted(RULE_CATALOG.items())]
    results = [{"ruleId": f["rule_id"], "level": "error" if f["severity"] == "error" else "warning", "message": {"text": f["message"]}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": ".github/workflows/release-supply-chain.yml"}, "region": {"startLine": 1}}}]} for f in findings]
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [{"tool": {"driver": {"name": "laabe-supply-chain-zero-trust-auditor", "version": "2.34.0", "rules": rules}}, "results": results}]}


def audit_supply_chain_policy(policy: Dict[str, Any]) -> Dict[str, Any]:
    """Run all 18 deterministic SCSC rules and return scored audit + OASIS SARIF 2.1.0 payload."""
    snapshot = copy.deepcopy(policy)
    findings = _evaluate_rules(snapshot)
    error_count = sum(1 for f in findings if f["severity"] == "error")
    warning_count = sum(1 for f in findings if f["severity"] == "warning")
    passed_rules = len(RULE_CATALOG) - len(findings)
    return {"passed": len(findings) == 0, "security_score": round((passed_rules / len(RULE_CATALOG)) * 100), "total_rules": len(RULE_CATALOG), "passed_rules": passed_rules, "finding_count": len(findings), "error_count": error_count, "warning_count": warning_count, "findings": findings, "sarif": _to_sarif(findings)}


if __name__ == "__main__":
    import json
    print(json.dumps(audit_supply_chain_policy(build_hardened_supply_chain_policy()), indent=2))
