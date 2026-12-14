#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 356 Companion Lab (Lab #131) — SBOM Graph Analyzer, SLSA Level 3 Verifier & VEX Triage Engine
Zero third-party dependencies. MIT License.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Set


@dataclass(frozen=True)
class SbomComponent:
    purl: str
    name: str
    version: str
    license_id: str
    sha256: str
    direct: bool = False


class SbomDependencyGraphAnalyzer:
    """Diffs CycloneDX/SPDX component inventories, checks license compliance, and flags unhashed packages."""

    DISALLOWED_LICENSES: Set[str] = {"GPL-3.0-only", "AGPL-3.0-only", "SSPL-1.0"}

    def analyze(self, components: List[SbomComponent]) -> Dict[str, Any]:
        unhashed = [c.purl for c in components if len(c.sha256) != 64]
        disallowed_lic = [c.purl for c in components if c.license_id in self.DISALLOWED_LICENSES]
        direct_count = sum(1 for c in components if c.direct)
        return {"total_components": len(components), "direct_components": direct_count, "transitive_components": len(components) - direct_count, "unhashed_components": unhashed, "disallowed_licenses": disallowed_lic, "sbom_clean": len(unhashed) == 0 and len(disallowed_lic) == 0}

    def diff_releases(self, baseline: List[SbomComponent], candidate: List[SbomComponent]) -> Dict[str, List[str]]:
        base_map = {c.name: c.version for c in baseline}
        cand_map = {c.name: c.version for c in candidate}
        return {"added": sorted(n for n in cand_map if n not in base_map), "removed": sorted(n for n in base_map if n not in cand_map), "changed_versions": sorted(n for n in cand_map if n in base_map and cand_map[n] != base_map[n])}


class SlsaProvenanceVerifier:
    """Validates SLSA v1.0 provenance predicates against trusted builders and source repositories."""

    def __init__(self, trusted_builders: Set[str], trusted_repo_prefix: str) -> None:
        self.trusted_builders = trusted_builders
        self.trusted_repo_prefix = trusted_repo_prefix

    def verify(self, provenance: Dict[str, Any], expected_digest: str) -> Dict[str, Any]:
        reasons: List[str] = []
        if provenance.get("subject_digest") != expected_digest:
            reasons.append("SUBJECT_DIGEST_MISMATCH")
        if provenance.get("builder_id") not in self.trusted_builders:
            reasons.append("UNTRUSTED_BUILDER")
        if not str(provenance.get("source_repo", "")).startswith(self.trusted_repo_prefix):
            reasons.append("UNTRUSTED_SOURCE_REPO")
        if len(str(provenance.get("commit_sha", ""))) != 40:
            reasons.append("INVALID_COMMIT_SHA")
        if not provenance.get("hermetic", False):
            reasons.append("NON_HERMETIC_BUILD")
        if not provenance.get("rekor_log_index"):
            reasons.append("MISSING_REKOR_ENTRY")
        return {"verified": len(reasons) == 0, "reasons": reasons}


class VexTriageScorer:
    """Applies OpenVEX exploitability status to separate reachable CVEs from dormant false positives."""

    def evaluate(self, advisories: List[Dict[str, Any]]) -> Dict[str, Any]:
        actionable_critical = 0
        actionable_high = 0
        suppressed_not_affected = 0
        for adv in advisories:
            sev = str(adv.get("severity", "")).upper()
            status = str(adv.get("vex_status", "under_investigation")).lower()
            if status in ("not_affected", "fixed"):
                suppressed_not_affected += 1
                continue
            if sev == "CRITICAL":
                actionable_critical += 1
            elif sev == "HIGH":
                actionable_high += 1
        return {"actionable_critical": actionable_critical, "actionable_high": actionable_high, "suppressed_not_affected": suppressed_not_affected, "gate_pass": actionable_critical == 0}
