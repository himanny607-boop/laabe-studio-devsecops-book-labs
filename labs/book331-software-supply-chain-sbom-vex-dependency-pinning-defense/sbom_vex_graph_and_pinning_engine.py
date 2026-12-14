#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Lab #118 (Book 331) -- SBOM Dependency Graph, OpenVEX Evaluator & Pinning Engine
Zero-dependency Python 3.11+ stdlib implementation.
"""
from __future__ import annotations

import hashlib
import re
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

from sbom_vex_supply_chain_auditor import (
    APPROVED_LICENSES,
    CONTAINER_DIGEST_RE,
    FORBIDDEN_LICENSES,
    GH_ACTION_SHA_RE,
    MUTABLE_VERSION_RE,
    SHA256_HEX_RE,
    VALID_VEX_JUSTIFICATIONS,
    detect_typosquat,
)


def canonical_purl(ecosystem: str, name: str, version: str, namespace: Optional[str] = None) -> str:
    eco = ecosystem.strip().lower()
    nm = name.strip()
    ver = version.strip()
    if not eco or not nm or not ver:
        raise ValueError("ecosystem, name, and version are required for canonical PURL")
    if namespace:
        ns = namespace.strip().strip("/")
        return f"pkg:{eco}/{ns}/{nm}@{ver}"
    return f"pkg:{eco}/{nm}@{ver}"


def compute_artifact_sha256(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


class SbomDependencyGraphEngine:
    """Directed SBOM dependency graph analyzer: depth, cycles, blast radius, and lockfile parity."""

    def __init__(self, root_id: str, components: List[Dict[str, Any]], edges: Dict[str, List[str]]) -> None:
        self.root_id = root_id
        self.components: Dict[str, Dict[str, Any]] = {c["id"]: c for c in components}
        self.edges: Dict[str, List[str]] = {k: list(v) for k, v in edges.items()}

    def compute_depths(self) -> Dict[str, int]:
        depths: Dict[str, int] = {self.root_id: 0}
        q: deque[str] = deque([self.root_id])
        while q:
            curr = q.popleft()
            d = depths[curr]
            for nxt in self.edges.get(curr, []):
                if nxt not in depths:
                    depths[nxt] = d + 1
                    q.append(nxt)
        return depths

    def max_depth(self) -> int:
        depths = self.compute_depths()
        return max(depths.values()) if depths else 0

    def detect_cycles(self) -> List[List[str]]:
        visited: Set[str] = set()
        in_stack: Set[str] = set()
        stack: List[str] = []
        cycles: List[List[str]] = []

        def dfs(node: str) -> None:
            visited.add(node)
            in_stack.add(node)
            stack.append(node)
            for nxt in self.edges.get(node, []):
                if nxt not in visited:
                    dfs(nxt)
                elif nxt in in_stack:
                    idx = stack.index(nxt)
                    cycles.append(stack[idx:] + [nxt])
            stack.pop()
            in_stack.remove(node)

        all_nodes = set(self.components.keys()) | set(self.edges.keys()) | {self.root_id}
        for n in sorted(all_nodes):
            if n not in visited:
                dfs(n)
        return cycles

    def vulnerable_blast_radius(self, target_comp_id: str) -> Set[str]:
        reverse_edges: Dict[str, List[str]] = {}
        for src, dsts in self.edges.items():
            for dst in dsts:
                reverse_edges.setdefault(dst, []).append(src)
        impacted: Set[str] = set()
        q: deque[str] = deque([target_comp_id])
        while q:
            cur = q.popleft()
            for parent in reverse_edges.get(cur, []):
                if parent not in impacted:
                    impacted.add(parent)
                    q.append(parent)
        return impacted

    def detect_phantom_dependencies(self, runtime_imports: Set[str]) -> List[str]:
        declared_names = {c.get("name", cid) for cid, c in self.components.items()}
        return sorted(runtime_imports - declared_names)

    def verify_lockfile_parity(self, lockfile_hashes: Dict[str, str]) -> Dict[str, Any]:
        mismatches: List[str] = []
        missing_in_lock: List[str] = []
        matched = 0
        for cid, comp in sorted(self.components.items()):
            name = comp.get("name", cid)
            sbom_h = str((comp.get("hashes") or {}).get("SHA-256", "")).lower()
            if name not in lockfile_hashes:
                missing_in_lock.append(name)
            elif lockfile_hashes[name].lower() != sbom_h or not SHA256_HEX_RE.match(sbom_h):
                mismatches.append(name)
            else:
                matched += 1
        return {
            "parity_ok": not mismatches and not missing_in_lock,
            "matched": matched,
            "mismatches": mismatches,
            "missing_in_lock": missing_in_lock,
        }


@dataclass
class VexEvaluationResult:
    cve_id: str
    component: str
    cvss: float
    disposition: str  # BLOCK, SUPPRESS_NOT_AFFECTED, PASS_FIXED, WARN_LOW
    reason: str


class OpenVexEvaluator:
    """Deterministic OpenVEX / CycloneDX VEX exploitability gate evaluator."""

    def __init__(self, max_vex_age_days: float = 30.0, block_cvss_threshold: float = 7.0) -> None:
        self.max_vex_age_days = max_vex_age_days
        self.block_cvss_threshold = block_cvss_threshold

    def _age_days(self, ts: str, now_iso: str) -> Optional[float]:
        try:
            t1 = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            t2 = datetime.fromisoformat(now_iso.replace("Z", "+00:00"))
            if t1.tzinfo is None:
                t1 = t1.replace(tzinfo=timezone.utc)
            if t2.tzinfo is None:
                t2 = t2.replace(tzinfo=timezone.utc)
            return (t2 - t1).total_seconds() / 86400.0
        except Exception:
            return None

    def evaluate(
        self,
        vulnerabilities: List[Dict[str, Any]],
        vex_statements: List[Dict[str, Any]],
        now_iso: str = "2027-01-15T00:00:00Z",
    ) -> Dict[str, Any]:
        vex_idx: Dict[Tuple[str, str], Dict[str, Any]] = {}
        for st in vex_statements:
            vex_idx[(str(st.get("cve_id", "")), str(st.get("component", "")))] = st

        results: List[VexEvaluationResult] = []
        blocked = 0
        suppressed = 0
        fixed = 0

        for v in vulnerabilities:
            cve = str(v.get("cve_id", ""))
            comp = str(v.get("component", ""))
            cvss = float(v.get("cvss", 0.0))
            if v.get("fixed"):
                fixed += 1
                results.append(VexEvaluationResult(cve, comp, cvss, "PASS_FIXED", "Fixed in deployed version"))
                continue
            stmt = vex_idx.get((cve, comp))
            if stmt and stmt.get("status") == "fixed":
                fixed += 1
                results.append(VexEvaluationResult(cve, comp, cvss, "PASS_FIXED", "VEX status=fixed"))
                continue
            if stmt and stmt.get("status") == "not_affected":
                just = str(stmt.get("justification", ""))
                age = self._age_days(str(stmt.get("timestamp", "")), now_iso)
                if just in VALID_VEX_JUSTIFICATIONS and age is not None and -1.0 <= age <= self.max_vex_age_days:
                    suppressed += 1
                    results.append(
                        VexEvaluationResult(cve, comp, cvss, "SUPPRESS_NOT_AFFECTED", f"Valid VEX justification={just}")
                    )
                    continue
                if cvss >= self.block_cvss_threshold:
                    blocked += 1
                    results.append(
                        VexEvaluationResult(
                            cve,
                            comp,
                            cvss,
                            "BLOCK",
                            f"Invalid or stale VEX statement (justification={just!r}, age_days={age})",
                        )
                    )
                    continue
            if cvss >= self.block_cvss_threshold:
                blocked += 1
                results.append(
                    VexEvaluationResult(cve, comp, cvss, "BLOCK", f"Unmitigated CVSS {cvss:.1f} >= {self.block_cvss_threshold}")
                )
            else:
                results.append(VexEvaluationResult(cve, comp, cvss, "WARN_LOW", f"Below blocking CVSS threshold ({cvss:.1f})"))

        return {
            "gate": "ALLOW" if blocked == 0 else "DENY",
            "blocked": blocked,
            "suppressed_by_vex": suppressed,
            "fixed": fixed,
            "evaluated": len(results),
            "results": [r.__dict__ for r in results],
        }


class PinningAndLicenseGuard:
    """Validates exact dependency pinning, container digests, GH Actions SHAs, and SPDX license expressions."""

    @staticmethod
    def is_version_strictly_pinned(version: str) -> bool:
        v = version.strip()
        if not v or MUTABLE_VERSION_RE.search(v):
            return False
        return bool(re.match(r"^[0-9]+(\.[0-9]+){1,3}([-+][A-Za-z0-9.\-]+)?$", v))

    @staticmethod
    def is_container_digest_pinned(image_ref: str) -> bool:
        return bool(CONTAINER_DIGEST_RE.search(image_ref.strip()))

    @staticmethod
    def is_github_action_sha_pinned(uses_ref: str) -> bool:
        u = uses_ref.strip()
        return u.startswith("./") or bool(GH_ACTION_SHA_RE.search(u))

    @staticmethod
    def evaluate_spdx_expression(expr: str, allowlist: Optional[Set[str]] = None) -> Dict[str, Any]:
        allowed = allowlist if allowlist is not None else APPROVED_LICENSES
        clean = expr.strip()
        if not clean or clean in FORBIDDEN_LICENSES:
            return {"allowed": False, "tokens": [clean] if clean else [], "denied_tokens": [clean or "EMPTY"]}
        # Support simple OR/AND expressions
        if " OR " in clean:
            parts = [p.strip("() ") for p in clean.split(" OR ")]
            ok_parts = [p for p in parts if p in allowed and p not in FORBIDDEN_LICENSES]
            return {"allowed": len(ok_parts) > 0, "tokens": parts, "denied_tokens": [] if ok_parts else parts}
        parts = [p.strip("() ") for p in clean.split(" AND ")]
        denied = [p for p in parts if p not in allowed or p in FORBIDDEN_LICENSES]
        return {"allowed": len(denied) == 0, "tokens": parts, "denied_tokens": denied}

    @staticmethod
    def check_package_name_safety(name: str, internal_prefixes: Optional[List[str]] = None, scoped: bool = False) -> Dict[str, Any]:
        typo = detect_typosquat(name)
        confusion = False
        for pref in internal_prefixes or []:
            if name.startswith(pref) and not scoped:
                confusion = True
        return {
            "safe": typo is None and not confusion,
            "typosquat_of": typo,
            "dependency_confusion_risk": confusion,
        }
