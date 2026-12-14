#!/usr/bin/env python3
"""
Book296 Companion Lab -- Module 3: SBOM Dependency & Drift Engine, CVE/KEV/OpenVEX Risk Gate,
Kubernetes Admission Controller Policy Engine & HMAC-SHA256 Supply-Chain Audit Chain.
Zero third-party dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from typing import Any

PURL_RX = re.compile(r"^pkg:[a-z0-9.+-]+/[A-Za-z0-9._@%/-]+@[A-Za-z0-9._+-]+$")
DIGEST_IMAGE_RX = re.compile(r"^[a-z0-9./:_-]+@sha256:[0-9a-f]{64}$")


class SBOMDependencyAndDriftEngine:
    """Validates CycloneDX/SPDX SBOM components, license policy, lockfile hash drift, and dependency confusion."""

    def __init__(
        self,
        denied_licenses: set[str] | None = None,
        internal_namespaces: set[str] | None = None,
    ) -> None:
        self.denied_licenses = set(denied_licenses or {"AGPL-3.0-only", "GPL-3.0-only", "UNKNOWN"})
        self.internal_namespaces = set(internal_namespaces or {"@laabe-internal/", "laabe-priv-"})

    def audit_sbom(
        self,
        sbom_doc: dict[str, Any],
        expected_lockfile_hashes: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        fmt = str(sbom_doc.get("bomFormat", "")).upper()
        if fmt not in ("CYCLONEDX", "SPDX"):
            return {"valid": False, "violations": ["UNSUPPORTED_SBOM_FORMAT"]}

        components = sbom_doc.get("components", [])
        if not components:
            return {"valid": False, "violations": ["EMPTY_SBOM_COMPONENTS"]}

        violations: list[str] = []
        seen_map: dict[str, str] = {}
        for comp in components:
            name = str(comp.get("name", ""))
            purl = str(comp.get("purl", ""))
            lic = str(comp.get("license", "UNKNOWN"))
            sha = str(comp.get("sha256", ""))
            registry = str(comp.get("registry", "public"))

            if not PURL_RX.match(purl):
                violations.append(f"INVALID_PURL:{name}")
            if lic in self.denied_licenses:
                violations.append(f"DENIED_LICENSE:{name}:{lic}")
            if any(name.startswith(ns) for ns in self.internal_namespaces) and registry == "public":
                violations.append(f"DEPENDENCY_CONFUSION_RISK:{name}")
            seen_map[name] = sha

        if expected_lockfile_hashes:
            for pkg, exp_sha in sorted(expected_lockfile_hashes.items()):
                actual = seen_map.get(pkg)
                if actual is None:
                    violations.append(f"LOCKFILE_MISSING_PKG:{pkg}")
                elif actual != exp_sha:
                    violations.append(f"LOCKFILE_HASH_DRIFT:{pkg}")

        return {"valid": len(violations) == 0, "component_count": len(components), "violations": violations}


class CVEVEXRiskGate:
    """Evaluates CVEs against CVSS, CISA KEV, EPSS, OpenVEX status, and time-bound <=30d waivers."""

    VALID_VEX_STATUSES = {"not_affected", "fixed", "affected", "under_investigation"}

    def __init__(self, max_waiver_days: int = 30, epss_high_threshold: float = 0.70) -> None:
        if not (1 <= max_waiver_days <= 30):
            raise ValueError("max_waiver_days must be in [1, 30]")
        self.max_waiver_days = max_waiver_days
        self.epss_high_threshold = epss_high_threshold

    def evaluate(
        self,
        vulnerabilities: list[dict[str, Any]],
        vex_statements: dict[str, dict[str, Any]] | None = None,
        waivers: dict[str, dict[str, Any]] | None = None,
        now_ts: int = 1700000000,
    ) -> dict[str, Any]:
        vex_map = vex_statements or {}
        waiver_map = waivers or {}
        blocked: list[dict[str, Any]] = []
        suppressed: list[str] = []

        for v in vulnerabilities:
            cve = str(v["cve_id"])
            sev = str(v.get("severity", "LOW")).upper()
            cvss = float(v.get("cvss", 0.0))
            in_kev = bool(v.get("cisa_kev", False))
            epss = float(v.get("epss", 0.0))

            must_block = sev == "CRITICAL" or cvss >= 9.0 or in_kev or (sev == "HIGH" and epss >= self.epss_high_threshold)
            if not must_block:
                continue

            vex = vex_map.get(cve)
            if vex and vex.get("status") in ("not_affected", "fixed") and vex.get("justification"):
                suppressed.append(f"{cve}:VEX_{vex['status'].upper()}")
                continue

            waiver = waiver_map.get(cve)
            if waiver and not in_kev:
                issued = int(waiver.get("issued_at", 0))
                expires = int(waiver.get("expires_at", 0))
                duration_days = (expires - issued) / 86400.0
                if issued <= now_ts < expires and 0 < duration_days <= self.max_waiver_days and waiver.get("approver"):
                    suppressed.append(f"{cve}:WAIVED")
                    continue

            blocked.append({"cve_id": cve, "severity": sev, "cisa_kev": in_kev, "epss": epss})

        return {
            "decision": "DENY" if blocked else "ALLOW",
            "blocked_count": len(blocked),
            "blocked": blocked,
            "suppressed": suppressed,
        }


class SupplyChainAuditChain:
    """Tamper-evident HMAC-SHA256 ledger for signing, attestation, and admission decisions."""

    def __init__(self, secret_key: str) -> None:
        if len(secret_key) < 8:
            raise ValueError("secret_key must be >= 8 chars")
        self._key = secret_key.encode("utf-8")
        self.entries: list[dict[str, Any]] = []

    def _sign(self, prev: str, seq: int, event_type: str, actor: str, payload: dict[str, Any], ts: int) -> str:
        canon = json.dumps(
            {"prev": prev, "seq": seq, "event_type": event_type, "actor": actor, "payload": payload, "ts": ts},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return hmac.new(self._key, canon, hashlib.sha256).hexdigest()

    def append(self, event_type: str, actor: str, payload: dict[str, Any], ts: int) -> dict[str, Any]:
        prev = self.entries[-1]["hmac"] if self.entries else "0" * 64
        seq = len(self.entries) + 1
        sig = self._sign(prev, seq, event_type, actor, payload, ts)
        entry = {"seq": seq, "prev": prev, "event_type": event_type, "actor": actor, "payload": payload, "ts": ts, "hmac": sig}
        self.entries.append(entry)
        return entry

    def verify(self) -> dict[str, Any]:
        prev = "0" * 64
        for idx, e in enumerate(self.entries, 1):
            if e["seq"] != idx or e["prev"] != prev:
                return {"valid": False, "broken_seq": idx, "reason": "SEQUENCE_OR_LINK_MISMATCH"}
            expected = self._sign(e["prev"], e["seq"], e["event_type"], e["actor"], e["payload"], e["ts"])
            if not hmac.compare_digest(expected, e["hmac"]):
                return {"valid": False, "broken_seq": idx, "reason": "HMAC_MISMATCH"}
            prev = e["hmac"]
        return {"valid": True, "length": len(self.entries)}


class AdmissionControllerPolicyEngine:
    """Fail-closed Kubernetes-style admission controller enforcing digest pin, Cosign+Rekor, SLSA L3, SBOM & CVE/VEX."""

    def __init__(self, audit_chain: SupplyChainAuditChain | None = None, enforce_mode: bool = True) -> None:
        self.audit_chain = audit_chain
        self.enforce_mode = enforce_mode

    def admit_deployment(
        self,
        image_ref: str,
        cosign_result: dict[str, Any],
        slsa_result: dict[str, Any],
        sbom_result: dict[str, Any],
        cve_result: dict[str, Any],
        actor: str = "admission-controller",
        ts: int = 1700000500,
    ) -> dict[str, Any]:
        reasons: list[str] = []
        if not DIGEST_IMAGE_RX.match(image_ref):
            reasons.append("IMAGE_NOT_DIGEST_PINNED")
        if not cosign_result.get("verified"):
            reasons.append(f"COSIGN_FAILED:{cosign_result.get('reason', 'UNKNOWN')}")
        if not slsa_result.get("compliant_l3"):
            reasons.append(f"SLSA_L3_FAILED:LEVEL_{slsa_result.get('slsa_level', 0)}")
        if not sbom_result.get("valid"):
            reasons.append("SBOM_POLICY_FAILED")
        if cve_result.get("decision") != "ALLOW":
            reasons.append("CVE_VEX_GATE_DENIED")

        allowed = len(reasons) == 0 or (not self.enforce_mode)
        verdict = {
            "allowed": allowed,
            "mode": "enforce" if self.enforce_mode else "audit",
            "image_ref": image_ref,
            "reasons": reasons,
        }
        if self.audit_chain is not None:
            self.audit_chain.append("ADMISSION_DECISION", actor, verdict, ts)
        return verdict
