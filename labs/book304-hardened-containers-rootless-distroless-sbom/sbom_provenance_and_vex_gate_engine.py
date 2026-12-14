#!/usr/bin/env python3
"""
Book304 Companion Module 3 -- CycloneDX/SPDX SBOM Inventory Engine, SLSA Provenance & Cosign OIDC
Signature Verifier, Vulnerability/VEX Policy Gate & Tamper-Evident Container Supply-Chain Ledger.
Zero external dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from typing import Any


class SBOMInventoryEngine:
    """Generate and validate CycloneDX 1.5 and SPDX 2.3 container SBOMs with license & PURL checks."""

    PURL_RE = re.compile(r"^pkg:[a-z0-9.+-]+/[A-Za-z0-9._@%/-]+@[A-Za-z0-9._+-]+$")
    SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

    def __init__(self, denied_licenses: set[str] | None = None) -> None:
        self.denied_licenses = denied_licenses or {"GPL-3.0-only", "AGPL-3.0-only", "UNKNOWN"}

    def build_cyclonedx(self, image_ref: str, image_digest: str, components: list[dict[str, Any]]) -> dict[str, Any]:
        return {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "metadata": {"component": {"type": "container", "name": image_ref, "version": image_digest}},
            "components": components,
        }

    def validate_cyclonedx(self, bom: dict[str, Any]) -> dict[str, Any]:
        errors: list[str] = []
        if bom.get("bomFormat") != "CycloneDX" or bom.get("specVersion") not in ("1.4", "1.5", "1.6"):
            errors.append("invalid_cyclonedx_header")
        comps = bom.get("components", [])
        if not comps:
            errors.append("empty_component_inventory")
        for idx, c in enumerate(comps):
            purl = str(c.get("purl", ""))
            lic = str(c.get("license", "UNKNOWN"))
            sha = str(c.get("sha256", ""))
            if not self.PURL_RE.match(purl):
                errors.append(f"invalid_purl_at_{idx}")
            if not self.SHA256_RE.match(sha):
                errors.append(f"invalid_sha256_at_{idx}")
            if lic in self.denied_licenses:
                errors.append(f"denied_license:{lic}_at_{idx}")
        return {"valid": len(errors) == 0, "component_count": len(comps), "errors": errors}

    def convert_to_spdx_summary(self, bom: dict[str, Any]) -> dict[str, Any]:
        pkgs = [
            {
                "SPDXID": f"SPDXRef-Pkg-{i}",
                "name": c.get("name", f"pkg-{i}"),
                "versionInfo": c.get("version", "0.0.0"),
                "licenseConcluded": c.get("license", "NOASSERTION"),
                "checksum": f"SHA256:{c.get('sha256', '')}",
            }
            for i, c in enumerate(bom.get("components", []), 1)
        ]
        return {"spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "packages": pkgs}


class SLSAProvenanceAndSignatureVerifier:
    """Verify Cosign/Sigstore OIDC identity claims and SLSA v1.0 digest-bound build provenance."""

    def __init__(self, trusted_issuers: set[str], allowed_identities: set[str], attestation_key: bytes) -> None:
        if len(attestation_key) < 16:
            raise ValueError("attestation_key must be at least 16 bytes")
        self.trusted_issuers = trusted_issuers
        self.allowed_identities = allowed_identities
        self._key = attestation_key

    def sign_attestation(self, payload: dict[str, Any]) -> str:
        canon = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        return hmac.new(self._key, canon.encode("utf-8"), hashlib.sha256).hexdigest()

    def verify_bundle(
        self,
        *,
        expected_digest: str,
        oidc_issuer: str,
        oidc_identity: str,
        provenance: dict[str, Any],
        signature: str,
    ) -> dict[str, Any]:
        errors: list[str] = []
        if oidc_issuer not in self.trusted_issuers:
            errors.append("untrusted_oidc_issuer")
        if oidc_identity not in self.allowed_identities:
            errors.append("unauthorized_oidc_identity")

        expected_sig = self.sign_attestation(provenance)
        if not hmac.compare_digest(expected_sig, signature):
            errors.append("invalid_attestation_signature")

        if provenance.get("predicateType") != "https://slsa.dev/provenance/v1":
            errors.append("invalid_slsa_predicate_type")
        subjects = provenance.get("subject", [])
        if not any(s.get("digest", {}).get("sha256") == expected_digest for s in subjects):
            errors.append("subject_digest_mismatch")
        if not provenance.get("builder_id", "").startswith("https://"):
            errors.append("invalid_builder_id")

        return {"verified": len(errors) == 0, "errors": errors}


class VulnerabilityAndVEXPolicyGate:
    """Evaluate CVE findings against CVSS/KEV thresholds, VEX statements, and SLA age windows."""

    def __init__(self, max_high_age_days: int = 14, allow_critical: bool = False) -> None:
        self.max_high_age_days = max_high_age_days
        self.allow_critical = allow_critical

    def evaluate(self, vulns: list[dict[str, Any]], vex_statements: dict[str, dict[str, str]]) -> dict[str, Any]:
        blockers: list[str] = []
        suppressed_by_vex: list[str] = []
        warnings: list[str] = []

        for v in vulns:
            cve = str(v["cve_id"])
            sev = str(v["severity"]).upper()
            is_kev = bool(v.get("in_cisa_kev", False))
            age_days = int(v.get("age_days", 0))
            vex = vex_statements.get(cve)

            if vex and vex.get("status") in ("not_affected", "fixed") and vex.get("justification"):
                if is_kev and vex.get("status") != "fixed":
                    blockers.append(f"{cve}:kev_cannot_suppress_unfixed")
                else:
                    suppressed_by_vex.append(cve)
                continue

            if is_kev:
                blockers.append(f"{cve}:cisa_kev_active")
            elif sev == "CRITICAL" and not self.allow_critical:
                blockers.append(f"{cve}:critical_unmitigated")
            elif sev == "HIGH" and age_days > self.max_high_age_days:
                blockers.append(f"{cve}:high_sla_breached_{age_days}d")
            elif sev in ("HIGH", "MEDIUM"):
                warnings.append(cve)

        return {
            "release_allowed": len(blockers) == 0,
            "blockers": blockers,
            "suppressed_by_vex": suppressed_by_vex,
            "warnings": warnings,
        }


class ContainerSupplyChainLedger:
    """HMAC-SHA256 tamper-evident supply-chain ledger binding build, SBOM, signature, and admission."""

    GENESIS = "0" * 64

    def __init__(self, signing_key: bytes) -> None:
        if len(signing_key) < 16:
            raise ValueError("signing_key must be at least 16 bytes")
        self._key = signing_key
        self.records: list[dict[str, Any]] = []

    def append(self, stage: str, image_digest: str, verdict: str, details: dict[str, Any]) -> dict[str, Any]:
        prev = self.records[-1]["record_hash"] if self.records else self.GENESIS
        seq = len(self.records) + 1
        body = {
            "seq": seq,
            "stage": stage,
            "image_digest": image_digest,
            "verdict": verdict,
            "details": details,
            "prev_hash": prev,
        }
        canon = json.dumps(body, sort_keys=True, separators=(",", ":"))
        rh = hmac.new(self._key, canon.encode("utf-8"), hashlib.sha256).hexdigest()
        rec = dict(body)
        rec["record_hash"] = rh
        self.records.append(rec)
        return rec

    def verify_chain(self) -> dict[str, Any]:
        expected_prev = self.GENESIS
        for idx, rec in enumerate(self.records, 1):
            if rec.get("seq") != idx or rec.get("prev_hash") != expected_prev:
                return {"valid": False, "broken_at_seq": idx, "reason": "chain_link_mismatch"}
            body = {k: rec[k] for k in ("seq", "stage", "image_digest", "verdict", "details", "prev_hash")}
            canon = json.dumps(body, sort_keys=True, separators=(",", ":"))
            recomputed = hmac.new(self._key, canon.encode("utf-8"), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(recomputed, str(rec.get("record_hash", ""))):
                return {"valid": False, "broken_at_seq": idx, "reason": "hmac_mismatch"}
            expected_prev = recomputed
        return {"valid": True, "records_verified": len(self.records), "head_hash": expected_prev}
