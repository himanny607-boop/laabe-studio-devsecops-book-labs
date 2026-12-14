#!/usr/bin/env python3
"""SLSA v1.0 Build Level evaluator, hermetic lockfile digest verifier & in-toto provenance builder."""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from typing import Any


SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class SlsaLevelEvaluator:
    """Computes SLSA v1.0 Build Track Level (0-3) and readiness score."""

    def evaluate(
        self,
        provenance_generated: bool,
        control_plane_signed: bool,
        ephemeral_isolated_runner: bool,
        hermetic_network_none: bool,
        reproducible_digest_match: bool,
    ) -> dict[str, Any]:
        if not provenance_generated:
            level = 0
        elif not control_plane_signed:
            level = 1
        elif not ephemeral_isolated_runner:
            level = 2
        else:
            level = 3

        score = 20 * level
        if hermetic_network_none:
            score += 20
        if reproducible_digest_match:
            score += 20
        return {
            "slsa_build_level": level,
            "hermetic_verified": hermetic_network_none and reproducible_digest_match,
            "readiness_score": min(100, score),
            "meets_slsa_l3": level == 3 and hermetic_network_none,
        }


class HermeticLockfileVerifier:
    """Verifies dependency manifests use strict immutable SHA-256 digests with zero mutable tags."""

    def verify_dependencies(self, deps: list[dict[str, str]]) -> dict[str, Any]:
        if not deps:
            raise ValueError("Dependency list cannot be empty")
        unpinned: list[str] = []
        merkle_inputs: list[str] = []
        for dep in deps:
            name = dep.get("name", "")
            ref = dep.get("ref", "")
            digest = dep.get("sha256", "")
            if not name or not SHA256_RE.match(digest) or ref in ("latest", "main", "*"):
                unpinned.append(name or "<unnamed>")
            merkle_inputs.append(f"{name}@{digest}")
        root_digest = hashlib.sha256("|".join(sorted(merkle_inputs)).encode("utf-8")).hexdigest()
        return {
            "hermetic_ok": len(unpinned) == 0,
            "unpinned_dependencies": unpinned,
            "dependency_count": len(deps),
            "lockfile_merkle_sha256": root_digest,
        }


class ProvenanceAttestationBuilder:
    """Builds and verifies in-toto v1 / SLSA Provenance v1.0 statements."""

    STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
    PREDICATE_TYPE = "https://slsa.dev/provenance/v1"

    def issue(
        self,
        subject_name: str,
        subject_sha256: str,
        builder_id: str,
        source_uri: str,
        signing_key: str,
    ) -> dict[str, Any]:
        if not SHA256_RE.match(subject_sha256):
            raise ValueError("Invalid subject sha256 digest")
        if len(signing_key) < 16:
            raise ValueError("Signing key must be >= 16 characters")
        statement = {
            "_type": self.STATEMENT_TYPE,
            "subject": [{"name": subject_name, "digest": {"sha256": subject_sha256}}],
            "predicateType": self.PREDICATE_TYPE,
            "predicate": {
                "buildDefinition": {
                    "buildType": "https://slsa.dev/container-based-build/v1",
                    "externalParameters": {"source": source_uri},
                },
                "runDetails": {
                    "builder": {"id": builder_id},
                },
            },
        }
        canonical = json.dumps(statement, sort_keys=True).encode("utf-8")
        sig = hmac.new(signing_key.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
        return {"statement": statement, "dsse_hmac_sha256": sig}

    def verify(
        self,
        bundle: dict[str, Any],
        expected_subject_sha256: str,
        expected_builder_id: str,
        signing_key: str,
    ) -> bool:
        statement = bundle.get("statement", {})
        canonical = json.dumps(statement, sort_keys=True).encode("utf-8")
        expected_sig = hmac.new(signing_key.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected_sig, bundle.get("dsse_hmac_sha256", "")):
            return False
        subj_digest = statement.get("subject", [{}])[0].get("digest", {}).get("sha256", "")
        builder = statement.get("predicate", {}).get("runDetails", {}).get("builder", {}).get("id", "")
        return subj_digest == expected_subject_sha256 and builder == expected_builder_id
