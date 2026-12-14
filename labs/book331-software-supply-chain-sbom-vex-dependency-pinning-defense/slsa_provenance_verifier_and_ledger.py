#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Lab #118 (Book 331) -- SLSA v1.0 Provenance Verifier & Tamper-Evident Supply Chain Audit Ledger
Zero-dependency Python 3.11+ stdlib implementation.
"""
from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any, Dict, List, Optional, Set


SLSA_V1_PREDICATE = "https://slsa.dev/provenance/v1"


class SlsaProvenanceVerifier:
    """Offline in-toto / SLSA v1.0 provenance and reproducible build verifier."""

    def __init__(self, trusted_builders: Set[str], signing_key: bytes, min_level: int = 3) -> None:
        if not signing_key:
            raise ValueError("signing_key must be non-empty")
        self.trusted_builders = set(trusted_builders)
        self.signing_key = signing_key
        self.min_level = min_level

    def sign_statement(self, statement: Dict[str, Any]) -> Dict[str, Any]:
        canonical = json.dumps(statement, sort_keys=True, separators=(",", ":")).encode("utf-8")
        sig = hmac.new(self.signing_key, canonical, hashlib.sha256).hexdigest()
        return {
            "payloadType": "application/vnd.in-toto+json",
            "statement": statement,
            "signature_hmac_sha256": sig,
        }

    def verify_envelope(
        self,
        envelope: Dict[str, Any],
        expected_artifact_name: str,
        expected_sha256: str,
    ) -> Dict[str, Any]:
        errors: List[str] = []
        stmt = envelope.get("statement") or {}
        sig = str(envelope.get("signature_hmac_sha256", ""))
        canonical = json.dumps(stmt, sort_keys=True, separators=(",", ":")).encode("utf-8")
        expected_sig = hmac.new(self.signing_key, canonical, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected_sig):
            errors.append("SIGNATURE_INVALID")

        if stmt.get("predicateType") != SLSA_V1_PREDICATE:
            errors.append("PREDICATE_TYPE_INVALID")

        subjects = stmt.get("subject") or []
        subject_match = False
        for s in subjects:
            if s.get("name") == expected_artifact_name and str((s.get("digest") or {}).get("sha256", "")).lower() == expected_sha256.lower():
                subject_match = True
                break
        if not subject_match:
            errors.append("SUBJECT_DIGEST_MISMATCH")

        pred = stmt.get("predicate") or {}
        run_details = pred.get("runDetails") or {}
        builder_id = str((run_details.get("builder") or {}).get("id", ""))
        if builder_id not in self.trusted_builders:
            errors.append("UNTRUSTED_BUILDER")

        build_def = pred.get("buildDefinition") or {}
        internal_params = build_def.get("internalParameters") or {}
        level = int(internal_params.get("slsa_build_level", 0))
        if level < self.min_level:
            errors.append(f"SLSA_LEVEL_BELOW_{self.min_level}")
        if not internal_params.get("hermetic", False):
            errors.append("NON_HERMETIC_BUILD")

        return {
            "verified": len(errors) == 0,
            "errors": errors,
            "builder_id": builder_id,
            "slsa_level": level,
        }

    @staticmethod
    def verify_reproducible_parity(builder_outputs: Dict[str, str], source_date_epoch: Optional[int]) -> Dict[str, Any]:
        if source_date_epoch is None or source_date_epoch <= 0:
            return {"reproducible": False, "reason": "MISSING_SOURCE_DATE_EPOCH", "builders": len(builder_outputs)}
        if len(builder_outputs) < 2:
            return {"reproducible": False, "reason": "INSUFFICIENT_BUILDERS", "builders": len(builder_outputs)}
        unique_digests = {v.lower() for v in builder_outputs.values()}
        if len(unique_digests) != 1:
            return {"reproducible": False, "reason": "BITWISE_DIGEST_DRIFT", "unique_digests": sorted(unique_digests)}
        return {
            "reproducible": True,
            "reason": "BITWISE_PARITY_VERIFIED",
            "digest": next(iter(unique_digests)),
            "builders": len(builder_outputs),
        }


class SupplyChainAuditLedger:
    """Tamper-evident HMAC-SHA256 chained audit ledger for SBOM/VEX/SLSA admission events."""

    GENESIS = "0" * 64

    def __init__(self, hmac_key: bytes) -> None:
        if not hmac_key:
            raise ValueError("hmac_key must be non-empty")
        self._key = hmac_key
        self._entries: List[Dict[str, Any]] = []

    def append(self, event_type: str, artifact_sha256: str, decision: str, metadata: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        prev_hash = self._entries[-1]["chain_hash"] if self._entries else self.GENESIS
        seq = len(self._entries) + 1
        body = {
            "seq": seq,
            "event_type": event_type,
            "artifact_sha256": artifact_sha256,
            "decision": decision,
            "metadata": metadata or {},
            "prev_hash": prev_hash,
        }
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        chain_hash = hmac.new(self._key, canonical, hashlib.sha256).hexdigest()
        record = dict(body)
        record["chain_hash"] = chain_hash
        self._entries.append(record)
        return dict(record)

    def verify_chain(self) -> Dict[str, Any]:
        expected_prev = self.GENESIS
        for idx, rec in enumerate(self._entries):
            if rec.get("prev_hash") != expected_prev:
                return {"valid": False, "failed_index": idx, "reason": "PREV_HASH_MISMATCH", "count": len(self._entries)}
            body = {k: v for k, v in rec.items() if k != "chain_hash"}
            canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
            calc = hmac.new(self._key, canonical, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(calc, str(rec.get("chain_hash", ""))):
                return {"valid": False, "failed_index": idx, "reason": "HMAC_MISMATCH", "count": len(self._entries)}
            expected_prev = calc
        return {"valid": True, "failed_index": None, "reason": "OK", "count": len(self._entries)}

    def export_entries(self) -> List[Dict[str, Any]]:
        return [dict(e) for e in self._entries]
