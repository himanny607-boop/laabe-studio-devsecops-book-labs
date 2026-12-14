#!/usr/bin/env python3
"""
Book312 Companion Lab (Lab #109) -- Module 3:
in-toto v1 / SLSA Provenance v1.0 Verifier & Level Scorer (L0-L3),
DSSE PAE Signer/Verifier, Append-Only Rekor Transparency Log Chain,
CycloneDX/SPDX SBOM + CISA KEV/OpenVEX Gate & HMAC-SHA256 Supply-Chain Ledger.
Zero third-party dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
from dataclasses import dataclass
from typing import Any

IN_TOTO_STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
SLSA_PROVENANCE_V1 = "https://slsa.dev/provenance/v1"


def dsse_pae(payload_type: str, payload: bytes) -> bytes:
    pt_bytes = payload_type.encode("utf-8")
    return (
        f"DSSEv1 {len(pt_bytes)} ".encode("ascii")
        + pt_bytes
        + f" {len(payload)} ".encode("ascii")
        + payload
    )


class DsseAndRekorVerifier:
    def __init__(self, signing_key: bytes, trusted_key_id: str = "fulcio-ephemeral-2027") -> None:
        self._key = signing_key
        self.trusted_key_id = trusted_key_id
        self._rekor_log: list[dict[str, Any]] = []

    def sign_dsse_envelope(self, payload_type: str, payload_obj: dict[str, Any]) -> dict[str, Any]:
        raw = json.dumps(payload_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
        pae = dsse_pae(payload_type, raw)
        sig_bytes = hmac.new(self._key, pae, hashlib.sha256).digest()
        return {
            "payloadType": payload_type,
            "payload": base64.b64encode(raw).decode("ascii"),
            "signatures": [
                {
                    "keyid": self.trusted_key_id,
                    "sig": base64.b64encode(sig_bytes).decode("ascii"),
                }
            ],
        }

    def verify_dsse_envelope(self, envelope: dict[str, Any]) -> dict[str, Any]:
        pt = envelope.get("payloadType")
        b64_payload = envelope.get("payload")
        sigs = envelope.get("signatures")
        if not isinstance(pt, str) or not isinstance(b64_payload, str) or not isinstance(sigs, list) or not sigs:
            return {"valid": False, "reason": "MALFORMED_DSSE_ENVELOPE"}
        try:
            raw = base64.b64decode(b64_payload.encode("ascii"), validate=True)
        except Exception:
            return {"valid": False, "reason": "INVALID_BASE64_PAYLOAD"}

        pae = dsse_pae(pt, raw)
        expected_sig = hmac.new(self._key, pae, hashlib.sha256).digest()
        matched = False
        for s in sigs:
            if s.get("keyid") != self.trusted_key_id:
                continue
            try:
                got = base64.b64decode(str(s.get("sig", "")).encode("ascii"), validate=True)
            except Exception:
                continue
            if hmac.compare_digest(got, expected_sig):
                matched = True
                break
        if not matched:
            return {"valid": False, "reason": "DSSE_SIGNATURE_INVALID"}
        try:
            decoded_obj = json.loads(raw.decode("utf-8"))
        except Exception:
            return {"valid": False, "reason": "PAYLOAD_NOT_JSON"}
        return {"valid": True, "reason": "DSSE_VERIFIED", "payload": decoded_obj}

    def append_rekor_entry(self, artifact_sha256: str, envelope: dict[str, Any], timestamp: int) -> dict[str, Any]:
        prev = self._rekor_log[-1]["leaf_hash"] if self._rekor_log else ("0" * 64)
        idx = len(self._rekor_log) + 1
        env_hash = hashlib.sha256(json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
        body = {
            "log_index": idx,
            "prev_hash": prev,
            "artifact_sha256": artifact_sha256,
            "envelope_sha256": env_hash,
            "timestamp": timestamp,
        }
        leaf = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
        entry = dict(body)
        entry["leaf_hash"] = leaf
        self._rekor_log.append(entry)
        return entry

    def verify_rekor_chain(self) -> dict[str, Any]:
        prev = "0" * 64
        for i, entry in enumerate(self._rekor_log, 1):
            if entry.get("log_index") != i:
                return {"valid": False, "failed_index": i, "reason": "REKOR_INDEX_GAP"}
            if entry.get("prev_hash") != prev:
                return {"valid": False, "failed_index": i, "reason": "REKOR_PREV_MISMATCH"}
            body = {k: v for k, v in entry.items() if k != "leaf_hash"}
            expected = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
            if not hmac.compare_digest(str(entry.get("leaf_hash", "")), expected):
                return {"valid": False, "failed_index": i, "reason": "REKOR_LEAF_TAMPERED"}
            prev = expected
        return {"valid": True, "entries": len(self._rekor_log), "root_hash": prev}


class SlsaProvenanceVerifier:
    def __init__(self, trusted_builders: set[str], allowed_source_repos: set[str]) -> None:
        self.trusted_builders = set(trusted_builders)
        self.allowed_source_repos = set(allowed_source_repos)

    def build_slsa_v1_statement(
        self,
        *,
        artifact_name: str,
        artifact_sha256: str,
        builder_id: str,
        source_repo: str,
        source_commit_sha: str,
        workflow_path: str,
        isolated_platform_build: bool = True,
        signed_provenance: bool = True,
    ) -> dict[str, Any]:
        return {
            "_type": IN_TOTO_STATEMENT_TYPE,
            "subject": [{"name": artifact_name, "digest": {"sha256": artifact_sha256}}],
            "predicateType": SLSA_PROVENANCE_V1,
            "predicate": {
                "buildDefinition": {
                    "buildType": "https://slsa-framework.github.io/github-actions-buildtypes/workflow/v1",
                    "externalParameters": {
                        "workflow": {
                            "repository": source_repo,
                            "path": workflow_path,
                            "ref": "refs/heads/main",
                        }
                    },
                    "resolvedDependencies": [
                        {"uri": source_repo, "digest": {"gitCommit": source_commit_sha}}
                    ],
                },
                "runDetails": {
                    "builder": {"id": builder_id},
                    "metadata": {
                        "isolated": isolated_platform_build,
                        "signed": signed_provenance,
                    },
                },
            },
        }

    def evaluate_statement(
        self,
        statement: dict[str, Any],
        expected_artifact_sha256: str,
        dsse_verified: bool,
    ) -> dict[str, Any]:
        if statement.get("_type") != IN_TOTO_STATEMENT_TYPE:
            return {"slsa_level": 0, "passed": False, "reason": "INVALID_STATEMENT_TYPE"}
        if statement.get("predicateType") != SLSA_PROVENANCE_V1:
            return {"slsa_level": 0, "passed": False, "reason": "INVALID_PREDICATE_TYPE"}
        subjects = statement.get("subject", [])
        if not any(s.get("digest", {}).get("sha256") == expected_artifact_sha256 for s in subjects if isinstance(s, dict)):
            return {"slsa_level": 0, "passed": False, "reason": "SUBJECT_DIGEST_MISMATCH"}

        pred = statement.get("predicate", {})
        bd = pred.get("buildDefinition", {})
        rd = pred.get("runDetails", {})
        builder_id = str(rd.get("builder", {}).get("id", ""))
        repo = str(bd.get("externalParameters", {}).get("workflow", {}).get("repository", ""))
        deps = bd.get("resolvedDependencies", [])
        commit = str(deps[0].get("digest", {}).get("gitCommit", "")) if deps else ""
        meta = rd.get("metadata", {})
        isolated = bool(meta.get("isolated", False))

        # Level 1: Provenance exists and matches subject digest
        level = 1
        if repo not in self.allowed_source_repos:
            return {"slsa_level": 0, "passed": False, "reason": f"UNTRUSTED_SOURCE_REPO:{repo}"}
        if len(commit) != 40 or any(c not in "0123456789abcdef" for c in commit.lower()):
            return {"slsa_level": 1, "passed": False, "reason": "UNPINNED_SOURCE_COMMIT"}

        # Level 2: Trusted hosted builder + signed DSSE provenance
        if dsse_verified and builder_id in self.trusted_builders:
            level = 2
            # Level 3: Isolated non-falsifiable platform build
            if isolated:
                level = 3

        return {
            "slsa_level": level,
            "passed": level >= 3,
            "builder_id": builder_id,
            "source_repo": repo,
            "reason": "SLSA_L3_VERIFIED" if level >= 3 else f"BELOW_SLSA_L3:L{level}",
        }


@dataclass(frozen=True)
class SbomComponent:
    purl: str
    license_id: str
    sha256: str


@dataclass(frozen=True)
class VulnFinding:
    cve_id: str
    purl: str
    cvss: float
    in_cisa_kev: bool
    vex_status: str = "affected"  # "affected" | "not_affected" | "fixed"
    waiver_days: int = 0


class SbomAndVexPolicyGate:
    FORBIDDEN_LICENSES = frozenset({"GPL-3.0-only", "AGPL-3.0-only", "SSPL-1.0"})

    def evaluate(
        self,
        *,
        components: list[SbomComponent],
        lockfile_hashes: dict[str, str],
        vulns: list[VulnFinding],
        max_waiver_days: int = 30,
    ) -> dict[str, Any]:
        blockers: list[str] = []
        if not components:
            blockers.append("EMPTY_SBOM")
        seen_purls = set()
        for comp in components:
            if not comp.purl.startswith("pkg:"):
                blockers.append(f"INVALID_PURL:{comp.purl}")
            seen_purls.add(comp.purl)
            if comp.license_id in self.FORBIDDEN_LICENSES:
                blockers.append(f"FORBIDDEN_LICENSE:{comp.purl}:{comp.license_id}")
            if comp.purl not in lockfile_hashes:
                blockers.append(f"MISSING_LOCKFILE_ENTRY:{comp.purl}")
            elif not hmac.compare_digest(comp.sha256, lockfile_hashes[comp.purl]):
                blockers.append(f"LOCKFILE_HASH_DRIFT:{comp.purl}")

        for lf_purl in sorted(lockfile_hashes.keys()):
            if lf_purl not in seen_purls:
                blockers.append(f"UNDECLARED_LOCKFILE_DEP:{lf_purl}")

        for v in vulns:
            if v.vex_status in {"not_affected", "fixed"}:
                continue
            if v.in_cisa_kev:
                blockers.append(f"CISA_KEV_BLOCKED:{v.cve_id}")
            elif v.cvss >= 9.0:
                blockers.append(f"CRITICAL_CVE_BLOCKED:{v.cve_id}")
            elif v.cvss >= 7.0:
                if v.waiver_days <= 0 or v.waiver_days > max_waiver_days:
                    blockers.append(f"HIGH_CVE_UNWAIVED_OR_EXPIRED:{v.cve_id}")

        return {"allowed": len(blockers) == 0, "blockers": blockers}


class SupplyChainAuditLedger:
    GENESIS = "0" * 64

    def __init__(self, hmac_key: bytes) -> None:
        self._key = hmac_key
        self._entries: list[dict[str, Any]] = []

    def append(self, *, event_type: str, artifact_sha256: str, decision: str, meta: dict[str, Any], timestamp: int) -> dict[str, Any]:
        prev = self._entries[-1]["entry_hmac"] if self._entries else self.GENESIS
        seq = len(self._entries) + 1
        body = {
            "seq": seq,
            "prev_hash": prev,
            "event_type": event_type,
            "artifact_sha256": artifact_sha256,
            "decision": decision,
            "meta": meta,
            "timestamp": timestamp,
        }
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        digest = hmac.new(self._key, canonical, hashlib.sha256).hexdigest()
        entry = dict(body)
        entry["entry_hmac"] = digest
        self._entries.append(entry)
        return entry

    @property
    def entries(self) -> list[dict[str, Any]]:
        return self._entries

    def verify_chain(self) -> dict[str, Any]:
        prev = self.GENESIS
        for idx, entry in enumerate(self._entries, 1):
            if entry.get("seq") != idx:
                return {"valid": False, "failed_seq": idx, "reason": "SEQ_GAP"}
            if entry.get("prev_hash") != prev:
                return {"valid": False, "failed_seq": idx, "reason": "PREV_HASH_MISMATCH"}
            body = {k: v for k, v in entry.items() if k != "entry_hmac"}
            canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
            expected = hmac.new(self._key, canonical, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(str(entry.get("entry_hmac", "")), expected):
                return {"valid": False, "failed_seq": idx, "reason": "HMAC_TAMPER_DETECTED"}
            prev = expected
        return {"valid": True, "length": len(self._entries), "head_hmac": prev}
