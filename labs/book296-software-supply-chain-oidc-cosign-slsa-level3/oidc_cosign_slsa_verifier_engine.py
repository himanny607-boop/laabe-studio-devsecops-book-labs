#!/usr/bin/env python3
"""
Book296 Companion Lab -- Module 2: OIDC Workload Identity Verifier, Keyless Cosign + Rekor Merkle Ledger,
and SLSA Level 3 in-toto Provenance Engine.
Zero third-party dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
from typing import Any


def _b64u_enc(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_dec(s: str) -> bytes:
    pad = "=" * ((4 - len(s) % 4) % 4)
    return base64.urlsafe_b64decode(s + pad)


def _canon_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


class OIDCWorkloadIdentityVerifier:
    """Verifies short-lived CI OIDC JWTs (iss, aud, sub, job_workflow_ref, TTL <= 600s, jti anti-replay)."""

    def __init__(
        self,
        signing_secret: str,
        allowed_issuers: set[str] | None = None,
        expected_audience: str = "sigstore",
        max_ttl_seconds: int = 600,
    ) -> None:
        if len(signing_secret) < 8:
            raise ValueError("signing_secret must be >= 8 chars")
        self._secret = signing_secret.encode("utf-8")
        self.allowed_issuers = set(allowed_issuers or {"https://token.actions.githubusercontent.com"})
        self.expected_audience = expected_audience
        self.max_ttl_seconds = max_ttl_seconds
        self._seen_jti: set[str] = set()

    def mint_token(self, claims: dict[str, Any]) -> str:
        header = {"alg": "HS256", "typ": "JWT"}
        h_b64 = _b64u_enc(_canon_bytes(header))
        p_b64 = _b64u_enc(_canon_bytes(claims))
        signing_input = f"{h_b64}.{p_b64}".encode("ascii")
        sig = hmac.new(self._secret, signing_input, hashlib.sha256).digest()
        return f"{h_b64}.{p_b64}.{_b64u_enc(sig)}"

    def verify_token(
        self,
        token: str,
        now_ts: int,
        subject_pattern: str,
        workflow_ref_pattern: str | None = None,
        consume_jti: bool = True,
    ) -> dict[str, Any]:
        parts = token.split(".")
        if len(parts) != 3:
            return {"valid": False, "reason": "MALFORMED_JWT"}
        h_b64, p_b64, s_b64 = parts
        try:
            header = json.loads(_b64u_dec(h_b64))
            claims = json.loads(_b64u_dec(p_b64))
            sig_bytes = _b64u_dec(s_b64)
        except Exception:
            return {"valid": False, "reason": "DECODE_ERROR"}

        if header.get("alg") != "HS256":
            return {"valid": False, "reason": "DISALLOWED_ALG"}
        expected_sig = hmac.new(self._secret, f"{h_b64}.{p_b64}".encode("ascii"), hashlib.sha256).digest()
        if not hmac.compare_digest(expected_sig, sig_bytes):
            return {"valid": False, "reason": "SIGNATURE_MISMATCH"}

        iss = str(claims.get("iss", ""))
        aud = str(claims.get("aud", ""))
        sub = str(claims.get("sub", ""))
        iat = int(claims.get("iat", 0))
        nbf = int(claims.get("nbf", iat))
        exp = int(claims.get("exp", 0))
        jti = str(claims.get("jti", ""))

        if iss not in self.allowed_issuers:
            return {"valid": False, "reason": "UNTRUSTED_ISSUER"}
        if aud != self.expected_audience:
            return {"valid": False, "reason": "AUDIENCE_MISMATCH"}
        if exp <= iat or (exp - iat) > self.max_ttl_seconds:
            return {"valid": False, "reason": "TTL_EXCEEDS_SHORT_LIVED_BOUND"}
        if now_ts < nbf:
            return {"valid": False, "reason": "TOKEN_NOT_YET_VALID"}
        if now_ts >= exp:
            return {"valid": False, "reason": "TOKEN_EXPIRED"}
        if not re.fullmatch(subject_pattern, sub):
            return {"valid": False, "reason": "SUBJECT_POLICY_DENIED"}
        if workflow_ref_pattern:
            wf = str(claims.get("job_workflow_ref", ""))
            if not re.fullmatch(workflow_ref_pattern, wf):
                return {"valid": False, "reason": "WORKFLOW_REF_DENIED"}
        if not jti:
            return {"valid": False, "reason": "MISSING_JTI"}
        if jti in self._seen_jti:
            return {"valid": False, "reason": "JTI_REPLAY_DETECTED"}
        if consume_jti:
            self._seen_jti.add(jti)
        return {"valid": True, "claims": claims}


def dsse_pae(payload_type: str, payload: bytes) -> bytes:
    """Standard DSSE Pre-Authentication Encoding (PAE)."""
    pt = payload_type.encode("utf-8")
    return b"DSSEv1 " + str(len(pt)).encode("ascii") + b" " + pt + b" " + str(len(payload)).encode("ascii") + b" " + payload


class KeylessCosignAndRekorLedger:
    """Offline deterministic Fulcio short-lived cert + DSSE Cosign + Rekor Merkle transparency log."""

    def __init__(self, fulcio_ca_secret: str, rekor_log_secret: str) -> None:
        if len(fulcio_ca_secret) < 8 or len(rekor_log_secret) < 8:
            raise ValueError("CA and Rekor secrets must be >= 8 chars")
        self._ca_key = fulcio_ca_secret.encode("utf-8")
        self._rekor_key = rekor_log_secret.encode("utf-8")
        self.entries: list[dict[str, Any]] = []
        self._leaf_hashes: list[str] = []

    @staticmethod
    def _sha256_hex(data: bytes) -> str:
        return hashlib.sha256(data).hexdigest()

    def _merkle_root(self, leaves: list[str]) -> str:
        if not leaves:
            return "0" * 64
        layer = list(leaves)
        while len(layer) > 1:
            nxt: list[str] = []
            for i in range(0, len(layer), 2):
                left = layer[i]
                right = layer[i + 1] if i + 1 < len(layer) else left
                nxt.append(self._sha256_hex((left + right).encode("ascii")))
            layer = nxt
        return layer[0]

    def issue_fulcio_ephemeral_cert(self, oidc_claims: dict[str, Any], issued_at: int, ttl_seconds: int = 600) -> dict[str, Any]:
        if ttl_seconds <= 0 or ttl_seconds > 600:
            raise ValueError("Fulcio cert TTL must be 1..600 seconds")
        cert_body = {
            "san_uri": str(oidc_claims.get("job_workflow_ref", oidc_claims.get("sub", ""))),
            "oidc_issuer": str(oidc_claims.get("iss", "")),
            "sub": str(oidc_claims.get("sub", "")),
            "not_before": issued_at,
            "not_after": issued_at + ttl_seconds,
        }
        ca_sig = hmac.new(self._ca_key, _canon_bytes(cert_body), hashlib.sha256).hexdigest()
        return {"cert": cert_body, "ca_sig": ca_sig}

    def sign_artifact_keyless(
        self,
        artifact_digest: str,
        payload_type: str,
        payload_obj: dict[str, Any],
        fulcio_cert: dict[str, Any],
        signed_at: int,
    ) -> dict[str, Any]:
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", artifact_digest):
            raise ValueError("artifact_digest must be sha256:<64-hex>")
        cert = fulcio_cert["cert"]
        if not (cert["not_before"] <= signed_at <= cert["not_after"]):
            raise ValueError("Signing timestamp outside ephemeral certificate window")

        payload_bytes = _canon_bytes(payload_obj)
        pae = dsse_pae(payload_type, payload_bytes)
        ephemeral_key = hashlib.sha256(self._ca_key + fulcio_cert["ca_sig"].encode("ascii")).digest()
        sig_hex = hmac.new(ephemeral_key, pae, hashlib.sha256).hexdigest()

        envelope = {
            "payloadType": payload_type,
            "payload": base64.b64encode(payload_bytes).decode("ascii"),
            "signatures": [{"sig": sig_hex}],
        }
        log_index = len(self.entries)
        entry_body = {
            "log_index": log_index,
            "integrated_time": signed_at,
            "artifact_digest": artifact_digest,
            "envelope_sha256": self._sha256_hex(_canon_bytes(envelope)),
            "cert_sha256": self._sha256_hex(_canon_bytes(fulcio_cert)),
        }
        leaf_hash = self._sha256_hex(b"\x00" + _canon_bytes(entry_body))
        self._leaf_hashes.append(leaf_hash)
        tree_root = self._merkle_root(self._leaf_hashes)
        set_sig = hmac.new(self._rekor_key, _canon_bytes({"entry": entry_body, "root": tree_root}), hashlib.sha256).hexdigest()
        rekor_entry = {"entry": entry_body, "leaf_hash": leaf_hash, "checkpoint_root": tree_root, "set_sig": set_sig}
        self.entries.append(rekor_entry)

        return {
            "artifact_digest": artifact_digest,
            "dsse_envelope": envelope,
            "fulcio_cert": fulcio_cert,
            "rekor_bundle": rekor_entry,
        }

    def verify_bundle(
        self,
        bundle: dict[str, Any],
        expected_digest: str,
        identity_regexp: str,
        expected_issuer: str,
    ) -> dict[str, Any]:
        if bundle.get("artifact_digest") != expected_digest:
            return {"verified": False, "reason": "ARTIFACT_DIGEST_MISMATCH"}

        fcert = bundle["fulcio_cert"]
        cert = fcert["cert"]
        expected_ca_sig = hmac.new(self._ca_key, _canon_bytes(cert), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected_ca_sig, fcert["ca_sig"]):
            return {"verified": False, "reason": "INVALID_FULCIO_CERT_SIGNATURE"}

        if cert["oidc_issuer"] != expected_issuer:
            return {"verified": False, "reason": "OIDC_ISSUER_MISMATCH"}
        if not re.fullmatch(identity_regexp, cert["san_uri"]):
            return {"verified": False, "reason": "CERT_IDENTITY_POLICY_DENIED"}

        env = bundle["dsse_envelope"]
        payload_bytes = base64.b64decode(env["payload"].encode("ascii"))
        pae = dsse_pae(env["payloadType"], payload_bytes)
        ephemeral_key = hashlib.sha256(self._ca_key + fcert["ca_sig"].encode("ascii")).digest()
        expected_dsse_sig = hmac.new(ephemeral_key, pae, hashlib.sha256).hexdigest()
        if not env.get("signatures") or not hmac.compare_digest(expected_dsse_sig, env["signatures"][0]["sig"]):
            return {"verified": False, "reason": "DSSE_SIGNATURE_INVALID"}

        rb = bundle["rekor_bundle"]
        entry = rb["entry"]
        if entry["log_index"] < 0 or entry["log_index"] >= len(self.entries):
            return {"verified": False, "reason": "REKOR_ENTRY_NOT_FOUND"}
        recorded = self.entries[entry["log_index"]]
        if recorded["leaf_hash"] != rb["leaf_hash"]:
            return {"verified": False, "reason": "REKOR_LEAF_TAMPERED"}

        expected_set = hmac.new(
            self._rekor_key,
            _canon_bytes({"entry": entry, "root": rb["checkpoint_root"]}),
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(expected_set, rb["set_sig"]):
            return {"verified": False, "reason": "REKOR_SET_INVALID"}

        if not (cert["not_before"] <= entry["integrated_time"] <= cert["not_after"]):
            return {"verified": False, "reason": "INTEGRATED_TIME_OUTSIDE_CERT_WINDOW"}

        if entry["envelope_sha256"] != self._sha256_hex(_canon_bytes(env)):
            return {"verified": False, "reason": "REKOR_ENVELOPE_HASH_MISMATCH"}

        return {
            "verified": True,
            "san_uri": cert["san_uri"],
            "oidc_issuer": cert["oidc_issuer"],
            "log_index": entry["log_index"],
            "payload": json.loads(payload_bytes.decode("utf-8")),
        }


class SLSALevel3ProvenanceEngine:
    """Builds and verifies in-toto Statement v1 / SLSA v1.0 provenance and scores SLSA Build Levels 0-3."""

    TRUSTED_SLSA3_BUILDERS = {
        "https://github.com/slsa-framework/slsa-github-generator/.github/workflows/generator_container_slsa3.yml",
        "https://github.com/actions/runner/github-hosted",
    }

    @staticmethod
    def build_statement(
        subject_name: str,
        sha256_hex: str,
        builder_id: str,
        source_uri: str,
        source_commit: str,
        workflow_path: str,
        invocation_id: str,
        ephemeral: bool = True,
        isolated_control_plane: bool = True,
        hermetic: bool = True,
        resolved_deps: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        if not re.fullmatch(r"[0-9a-f]{64}", sha256_hex):
            raise ValueError("sha256_hex must be 64 lowercase hex chars")
        if not re.fullmatch(r"[0-9a-f]{40}", source_commit):
            raise ValueError("source_commit must be 40-char git SHA")
        return {
            "_type": "https://in-toto.io/Statement/v1",
            "subject": [{"name": subject_name, "digest": {"sha256": sha256_hex}}],
            "predicateType": "https://slsa.dev/provenance/v1",
            "predicate": {
                "buildDefinition": {
                    "buildType": "https://slsa-framework.github.io/github-actions-buildtypes/workflow/v1",
                    "externalParameters": {
                        "workflow": {"ref": f"refs/commit/{source_commit}", "repository": source_uri, "path": workflow_path}
                    },
                    "internalParameters": {"ephemeral_runner": ephemeral, "isolated_control_plane": isolated_control_plane, "hermetic": hermetic},
                    "resolvedDependencies": resolved_deps or [{"uri": source_uri, "digest": {"gitCommit": source_commit}}],
                },
                "runDetails": {
                    "builder": {"id": builder_id},
                    "metadata": {"invocationId": invocation_id},
                },
            },
        }

    def evaluate_slsa_level(
        self,
        statement: dict[str, Any],
        expected_sha256: str,
        expected_repo: str,
        cryptographically_signed: bool = True,
    ) -> dict[str, Any]:
        reasons: list[str] = []
        if statement.get("_type") != "https://in-toto.io/Statement/v1":
            return {"slsa_level": 0, "compliant_l3": False, "reasons": ["INVALID_IN_TOTO_STATEMENT_TYPE"]}
        if statement.get("predicateType") != "https://slsa.dev/provenance/v1":
            return {"slsa_level": 0, "compliant_l3": False, "reasons": ["INVALID_SLSA_PREDICATE_TYPE"]}

        subjects = statement.get("subject", [])
        if not any(s.get("digest", {}).get("sha256") == expected_sha256 for s in subjects):
            return {"slsa_level": 0, "compliant_l3": False, "reasons": ["SUBJECT_DIGEST_MISMATCH"]}

        pred = statement.get("predicate", {})
        bdef = pred.get("buildDefinition", {})
        ext = bdef.get("externalParameters", {}).get("workflow", {})
        internal = bdef.get("internalParameters", {})
        builder_id = pred.get("runDetails", {}).get("builder", {}).get("id", "")

        if ext.get("repository") != expected_repo:
            return {"slsa_level": 0, "compliant_l3": False, "reasons": ["SOURCE_REPO_MISMATCH"]}

        # Level 1: Provenance exists
        level = 1
        # Level 2: Hosted builder + signed provenance
        if cryptographically_signed and builder_id in self.TRUSTED_SLSA3_BUILDERS:
            level = 2
        else:
            if not cryptographically_signed:
                reasons.append("UNSIGNED_PROVENANCE")
            if builder_id not in self.TRUSTED_SLSA3_BUILDERS:
                reasons.append("UNTRUSTED_BUILDER_ID")

        # Level 3: Hardened non-falsifiable ephemeral isolated builder
        if level == 2:
            if internal.get("ephemeral_runner") is True and internal.get("isolated_control_plane") is True:
                level = 3
            else:
                if internal.get("ephemeral_runner") is not True:
                    reasons.append("NON_EPHEMERAL_RUNNER")
                if internal.get("isolated_control_plane") is not True:
                    reasons.append("NON_ISOLATED_CONTROL_PLANE")

        return {
            "slsa_level": level,
            "compliant_l3": level >= 3,
            "hermetic": bool(internal.get("hermetic")),
            "builder_id": builder_id,
            "reasons": reasons,
        }
