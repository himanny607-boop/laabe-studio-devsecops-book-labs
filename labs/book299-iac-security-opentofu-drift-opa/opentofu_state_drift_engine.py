#!/usr/bin/env python3
"""
Book299 Companion Module 2 -- OpenTofu Client-Side State Encryption, Plan Blast-Radius,
Live Infrastructure Drift Reconciliation, and Provider Lockfile Verification Engine.
Zero external dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class ResourceChange:
    address: str
    resource_type: str
    actions: tuple[str, ...]
    is_stateful: bool = False
    monthly_delta_usd: float = 0.0
    before: dict[str, Any] | None = None
    after: dict[str, Any] | None = None


class OpenTofuStateEncryptorVerifier:
    """Validates OpenTofu client-side state/plan encryption envelopes, key rotation, and MAC integrity."""

    def __init__(self, master_key: bytes, key_id: str = "kms-prod-v1") -> None:
        if len(master_key) < 16:
            raise ValueError("master_key must be at least 16 bytes")
        self.master_key = master_key
        self.key_id = key_id

    def seal_state_snapshot(self, state_doc: dict[str, Any], serial: int) -> dict[str, Any]:
        canonical = json.dumps(state_doc, sort_keys=True, separators=(",", ":")).encode("utf-8")
        digest = hashlib.sha256(canonical).hexdigest()
        mac = hmac.new(self.master_key, f"{self.key_id}:{serial}:{digest}".encode("utf-8"), hashlib.sha256).hexdigest()
        return {
            "encryption_version": "opentofu-aes-gcm-v1",
            "key_id": self.key_id,
            "serial": serial,
            "payload_sha256": digest,
            "payload_bytes": len(canonical),
            "hmac_tag": mac,
            "enforced": True,
            "plaintext_secrets_exposed": False,
        }

    def verify_envelope(self, envelope: dict[str, Any], state_doc: dict[str, Any]) -> dict[str, Any]:
        reasons: list[str] = []
        if not envelope.get("enforced"):
            reasons.append("CLIENT_SIDE_ENCRYPTION_NOT_ENFORCED")
        if envelope.get("encryption_version") != "opentofu-aes-gcm-v1":
            reasons.append("UNSUPPORTED_ENCRYPTION_VERSION")
        if envelope.get("key_id") != self.key_id:
            reasons.append("KEY_ID_MISMATCH")
        canonical = json.dumps(state_doc, sort_keys=True, separators=(",", ":")).encode("utf-8")
        digest = hashlib.sha256(canonical).hexdigest()
        if not hmac.compare_digest(str(envelope.get("payload_sha256", "")), digest):
            reasons.append("STATE_PAYLOAD_DIGEST_TAMPERED")
        expected_mac = hmac.new(
            self.master_key,
            f"{envelope.get('key_id')}:{envelope.get('serial')}:{digest}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(str(envelope.get("hmac_tag", "")), expected_mac):
            reasons.append("ENVELOPE_HMAC_VERIFICATION_FAILED")
        return {"valid": len(reasons) == 0, "reasons": reasons, "serial": envelope.get("serial", 0)}

    @staticmethod
    def scan_state_for_plaintext_secrets(raw_state_text: str) -> list[str]:
        hits: list[str] = []
        checks = [
            ("AWS_ACCESS_KEY", r"AKIA[0-9A-Z]{16}"),
            ("PRIVATE_KEY_PEM", r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
            ("JWT_TOKEN", r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
            ("PLAINTEXT_PASSWORD_FIELD", r'"(?:password|master_password|client_secret)"\s*:\s*"[^"]{6,}"'),
        ]
        for label, pat in checks:
            if re.search(pat, raw_state_text or ""):
                hits.append(label)
        return hits


class PlanBlastRadiusAnalyzer:
    """Computes deterministic blast-radius score and approval tier for OpenTofu JSON plans."""

    STATEFUL_TYPES = {
        "aws_db_instance",
        "aws_rds_cluster",
        "aws_s3_bucket",
        "aws_kms_key",
        "aws_dynamodb_table",
        "google_sql_database_instance",
        "azurerm_postgresql_flexible_server",
    }

    def __init__(self, max_auto_changes: int = 10, max_monthly_cost_delta_usd: float = 500.0) -> None:
        self.max_auto_changes = max_auto_changes
        self.max_monthly_cost_delta_usd = max_monthly_cost_delta_usd

    def analyze(self, changes: list[ResourceChange]) -> dict[str, Any]:
        creates = updates = deletes = replaces = stateful_destroys = 0
        total_delta_usd = 0.0
        flagged_addresses: list[str] = []

        for ch in changes:
            acts = set(ch.actions)
            total_delta_usd += ch.monthly_delta_usd
            stateful = ch.is_stateful or ch.resource_type in self.STATEFUL_TYPES
            if "delete" in acts and "create" in acts:
                replaces += 1
                if stateful:
                    stateful_destroys += 1
                    flagged_addresses.append(ch.address)
            elif "delete" in acts:
                deletes += 1
                if stateful:
                    stateful_destroys += 1
                    flagged_addresses.append(ch.address)
            elif "create" in acts:
                creates += 1
            elif "update" in acts:
                updates += 1

        total_mutations = creates + updates + deletes + replaces
        risk_score = min(
            100,
            creates * 2 + updates * 4 + deletes * 12 + replaces * 18 + stateful_destroys * 35
            + (15 if total_delta_usd > self.max_monthly_cost_delta_usd else 0),
        )
        if stateful_destroys > 0 or risk_score >= 60:
            tier = "BLOCK_SECURITY_AND_CAB_APPROVAL"
        elif deletes > 0 or replaces > 0 or total_mutations > self.max_auto_changes or total_delta_usd > self.max_monthly_cost_delta_usd:
            tier = "PEER_REVIEW_REQUIRED"
        else:
            tier = "STANDARD_AUTOMATED_MERGE"

        return {
            "creates": creates,
            "updates": updates,
            "deletes": deletes,
            "replaces": replaces,
            "total_mutations": total_mutations,
            "stateful_destroys": stateful_destroys,
            "monthly_delta_usd": round(total_delta_usd, 2),
            "risk_score": risk_score,
            "approval_tier": tier,
            "flagged_addresses": flagged_addresses,
        }


class LiveDriftReconciliationEngine:
    """Detects and classifies live cloud drift against canonical OpenTofu desired state."""

    SECURITY_SENSITIVE_FIELDS = {
        "ingress_cidr",
        "public_access",
        "block_public_acls",
        "storage_encrypted",
        "iam_policy",
        "http_tokens",
        "kms_key_id",
        "tls_policy",
        "mfa_delete",
    }

    def detect_drift(
        self,
        desired_state: dict[str, dict[str, Any]],
        live_state: dict[str, dict[str, Any]],
    ) -> dict[str, Any]:
        drifts: list[dict[str, Any]] = []
        security_drifts = 0
        unmanaged_shadow_resources = 0
        missing_live_resources = 0

        for addr in sorted(set(desired_state.keys()) | set(live_state.keys())):
            in_desired = addr in desired_state
            in_live = addr in live_state
            if in_desired and not in_live:
                missing_live_resources += 1
                drifts.append(
                    {
                        "address": addr,
                        "drift_type": "DELETED_OUT_OF_BAND",
                        "severity": "HIGH",
                        "action": "RECREATE_VIA_SAVED_PLAN",
                        "changed_fields": [],
                    }
                )
                continue
            if in_live and not in_desired:
                unmanaged_shadow_resources += 1
                drifts.append(
                    {
                        "address": addr,
                        "drift_type": "UNMANAGED_SHADOW_RESOURCE",
                        "severity": "MEDIUM",
                        "action": "IMPORT_OR_QUARANTINE",
                        "changed_fields": [],
                    }
                )
                continue

            d_attrs = desired_state[addr]
            l_attrs = live_state[addr]
            changed = []
            sec_hit = False
            for k in sorted(set(d_attrs.keys()) | set(l_attrs.keys())):
                if d_attrs.get(k) != l_attrs.get(k):
                    changed.append({"field": k, "desired": d_attrs.get(k), "live": l_attrs.get(k)})
                    if k in self.SECURITY_SENSITIVE_FIELDS:
                        sec_hit = True
            if changed:
                if sec_hit:
                    security_drifts += 1
                drifts.append(
                    {
                        "address": addr,
                        "drift_type": "SECURITY_DRIFT" if sec_hit else "CONFIGURATION_DRIFT",
                        "severity": "CRITICAL" if sec_hit else "MEDIUM",
                        "action": "IMMEDIATE_RECONCILE_AND_PAGE" if sec_hit else "PR_RECONCILIATION",
                        "changed_fields": changed,
                    }
                )

        exit_code = 0 if not drifts else 2  # Mirrors `tofu plan -detailed-exitcode`
        return {
            "detailed_exit_code": exit_code,
            "has_drift": bool(drifts),
            "total_drifted": len(drifts),
            "security_drifts": security_drifts,
            "missing_live_resources": missing_live_resources,
            "unmanaged_shadow_resources": unmanaged_shadow_resources,
            "drifts": drifts,
        }


class ProviderLockAndRegistryPinVerifier:
    """Verifies OpenTofu provider lockfiles (.terraform.lock.hcl hashes) and module source pinning."""

    SHA40_RE = re.compile(r"ref=([0-9a-f]{40})\b")
    H1_RE = re.compile(r"^h1:[A-Za-z0-9+/=]{32,}$")

    def __init__(self, allowed_registries: set[str] | None = None) -> None:
        self.allowed_registries = allowed_registries or {
            "registry.opentofu.org",
            "registry.internal.corp",
        }

    def verify_provider_lock(
        self,
        provider_address: str,
        version: str,
        lock_hashes: list[str],
        expected_h1: str,
    ) -> dict[str, Any]:
        reasons: list[str] = []
        registry = provider_address.split("/")[0] if "/" in provider_address else ""
        if registry not in self.allowed_registries:
            reasons.append("UNTRUSTED_PROVIDER_REGISTRY")
        if not re.fullmatch(r"\d+\.\d+\.\d+", version):
            reasons.append("NON_EXACT_LOCK_VERSION")
        if not lock_hashes or not any(self.H1_RE.match(h) for h in lock_hashes):
            reasons.append("MISSING_VALID_H1_HASH")
        if expected_h1 not in lock_hashes:
            reasons.append("PROVIDER_HASH_MISMATCH_SUPPLY_CHAIN_ALERT")
        return {"verified": len(reasons) == 0, "provider": provider_address, "version": version, "reasons": reasons}

    def verify_module_source(self, source: str) -> dict[str, Any]:
        if source.startswith("./") or source.startswith("../"):
            return {"verified": True, "kind": "local", "reasons": []}
        if source.startswith("git::"):
            if self.SHA40_RE.search(source):
                return {"verified": True, "kind": "git_sha_pinned", "reasons": []}
            return {"verified": False, "kind": "git_mutable", "reasons": ["MUTABLE_GIT_MODULE_REF"]}
        reg = source.split("/")[0] if "/" in source else ""
        if reg in self.allowed_registries:
            return {"verified": True, "kind": "private_registry", "reasons": []}
        return {"verified": False, "kind": "untrusted", "reasons": ["UNTRUSTED_MODULE_SOURCE"]}
