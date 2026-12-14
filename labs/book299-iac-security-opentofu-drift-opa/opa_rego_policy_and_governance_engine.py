#!/usr/bin/env python3
"""
Book299 Companion Module 3 -- OPA/Rego-Style Policy-as-Code Decision Engine,
Time-Bounded Break-Glass Waiver Governor, Multi-Account Guardrails, and HMAC-SHA256 Audit Chain.
Zero external dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class PolicyViolation:
    policy_id: str
    severity: str
    address: str
    message: str


class OPAPolicyDecisionEngine:
    """Deterministic fail-closed OPA/Rego-equivalent policy evaluator for OpenTofu plan JSON."""

    ALLOWED_REGIONS = {"us-east-1", "us-west-2", "eu-central-1"}
    REQUIRED_TAGS = {"owner", "environment", "cost_center", "data_classification"}
    RESTRICTED_PORTS = {22, 3389, 5432, 3306, 6379, 27017}

    def __init__(self, allowed_regions: set[str] | None = None, fail_closed: bool = True) -> None:
        self.allowed_regions = allowed_regions or set(self.ALLOWED_REGIONS)
        self.fail_closed = fail_closed

    def evaluate_plan(self, resources: list[dict[str, Any]]) -> dict[str, Any]:
        violations: list[PolicyViolation] = []
        if not isinstance(resources, list):
            return {
                "allow": not self.fail_closed,
                "deny_count": 1,
                "warn_count": 0,
                "violations": [PolicyViolation("OPA000", "CRITICAL", "plan", "Malformed plan payload")],
            }

        for res in resources:
            addr = str(res.get("address", "unknown"))
            rtype = str(res.get("type", ""))
            vals = res.get("values") or {}
            region = vals.get("region")
            if region and region not in self.allowed_regions:
                violations.append(PolicyViolation("OPA001", "HIGH", addr, f"Disallowed region '{region}'"))

            tags = vals.get("tags") or {}
            missing = sorted(self.REQUIRED_TAGS - set(tags.keys()))
            if missing:
                violations.append(PolicyViolation("OPA002", "MEDIUM", addr, f"Missing tags: {', '.join(missing)}"))

            if rtype == "aws_s3_bucket":
                if not vals.get("block_public_acls", False) or not vals.get("restrict_public_buckets", False):
                    violations.append(PolicyViolation("OPA003", "CRITICAL", addr, "S3 bucket allows public access"))
                if not vals.get("sse_kms_enabled", False):
                    violations.append(PolicyViolation("OPA004", "HIGH", addr, "S3 bucket lacks SSE-KMS encryption"))

            if rtype == "aws_security_group":
                for rule in vals.get("ingress", []):
                    cidrs = rule.get("cidr_blocks") or []
                    port = int(rule.get("from_port", 0))
                    if ("0.0.0.0/0" in cidrs or "::/0" in cidrs) and port in self.RESTRICTED_PORTS:
                        violations.append(
                            PolicyViolation("OPA005", "CRITICAL", addr, f"Public ingress 0.0.0.0/0 on port {port}")
                        )

            if rtype == "aws_iam_policy":
                for stmt in vals.get("statements", []):
                    effect = str(stmt.get("effect", "")).lower()
                    acts = stmt.get("actions") or []
                    rsrcs = stmt.get("resources") or []
                    if effect == "allow" and "*" in acts and "*" in rsrcs:
                        violations.append(PolicyViolation("OPA006", "CRITICAL", addr, "Wildcard IAM Allow *:* denied"))

            if rtype in ("aws_db_instance", "aws_rds_cluster"):
                if not vals.get("storage_encrypted", False):
                    violations.append(PolicyViolation("OPA007", "CRITICAL", addr, "Database storage_encrypted must be true"))
                if vals.get("publicly_accessible", False):
                    violations.append(PolicyViolation("OPA008", "CRITICAL", addr, "Database cannot be publicly accessible"))

            if rtype == "aws_instance":
                if vals.get("http_tokens") != "required" or int(vals.get("http_put_response_hop_limit", 2)) > 1:
                    violations.append(PolicyViolation("OPA009", "HIGH", addr, "EC2 instance must require IMDSv2 hop=1"))

        denies = [v for v in violations if v.severity in ("CRITICAL", "HIGH")]
        warns = [v for v in violations if v.severity not in ("CRITICAL", "HIGH")]
        return {
            "allow": len(denies) == 0,
            "deny_count": len(denies),
            "warn_count": len(warns),
            "violations": violations,
        }


class IaCWaiverAndBreakGlassGovernor:
    """Enforces short-lived, ticketed, non-CRITICAL policy waivers with <= 30-day TTL caps."""

    MAX_WAIVER_DAYS = 30
    NON_WAIVABLE_POLICIES = {"OPA003", "OPA006", "OPA007", "OPA008"}

    def __init__(self) -> None:
        self.waivers: dict[tuple[str, str], dict[str, Any]] = {}

    def register_waiver(
        self,
        policy_id: str,
        address: str,
        ticket_id: str,
        approver: str,
        issued_epoch: int,
        expires_epoch: int,
    ) -> dict[str, Any]:
        if policy_id in self.NON_WAIVABLE_POLICIES:
            return {"accepted": False, "reason": "CRITICAL_POLICY_NON_WAIVABLE"}
        if not ticket_id.startswith(("SEC-", "CAB-", "CHG-")):
            return {"accepted": False, "reason": "INVALID_CHANGE_TICKET_FORMAT"}
        if not approver or "@" not in approver:
            return {"accepted": False, "reason": "APPROVER_EMAIL_REQUIRED"}
        ttl_days = (expires_epoch - issued_epoch) / 86400.0
        if ttl_days <= 0 or ttl_days > self.MAX_WAIVER_DAYS:
            return {"accepted": False, "reason": "WAIVER_TTL_EXCEEDS_30_DAYS"}
        rec = {
            "policy_id": policy_id,
            "address": address,
            "ticket_id": ticket_id,
            "approver": approver,
            "issued_epoch": issued_epoch,
            "expires_epoch": expires_epoch,
        }
        self.waivers[(policy_id, address)] = rec
        return {"accepted": True, "reason": "WAIVER_REGISTERED", "ttl_days": round(ttl_days, 2)}

    def apply_waivers(self, violations: list[PolicyViolation], now_epoch: int) -> dict[str, Any]:
        remaining: list[PolicyViolation] = []
        waived: list[dict[str, Any]] = []
        expired: list[dict[str, Any]] = []

        for v in violations:
            rec = self.waivers.get((v.policy_id, v.address))
            if rec and v.policy_id not in self.NON_WAIVABLE_POLICIES:
                if now_epoch <= rec["expires_epoch"]:
                    waived.append({"policy_id": v.policy_id, "address": v.address, "ticket_id": rec["ticket_id"]})
                    continue
                expired.append({"policy_id": v.policy_id, "address": v.address, "ticket_id": rec["ticket_id"]})
            remaining.append(v)

        blocking = [v for v in remaining if v.severity in ("CRITICAL", "HIGH")]
        return {
            "allow": len(blocking) == 0,
            "remaining_violations": remaining,
            "waived": waived,
            "expired_waivers": expired,
        }


class MultiAccountGuardrailEvaluator:
    """Enforces account isolation, SCP parity, and cross-environment blast-radius boundaries."""

    def __init__(self, prod_accounts: set[str], sandbox_accounts: set[str]) -> None:
        self.prod_accounts = set(prod_accounts)
        self.sandbox_accounts = set(sandbox_accounts)

    def evaluate_deployment(
        self,
        workspace: str,
        target_account: str,
        state_bucket_account: str,
        oidc_branch: str,
        requires_scp: bool = True,
        scp_attached: bool = True,
    ) -> dict[str, Any]:
        reasons: list[str] = []
        if workspace == "production":
            if target_account not in self.prod_accounts:
                reasons.append("PROD_WORKSPACE_TARGET_NOT_IN_PROD_OU")
            if oidc_branch != "refs/heads/main":
                reasons.append("PROD_APPLY_MUST_ORIGINATE_FROM_MAIN_BRANCH")
        elif workspace == "sandbox" and target_account in self.prod_accounts:
            reasons.append("SANDBOX_WORKSPACE_FORBIDDEN_IN_PROD_ACCOUNT")
        if target_account != state_bucket_account and state_bucket_account not in self.prod_accounts:
            reasons.append("CROSS_ACCOUNT_STATE_ISOLATION_VIOLATION")
        if requires_scp and not scp_attached:
            reasons.append("MISSING_ORG_SCP_GUARDRAIL")
        return {"allowed": len(reasons) == 0, "reasons": reasons}


class IaCAuditChain:
    """Tamper-evident HMAC-SHA256 governance ledger for OpenTofu plan, OPA, and drift events."""

    def __init__(self, signing_key: bytes) -> None:
        if len(signing_key) < 16:
            raise ValueError("signing_key must be >= 16 bytes")
        self._key = signing_key
        self._entries: list[dict[str, Any]] = []

    def append(self, event_type: str, actor: str, payload: dict[str, Any], timestamp: int) -> dict[str, Any]:
        prev_hash = self._entries[-1]["entry_hmac"] if self._entries else "0" * 64
        body = {
            "seq": len(self._entries) + 1,
            "event_type": event_type,
            "actor": actor,
            "timestamp": timestamp,
            "payload": payload,
            "prev_hmac": prev_hash,
        }
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        entry_hmac = hmac.new(self._key, canonical, hashlib.sha256).hexdigest()
        record = dict(body)
        record["entry_hmac"] = entry_hmac
        self._entries.append(record)
        return record

    def verify(self) -> tuple[bool, str]:
        prev = "0" * 64
        for idx, rec in enumerate(self._entries, 1):
            if rec.get("seq") != idx:
                return False, f"SEQUENCE_BROKEN_AT_{idx}"
            if rec.get("prev_hmac") != prev:
                return False, f"PREV_LINK_BROKEN_AT_{idx}"
            body = {k: v for k, v in rec.items() if k != "entry_hmac"}
            canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
            expected = hmac.new(self._key, canonical, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(str(rec.get("entry_hmac", "")), expected):
                return False, f"HMAC_TAMPERED_AT_{idx}"
            prev = expected
        return True, f"VERIFIED_{len(self._entries)}_ENTRIES"

    @property
    def entries(self) -> list[dict[str, Any]]:
        return list(self._entries)
