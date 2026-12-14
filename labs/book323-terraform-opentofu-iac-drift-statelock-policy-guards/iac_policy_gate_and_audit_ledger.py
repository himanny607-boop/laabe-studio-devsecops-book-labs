#!/usr/bin/env python3
"""
Book 323 (Lab #114) — Declarative Policy-as-Code Admission Gate, Plan Artifact Signer & HMAC Audit Ledger.
Zero third-party dependencies (Python 3.11+ stdlib only).
MIT License | Laabe Studio (QuanTong Master Inc.)
"""
from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

REQUIRED_TAGS: Set[str] = {"owner", "env", "cost_center", "data_classification"}
RESTRICTED_INGRESS_PORTS: Set[int] = {22, 3389, 5432, 3306, 6379, 27017}


@dataclass(frozen=True)
class PolicyViolation:
    policy_id: str
    severity: str  # DENY | WARN
    resource_address: str
    message: str


@dataclass
class PolicyGateResult:
    allowed: bool
    violations: List[PolicyViolation] = field(default_factory=list)
    warnings: List[PolicyViolation] = field(default_factory=list)


class IacPolicyAsCodeEngine:
    """
    Fail-closed declarative Policy-as-Code admission gate for Terraform/OpenTofu plan JSON.
    Evaluates tag compliance, public network ingress bans, encryption-at-rest, and module allowlists.
    """

    def __init__(self, allowed_module_prefixes: Optional[Sequence[str]] = None) -> None:
        self.allowed_module_prefixes: Tuple[str, ...] = tuple(
            allowed_module_prefixes
            or (
                "registry.opentofu.org/org/",
                "registry.terraform.io/org/",
                "git::https://github.com/org/",
            )
        )

    def evaluate_plan(self, plan_json: Dict[str, Any]) -> PolicyGateResult:
        if not isinstance(plan_json, dict) or not isinstance(plan_json.get("resource_changes"), list):
            return PolicyGateResult(
                allowed=False,
                violations=[
                    PolicyViolation(
                        policy_id="PAC000",
                        severity="DENY",
                        resource_address="root",
                        message="Malformed plan payload rejected fail-closed.",
                    )
                ],
            )

        violations: List[PolicyViolation] = []
        warnings: List[PolicyViolation] = []

        # Module source allowlist check
        modules = plan_json.get("module_calls", [])
        if isinstance(modules, list):
            for m in modules:
                if not isinstance(m, dict):
                    continue
                src = str(m.get("source", ""))
                mname = str(m.get("name", "unknown_module"))
                if not any(src.startswith(pref) for pref in self.allowed_module_prefixes):
                    violations.append(
                        PolicyViolation(
                            policy_id="PAC001",
                            severity="DENY",
                            resource_address=f"module.{mname}",
                            message=f"Module source '{src}' is outside approved organizational registry prefixes.",
                        )
                    )

        for rc in plan_json["resource_changes"]:
            if not isinstance(rc, dict):
                continue
            addr = str(rc.get("address", "unknown"))
            rtype = str(rc.get("type", "unknown"))
            change = rc.get("change") if isinstance(rc.get("change"), dict) else {}
            actions = change.get("actions", [])
            if actions == ["delete"] or actions == ["no-op"]:
                continue
            after = change.get("after") if isinstance(change.get("after"), dict) else {}

            # PAC002: Mandatory FinOps & Governance tags
            if rtype.startswith(("aws_", "google_", "azurerm_")):
                tags = after.get("tags") if isinstance(after.get("tags"), dict) else {}
                missing = sorted(REQUIRED_TAGS - set(tags.keys()))
                if missing:
                    violations.append(
                        PolicyViolation(
                            policy_id="PAC002",
                            severity="DENY",
                            resource_address=addr,
                            message=f"Missing mandatory governance tags: {', '.join(missing)}.",
                        )
                    )

            # PAC003: Ban 0.0.0.0/0 or ::/0 on sensitive ports in security groups
            if rtype in {"aws_security_group", "aws_security_group_rule"}:
                ingress_rules = after.get("ingress", [])
                if isinstance(ingress_rules, list):
                    for rule in ingress_rules:
                        if not isinstance(rule, dict):
                            continue
                        cidrs = list(rule.get("cidr_blocks", [])) + list(rule.get("ipv6_cidr_blocks", []))
                        from_p = int(rule.get("from_port", 0) or 0)
                        to_p = int(rule.get("to_port", 0) or 0)
                        is_world = any(c in {"0.0.0.0/0", "::/0"} for c in cidrs)
                        if is_world:
                            exposed = [p for p in RESTRICTED_INGRESS_PORTS if from_p <= p <= to_p]
                            if exposed or (from_p == 0 and to_p == 0):
                                violations.append(
                                    PolicyViolation(
                                        policy_id="PAC003",
                                        severity="DENY",
                                        resource_address=addr,
                                        message=f"World-open ingress on restricted port(s) {exposed or ['ALL']}.",
                                    )
                                )

            # PAC004: Mandatory encryption at rest for storage & DB resources
            if rtype in {"aws_db_instance", "aws_ebs_volume", "aws_s3_bucket", "aws_rds_cluster"}:
                enc_ok = bool(after.get("storage_encrypted") or after.get("encrypted") or after.get("kms_key_id"))
                if not enc_ok:
                    violations.append(
                        PolicyViolation(
                            policy_id="PAC004",
                            severity="DENY",
                            resource_address=addr,
                            message=f"Resource type '{rtype}' must enforce KMS encryption at rest.",
                        )
                    )

            # PAC005: Ban publicly accessible databases or S3 public ACLs
            if rtype in {"aws_db_instance", "aws_rds_cluster"} and bool(after.get("publicly_accessible", False)):
                violations.append(
                    PolicyViolation(
                        policy_id="PAC005",
                        severity="DENY",
                        resource_address=addr,
                        message="Database resource must not set publicly_accessible = true.",
                    )
                )
            if rtype == "aws_s3_bucket" and str(after.get("acl", "private")).lower() in {"public-read", "public-read-write"}:
                violations.append(
                    PolicyViolation(
                        policy_id="PAC005",
                        severity="DENY",
                        resource_address=addr,
                        message="S3 bucket must not grant public-read or public-read-write ACL.",
                    )
                )

            # PAC006: Advisory warning for missing backup retention on DBs
            if rtype in {"aws_db_instance", "aws_rds_cluster"}:
                bkp = int(after.get("backup_retention_period", 0) or 0)
                if bkp < 7:
                    warnings.append(
                        PolicyViolation(
                            policy_id="PAC006",
                            severity="WARN",
                            resource_address=addr,
                            message=f"Database backup_retention_period={bkp}d is below recommended 7d floor.",
                        )
                    )

        return PolicyGateResult(allowed=(len(violations) == 0), violations=violations, warnings=warnings)


@dataclass(frozen=True)
class SignedPlanAttestation:
    plan_sha256: str
    workspace: str
    commit_sha: str
    issued_at: int
    expires_at: int
    signature_hex: str


class PlanArtifactSigner:
    """
    Cryptographically binds a reviewed Terraform/OpenTofu plan artifact to its workspace,
    git commit SHA, and expiration window using HMAC-SHA256.
    """

    def __init__(self, signing_key: bytes, max_ttl_seconds: int = 3600) -> None:
        if len(signing_key) < 32:
            raise ValueError("signing_key must be >= 32 bytes (256-bit)")
        self._key = signing_key
        self.max_ttl_seconds = max_ttl_seconds

    def _mac(self, plan_sha256: str, workspace: str, commit_sha: str, issued_at: int, expires_at: int) -> str:
        msg = f"{plan_sha256}|{workspace}|{commit_sha}|{issued_at}|{expires_at}".encode("utf-8")
        return hmac.new(self._key, msg, hashlib.sha256).hexdigest()

    def sign_plan(
        self,
        plan_bytes: bytes,
        workspace: str,
        commit_sha: str,
        now_ts: int,
        ttl_seconds: int = 1800,
    ) -> SignedPlanAttestation:
        if ttl_seconds <= 0 or ttl_seconds > self.max_ttl_seconds:
            raise ValueError("ttl_seconds out of bounds")
        if not workspace or not commit_sha:
            raise ValueError("workspace and commit_sha required")
        digest = hashlib.sha256(plan_bytes).hexdigest()
        exp = now_ts + ttl_seconds
        sig = self._mac(digest, workspace, commit_sha, now_ts, exp)
        return SignedPlanAttestation(
            plan_sha256=digest,
            workspace=workspace,
            commit_sha=commit_sha,
            issued_at=now_ts,
            expires_at=exp,
            signature_hex=sig,
        )

    def verify_plan(
        self,
        plan_bytes: bytes,
        attestation: SignedPlanAttestation,
        expected_workspace: str,
        now_ts: int,
    ) -> Tuple[bool, str]:
        if now_ts > attestation.expires_at:
            return False, "PLAN_EXPIRED"
        if now_ts < attestation.issued_at:
            return False, "CLOCK_SKEW_BEFORE_ISSUED"
        if attestation.workspace != expected_workspace:
            return False, "WORKSPACE_MISMATCH"
        actual_digest = hashlib.sha256(plan_bytes).hexdigest()
        if not hmac.compare_digest(actual_digest, attestation.plan_sha256):
            return False, "PLAN_DIGEST_TAMPERED"
        expected_sig = self._mac(
            attestation.plan_sha256,
            attestation.workspace,
            attestation.commit_sha,
            attestation.issued_at,
            attestation.expires_at,
        )
        if not hmac.compare_digest(expected_sig, attestation.signature_hex):
            return False, "INVALID_SIGNATURE"
        return True, "PLAN_VERIFIED"


class IacGovernanceAuditLedger:
    """
    Append-only HMAC-SHA256 hash-chained audit ledger for IaC plan/apply/unlock decisions.
    """

    def __init__(self, hmac_key: bytes) -> None:
        if len(hmac_key) < 32:
            raise ValueError("hmac_key must be >= 32 bytes")
        self._key = hmac_key
        self.entries: List[Dict[str, Any]] = []

    def append(self, actor: str, action: str, workspace: str, decision: str, metadata: Dict[str, Any], ts: int) -> Dict[str, Any]:
        prev_hash = self.entries[-1]["entry_hmac"] if self.entries else "0" * 64
        seq = len(self.entries) + 1
        payload = {
            "seq": seq,
            "ts": ts,
            "actor": actor,
            "action": action,
            "workspace": workspace,
            "decision": decision,
            "metadata": metadata,
            "prev_hmac": prev_hash,
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        entry_hmac = hmac.new(self._key, canonical, hashlib.sha256).hexdigest()
        record = dict(payload)
        record["entry_hmac"] = entry_hmac
        self.entries.append(record)
        return record

    def verify_chain(self) -> Tuple[bool, str]:
        expected_prev = "0" * 64
        for idx, rec in enumerate(self.entries, start=1):
            if rec.get("seq") != idx:
                return False, f"SEQ_MISMATCH_AT_{idx}"
            if rec.get("prev_hmac") != expected_prev:
                return False, f"PREV_HMAC_BROKEN_AT_{idx}"
            stored = str(rec.get("entry_hmac", ""))
            body = {k: v for k, v in rec.items() if k != "entry_hmac"}
            canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
            calc = hmac.new(self._key, canonical, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(stored, calc):
                return False, f"HMAC_TAMPER_DETECTED_AT_{idx}"
            expected_prev = stored
        return True, f"VERIFIED_{len(self.entries)}_ENTRIES"
