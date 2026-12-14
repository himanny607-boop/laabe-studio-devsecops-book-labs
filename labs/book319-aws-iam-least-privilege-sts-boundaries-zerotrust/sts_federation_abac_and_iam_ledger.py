#!/usr/bin/env python3
"""
STS Short-Lived Federation Broker, Confused-Deputy Guard, AWS Data Perimeter
Evaluator & Tamper-Evident HMAC-SHA256 IAM Decision Ledger (Book 319 / Lab #112)
Zero third-party dependencies — pure Python 3.11+ standard library.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Set


@dataclass(frozen=True)
class StsSessionToken:
    session_id: str
    access_key_id: str
    role_arn: str
    subject: str
    issued_at: int
    expires_at: int
    principal_tags: Dict[str, str]
    signature: str


@dataclass(frozen=True)
class OidcTrustRule:
    role_arn: str
    issuer: str
    audience: str
    allowed_subjects: Tuple[str, ...]
    max_duration_seconds: int = 900
    require_mfa: bool = False


class StsTokenBrokerAndSessionGuard:
    """
    Offline STS AssumeRole & AssumeRoleWithWebIdentity broker enforcing:
    - Exact OIDC iss/aud/sub matching (banning wildcards)
    - jti anti-replay tracking with expiry
    - Cross-account ExternalId + SourceAccount confused-deputy checks
    - Strict MaxSessionDuration clamping
    - Constant-time HMAC-SHA256 session token signing and verification
    """

    def __init__(self, signing_key: bytes, max_global_ttl: int = 3600) -> None:
        if len(signing_key) < 16:
            raise ValueError("signing_key must be at least 16 bytes")
        self._key = signing_key
        self._max_global_ttl = max_global_ttl
        self._seen_jtis: Set[str] = set()
        self._revoked_sessions: Set[str] = set()

    def _sign_payload(self, payload: Dict[str, Any]) -> str:
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hmac.new(self._key, raw, hashlib.sha256).hexdigest()

    def assume_role_with_oidc(
        self,
        *,
        rule: OidcTrustRule,
        claims: Dict[str, Any],
        now_ts: int,
        requested_ttl: int = 900,
        principal_tags: Optional[Dict[str, str]] = None,
    ) -> StsSessionToken:
        iss = str(claims.get("iss", ""))
        aud = str(claims.get("aud", ""))
        sub = str(claims.get("sub", ""))
        jti = str(claims.get("jti", ""))
        exp = int(claims.get("exp", 0))
        iat = int(claims.get("iat", 0))

        if iss != rule.issuer:
            raise PermissionError(f"OIDC issuer mismatch: got '{iss}', expected '{rule.issuer}'")
        if aud != rule.audience:
            raise PermissionError(f"OIDC audience mismatch: got '{aud}', expected '{rule.audience}'")
        if not sub or sub not in rule.allowed_subjects:
            raise PermissionError(f"OIDC subject '{sub}' not in exact allowlist")
        if not jti or len(jti) < 8:
            raise PermissionError("OIDC token missing valid jti claim")
        if jti in self._seen_jtis:
            raise PermissionError(f"OIDC token replay detected for jti='{jti}'")
        if exp <= now_ts or iat > now_ts + 60:
            raise PermissionError("OIDC token expired or issued in the future")
        if requested_ttl <= 0 or requested_ttl > min(rule.max_duration_seconds, self._max_global_ttl):
            raise PermissionError(f"Requested STS TTL {requested_ttl}s exceeds policy cap")

        self._seen_jtis.add(jti)
        tags = dict(principal_tags or {})
        sid = f"sts-{secrets.token_hex(8)}"
        akid = f"ASIA{secrets.token_hex(8).upper()}"
        payload = {
            "session_id": sid,
            "access_key_id": akid,
            "role_arn": rule.role_arn,
            "subject": sub,
            "issued_at": now_ts,
            "expires_at": now_ts + requested_ttl,
            "principal_tags": tags,
        }
        sig = self._sign_payload(payload)
        return StsSessionToken(signature=sig, **payload)

    def assume_role_cross_account(
        self,
        *,
        role_arn: str,
        caller_account: str,
        expected_source_account: str,
        provided_external_id: str,
        expected_external_id: str,
        now_ts: int,
        requested_ttl: int = 900,
        max_role_ttl: int = 3600,
        mfa_present: bool = False,
        require_mfa: bool = True,
        principal_tags: Optional[Dict[str, str]] = None,
    ) -> StsSessionToken:
        if len(expected_external_id) < 16:
            raise PermissionError("Configured ExternalId is too weak (<16 chars)")
        if not hmac.compare_digest(provided_external_id, expected_external_id):
            raise PermissionError("Confused-deputy guard blocked: ExternalId mismatch")
        if not hmac.compare_digest(caller_account, expected_source_account):
            raise PermissionError("Confused-deputy guard blocked: SourceAccount mismatch")
        if require_mfa and not mfa_present:
            raise PermissionError("Hardware MFA is required to assume this role")
        if requested_ttl <= 0 or requested_ttl > min(max_role_ttl, self._max_global_ttl):
            raise PermissionError(f"Requested TTL {requested_ttl}s exceeds role/global limit")

        tags = dict(principal_tags or {})
        sid = f"sts-{secrets.token_hex(8)}"
        akid = f"ASIA{secrets.token_hex(8).upper()}"
        payload = {
            "session_id": sid,
            "access_key_id": akid,
            "role_arn": role_arn,
            "subject": f"account:{caller_account}",
            "issued_at": now_ts,
            "expires_at": now_ts + requested_ttl,
            "principal_tags": tags,
        }
        sig = self._sign_payload(payload)
        return StsSessionToken(signature=sig, **payload)

    def revoke_session(self, session_id: str) -> None:
        self._revoked_sessions.add(session_id)

    def verify_token(self, token: StsSessionToken, now_ts: int) -> bool:
        if token.session_id in self._revoked_sessions:
            return False
        if now_ts < token.issued_at or now_ts >= token.expires_at:
            return False
        payload = {
            "session_id": token.session_id,
            "access_key_id": token.access_key_id,
            "role_arn": token.role_arn,
            "subject": token.subject,
            "issued_at": token.issued_at,
            "expires_at": token.expires_at,
            "principal_tags": token.principal_tags,
        }
        expected_sig = self._sign_payload(payload)
        return hmac.compare_digest(expected_sig, token.signature)


@dataclass(frozen=True)
class PerimeterDecision:
    allowed: bool
    reason: str
    pillar: str


class DataPerimeterEvaluator:
    """
    Evaluates the three AWS Data Perimeter pillars:
    1. Identity Perimeter: Only trusted identities (aws:PrincipalOrgID) access org resources
    2. Resource Perimeter: Trusted identities only access org resources (aws:ResourceOrgID)
    3. Network Perimeter: Requests originate from expected VPC endpoints (aws:SourceVpce) or aws:ViaAWSService
    """

    def __init__(
        self,
        org_id: str,
        allowed_vpces: Sequence[str],
        allow_aws_service_calls: bool = True,
    ) -> None:
        self.org_id = org_id
        self.allowed_vpces = set(allowed_vpces)
        self.allow_aws_service_calls = allow_aws_service_calls

    def evaluate_request(self, request_ctx: Dict[str, Any]) -> PerimeterDecision:
        if bool(request_ctx.get("aws:PrincipalIsAWSService", False)) and self.allow_aws_service_calls:
            return PerimeterDecision(True, "Allowed trusted AWS service principal", "service_exception")

        p_org = str(request_ctx.get("aws:PrincipalOrgID", ""))
        if p_org != self.org_id:
            return PerimeterDecision(False, f"Identity perimeter denied: PrincipalOrgID '{p_org}' != '{self.org_id}'", "identity_perimeter")

        r_org = str(request_ctx.get("aws:ResourceOrgID", ""))
        if r_org != self.org_id:
            return PerimeterDecision(False, f"Resource perimeter denied: ResourceOrgID '{r_org}' != '{self.org_id}'", "resource_perimeter")

        via_aws = bool(request_ctx.get("aws:ViaAWSService", False))
        vpce = str(request_ctx.get("aws:SourceVpce", ""))
        if not (via_aws and self.allow_aws_service_calls):
            if vpce not in self.allowed_vpces:
                return PerimeterDecision(False, f"Network perimeter denied: SourceVpce '{vpce}' not in allowlist", "network_perimeter")

        return PerimeterDecision(True, "Request satisfied Identity, Resource, and Network Data Perimeters", "all_pillars")


@dataclass
class IamLedgerEntry:
    seq: int
    timestamp: int
    event_type: str
    principal: str
    action: str
    resource: str
    decision: str
    reason: str
    prev_hash: str
    entry_hmac: str


class IamDecisionAuditLedger:
    """Tamper-evident HMAC-SHA256 hash-chained audit ledger for IAM & STS governance."""

    GENESIS_HASH = "0" * 64

    def __init__(self, hmac_key: bytes) -> None:
        if len(hmac_key) < 16:
            raise ValueError("hmac_key must be at least 16 bytes")
        self._key = hmac_key
        self._entries: List[IamLedgerEntry] = []

    def _compute_hmac(
        self,
        seq: int,
        timestamp: int,
        event_type: str,
        principal: str,
        action: str,
        resource: str,
        decision: str,
        reason: str,
        prev_hash: str,
    ) -> str:
        body = json.dumps(
            {
                "seq": seq,
                "timestamp": timestamp,
                "event_type": event_type,
                "principal": principal,
                "action": action,
                "resource": resource,
                "decision": decision,
                "reason": reason,
                "prev_hash": prev_hash,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return hmac.new(self._key, body, hashlib.sha256).hexdigest()

    def record(
        self,
        *,
        timestamp: int,
        event_type: str,
        principal: str,
        action: str,
        resource: str,
        decision: str,
        reason: str,
    ) -> IamLedgerEntry:
        seq = len(self._entries) + 1
        prev_hash = self._entries[-1].entry_hmac if self._entries else self.GENESIS_HASH
        mac = self._compute_hmac(seq, timestamp, event_type, principal, action, resource, decision, reason, prev_hash)
        entry = IamLedgerEntry(seq, timestamp, event_type, principal, action, resource, decision, reason, prev_hash, mac)
        self._entries.append(entry)
        return entry

    def verify_chain(self) -> bool:
        expected_prev = self.GENESIS_HASH
        for idx, e in enumerate(self._entries, 1):
            if e.seq != idx or e.prev_hash != expected_prev:
                return False
            expected_mac = self._compute_hmac(
                e.seq, e.timestamp, e.event_type, e.principal, e.action, e.resource, e.decision, e.reason, e.prev_hash
            )
            if not hmac.compare_digest(expected_mac, e.entry_hmac):
                return False
            expected_prev = e.entry_hmac
        return True

    @property
    def entries(self) -> List[IamLedgerEntry]:
        return list(self._entries)
