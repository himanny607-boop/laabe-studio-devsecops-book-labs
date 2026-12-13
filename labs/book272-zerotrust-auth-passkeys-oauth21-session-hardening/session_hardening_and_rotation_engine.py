#!/usr/bin/env python3
"""
Book272 Companion Lab -- Refresh-Token Family Rotation, Session Hardening & Step-Up Risk Engine.
Zero-dependency Python 3.11+ zero-trust session defense suite covering:
  - Refresh-token family rotation with O(1) reuse-detection & entire-family revocation
  - Anti-fixation hardened session manager (ID regeneration on login/elevation, idle & absolute timeouts, global kill-switch)
  - Strict __Host- cookie builder & attribute validator
  - Adaptive Zero-Trust risk & step-up Passkey (AAL3) policy evaluator
"""
from __future__ import annotations

import hmac
import secrets
from dataclasses import dataclass, field
from typing import Any


# --- 1. Refresh-Token Family Rotation & Reuse-Detection ---

@dataclass
class RefreshTokenEntry:
    token_id: str
    family_id: str
    user_id: str
    client_id: str
    generation: int
    expires_at: float
    used: bool = False
    revoked: bool = False


class RefreshTokenFamilyManager:
    """
    Implements OAuth 2.1 Refresh Token Rotation with Reuse Detection:
    replaying ANY previously rotated token immediately compromises & revokes the ENTIRE family.
    """

    def __init__(self, refresh_ttl_s: float = 86400.0 * 14) -> None:
        self.refresh_ttl_s = refresh_ttl_s
        self._tokens: dict[str, RefreshTokenEntry] = {}
        self._families: dict[str, list[str]] = {}
        self.compromised_families: set[str] = set()

    def issue_family(self, *, user_id: str, client_id: str, now_s: float) -> dict[str, Any]:
        family_id = f"fam_{secrets.token_hex(12)}"
        token_id = f"rt_{secrets.token_hex(24)}"
        entry = RefreshTokenEntry(
            token_id=token_id,
            family_id=family_id,
            user_id=user_id,
            client_id=client_id,
            generation=1,
            expires_at=now_s + self.refresh_ttl_s,
        )
        self._tokens[token_id] = entry
        self._families[family_id] = [token_id]
        return {"family_id": family_id, "refresh_token": token_id, "generation": 1}

    def revoke_family(self, family_id: str, *, compromised: bool = False) -> int:
        if compromised:
            self.compromised_families.add(family_id)
        count = 0
        for tid in self._families.get(family_id, []):
            self._tokens[tid].revoked = True
            count += 1
        return count

    def rotate(self, *, refresh_token: str, client_id: str, now_s: float) -> dict[str, Any]:
        entry = self._tokens.get(refresh_token)
        if entry is None:
            return {"ok": False, "error": "invalid_grant", "reason": "unknown_refresh_token"}
        if entry.family_id in self.compromised_families or entry.revoked:
            return {"ok": False, "error": "invalid_grant", "reason": "family_revoked"}
        if entry.used:
            # Theft/replay detected -> revoke entire token family immediately!
            revoked_n = self.revoke_family(entry.family_id, compromised=True)
            return {
                "ok": False,
                "error": "invalid_grant",
                "reason": "refresh_token_reuse_detected_family_revoked",
                "family_id": entry.family_id,
                "revoked_tokens": revoked_n,
            }
        if now_s > entry.expires_at:
            entry.revoked = True
            return {"ok": False, "error": "invalid_grant", "reason": "refresh_token_expired"}
        if not hmac.compare_digest(entry.client_id, client_id):
            return {"ok": False, "error": "invalid_grant", "reason": "client_mismatch"}

        entry.used = True
        new_token = f"rt_{secrets.token_hex(24)}"
        new_entry = RefreshTokenEntry(
            token_id=new_token,
            family_id=entry.family_id,
            user_id=entry.user_id,
            client_id=entry.client_id,
            generation=entry.generation + 1,
            expires_at=now_s + self.refresh_ttl_s,
        )
        self._tokens[new_token] = new_entry
        self._families[entry.family_id].append(new_token)
        return {
            "ok": True,
            "family_id": entry.family_id,
            "user_id": entry.user_id,
            "refresh_token": new_token,
            "generation": new_entry.generation,
        }


# --- 2. Hardened Session Store & __Host- Cookie Guard ---

@dataclass
class HardenedSession:
    session_id: str
    user_id: str
    tenant_id: str
    device_fingerprint: str
    aal: str
    created_at: float
    last_active_at: float
    auth_time: float
    csrf_token: str
    revoked: bool = False


class ZeroTrustSessionStore:
    """Anti-fixation session manager enforcing dual timeouts, device binding, and kill-switch revocation."""

    def __init__(self, *, idle_timeout_s: float = 1800.0, absolute_timeout_s: float = 28800.0) -> None:
        if idle_timeout_s <= 0 or absolute_timeout_s < idle_timeout_s:
            raise ValueError("Invalid idle/absolute session timeouts")
        self.idle_timeout_s = idle_timeout_s
        self.absolute_timeout_s = absolute_timeout_s
        self._sessions: dict[str, HardenedSession] = {}

    def create_session(
        self,
        *,
        user_id: str,
        tenant_id: str,
        device_fingerprint: str,
        aal: str,
        now_s: float,
    ) -> HardenedSession:
        sid = f"sid_{secrets.token_urlsafe(32)}"
        csrf = secrets.token_urlsafe(24)
        sess = HardenedSession(
            session_id=sid,
            user_id=user_id,
            tenant_id=tenant_id,
            device_fingerprint=device_fingerprint,
            aal=aal,
            created_at=now_s,
            last_active_at=now_s,
            auth_time=now_s,
            csrf_token=csrf,
        )
        self._sessions[sid] = sess
        return sess

    def rotate_session_id(self, old_session_id: str, *, new_aal: str | None = None, now_s: float) -> HardenedSession | None:
        """Prevent session fixation by replacing session ID on authentication or privilege step-up."""
        old = self._sessions.pop(old_session_id, None)
        if old is None or old.revoked:
            return None
        new_sid = f"sid_{secrets.token_urlsafe(32)}"
        rotated = HardenedSession(
            session_id=new_sid,
            user_id=old.user_id,
            tenant_id=old.tenant_id,
            device_fingerprint=old.device_fingerprint,
            aal=new_aal or old.aal,
            created_at=old.created_at,
            last_active_at=now_s,
            auth_time=now_s if new_aal else old.auth_time,
            csrf_token=secrets.token_urlsafe(24),
        )
        self._sessions[new_sid] = rotated
        return rotated

    def validate_session(
        self,
        session_id: str,
        *,
        now_s: float,
        device_fingerprint: str,
        csrf_token: str | None = None,
        is_state_changing: bool = False,
    ) -> dict[str, Any]:
        sess = self._sessions.get(session_id)
        if sess is None or sess.revoked:
            return {"ok": False, "reason": "session_not_found_or_revoked"}
        if now_s - sess.created_at > self.absolute_timeout_s:
            sess.revoked = True
            return {"ok": False, "reason": "absolute_timeout_exceeded"}
        if now_s - sess.last_active_at > self.idle_timeout_s:
            sess.revoked = True
            return {"ok": False, "reason": "idle_timeout_exceeded"}
        if not hmac.compare_digest(sess.device_fingerprint, device_fingerprint):
            return {"ok": False, "reason": "device_fingerprint_mismatch"}
        if is_state_changing:
            if not csrf_token or not hmac.compare_digest(sess.csrf_token, csrf_token):
                return {"ok": False, "reason": "csrf_validation_failed"}
        sess.last_active_at = now_s
        return {"ok": True, "user_id": sess.user_id, "tenant_id": sess.tenant_id, "aal": sess.aal, "auth_time": sess.auth_time}

    def revoke_all_user_sessions(self, user_id: str) -> int:
        count = 0
        for sess in self._sessions.values():
            if sess.user_id == user_id and not sess.revoked:
                sess.revoked = True
                count += 1
        return count


def build_hardened_host_cookie(
    name: str,
    value: str,
    *,
    max_age_s: int = 1800,
    same_site: str = "Lax",
) -> str:
    if not name.startswith("__Host-"):
        raise ValueError("Hardened session cookies must use the __Host- prefix")
    if same_site not in ("Lax", "Strict"):
        raise ValueError("same_site must be 'Lax' or 'Strict'")
    if max_age_s <= 0:
        raise ValueError("max_age_s must be positive")
    return f"{name}={value}; Path=/; Max-Age={max_age_s}; HttpOnly; Secure; SameSite={same_site}"


def validate_cookie_header(set_cookie_header: str) -> dict[str, Any]:
    parts = [p.strip() for p in set_cookie_header.split(";") if p.strip()]
    if not parts or "=" not in parts[0]:
        return {"valid": False, "issues": ["malformed_cookie"]}
    name = parts[0].split("=", 1)[0].strip()
    attrs_lower = {p.lower() for p in parts[1:]}
    kv_lower = {p.split("=", 1)[0].strip().lower(): p.split("=", 1)[1].strip().lower() for p in parts[1:] if "=" in p}
    issues: list[str] = []
    if not name.startswith("__Host-"):
        issues.append("missing___Host-_prefix")
    if "httponly" not in attrs_lower:
        issues.append("missing_HttpOnly")
    if "secure" not in attrs_lower:
        issues.append("missing_Secure")
    if kv_lower.get("path") != "/":
        issues.append("host_cookie_requires_path_root")
    if "domain" in kv_lower:
        issues.append("host_cookie_must_not_set_domain")
    if kv_lower.get("samesite") not in ("lax", "strict"):
        issues.append("weak_or_missing_SameSite")
    return {"valid": len(issues) == 0, "cookie_name": name, "issues": issues}


# --- 3. Adaptive Zero-Trust Risk & Step-Up Passkey Evaluator ---

SENSITIVE_ACTIONS = {
    "disable_mfa",
    "add_passkey",
    "change_email",
    "create_api_key",
    "initiate_payout",
    "export_customer_pii",
    "grant_admin_role",
}


@dataclass(frozen=True)
class AccessContext:
    action: str
    aal: str  # AAL1 | AAL2 | AAL3
    auth_age_s: float
    is_new_device: bool = False
    impossible_travel: bool = False
    tor_or_anonymous_vpn: bool = False
    failed_recent_attempts: int = 0
    dpop_verified: bool = True


def evaluate_zero_trust_access(ctx: AccessContext, *, step_up_max_age_s: float = 300.0) -> dict[str, Any]:
    """Deterministic Zero-Trust decision engine: ALLOW | STEP_UP_PASSKEY | DENY."""
    risk_score = 0
    signals: list[str] = []

    if ctx.impossible_travel:
        risk_score += 70
        signals.append("impossible_travel")
    if ctx.tor_or_anonymous_vpn:
        risk_score += 35
        signals.append("anonymous_network")
    if ctx.is_new_device:
        risk_score += 25
        signals.append("new_device")
    if ctx.failed_recent_attempts >= 5:
        risk_score += 45
        signals.append("brute_force_burst")
    elif ctx.failed_recent_attempts >= 3:
        risk_score += 20
        signals.append("elevated_auth_failures")
    if not ctx.dpop_verified:
        risk_score += 30
        signals.append("missing_dpop_binding")

    if risk_score >= 80 or (ctx.impossible_travel and ctx.failed_recent_attempts >= 3):
        return {"decision": "DENY", "risk_score": min(100, risk_score), "signals": signals, "required_aal": "NONE"}

    is_sensitive = ctx.action in SENSITIVE_ACTIONS
    if is_sensitive:
        if ctx.aal != "AAL3" or ctx.auth_age_s > step_up_max_age_s or not ctx.dpop_verified:
            signals.append("sensitive_action_requires_fresh_aal3")
            return {"decision": "STEP_UP_PASSKEY", "risk_score": min(100, risk_score), "signals": signals, "required_aal": "AAL3"}

    if risk_score >= 40:
        if ctx.aal != "AAL3" or ctx.auth_age_s > step_up_max_age_s:
            return {"decision": "STEP_UP_PASSKEY", "risk_score": min(100, risk_score), "signals": signals, "required_aal": "AAL3"}

    if ctx.aal == "AAL1" and risk_score >= 20:
        return {"decision": "STEP_UP_PASSKEY", "risk_score": min(100, risk_score), "signals": signals, "required_aal": "AAL2"}

    return {"decision": "ALLOW", "risk_score": min(100, risk_score), "signals": signals, "required_aal": ctx.aal}
