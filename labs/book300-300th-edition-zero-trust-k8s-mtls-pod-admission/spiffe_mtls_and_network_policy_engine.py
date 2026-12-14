#!/usr/bin/env python3
"""
Book300 (300th Edition Commemorative Lab #103) Companion Module 2 --
SPIFFE Workload Identity Verifier, mTLS Certificate Rotation Engine,
Zero-Trust NetworkPolicy Simulator, and Egress DNS Firewall.
Zero external dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

import hashlib
import hmac
import re
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class SVIDCertificate:
    spiffe_id: str
    serial: str
    issued_at: int
    expires_at: int
    tls_version: str
    signature: str
    revoked: bool = False


class SPIFFEWorkloadIdentityVerifier:
    """Issues and verifies SPIFFE X.509-style workload SVIDs and strict mTLS handshakes."""

    SPIFFE_RE = re.compile(r"^spiffe://([a-z0-9.-]+)/ns/([a-z0-9-]+)/sa/([a-z0-9-]+)$")

    def __init__(self, trust_domain: str, ca_secret: bytes, max_ttl_seconds: int = 3600) -> None:
        if len(ca_secret) < 16:
            raise ValueError("ca_secret must be >= 16 bytes")
        self.trust_domain = trust_domain
        self.ca_secret = ca_secret
        self.max_ttl_seconds = max_ttl_seconds
        self.revoked_serials: set[str] = set()

    def _sign(self, spiffe_id: str, serial: str, issued_at: int, expires_at: int) -> str:
        msg = f"{spiffe_id}|{serial}|{issued_at}|{expires_at}".encode("utf-8")
        return hmac.new(self.ca_secret, msg, hashlib.sha256).hexdigest()

    def issue_svid(self, namespace: str, service_account: str, now_epoch: int, ttl_seconds: int = 3600) -> SVIDCertificate:
        if ttl_seconds <= 0 or ttl_seconds > self.max_ttl_seconds:
            raise ValueError("ttl_seconds out of allowed range")
        spiffe_id = f"spiffe://{self.trust_domain}/ns/{namespace}/sa/{service_account}"
        if not self.SPIFFE_RE.match(spiffe_id):
            raise ValueError(f"Invalid SPIFFE ID: {spiffe_id}")
        serial = hashlib.sha256(f"{spiffe_id}:{now_epoch}:{ttl_seconds}".encode("utf-8")).hexdigest()[:24]
        exp = now_epoch + ttl_seconds
        sig = self._sign(spiffe_id, serial, now_epoch, exp)
        return SVIDCertificate(spiffe_id, serial, now_epoch, exp, "TLSv1.3", sig, False)

    def revoke(self, serial: str) -> None:
        self.revoked_serials.add(serial)

    def verify_svid(self, cert: SVIDCertificate, now_epoch: int) -> dict[str, Any]:
        reasons: list[str] = []
        m = self.SPIFFE_RE.match(cert.spiffe_id)
        if not m:
            reasons.append("MALFORMED_SPIFFE_URI")
        elif m.group(1) != self.trust_domain:
            reasons.append("UNTRUSTED_SPIFFE_DOMAIN")
        if cert.tls_version != "TLSv1.3":
            reasons.append("TLS_VERSION_BELOW_1_3")
        if cert.serial in self.revoked_serials or cert.revoked:
            reasons.append("SVID_REVOKED")
        if now_epoch < cert.issued_at:
            reasons.append("SVID_NOT_YET_VALID")
        if now_epoch > cert.expires_at:
            reasons.append("SVID_EXPIRED")
        if (cert.expires_at - cert.issued_at) > self.max_ttl_seconds:
            reasons.append("SVID_TTL_EXCEEDS_POLICY")
        expected = self._sign(cert.spiffe_id, cert.serial, cert.issued_at, cert.expires_at)
        if not hmac.compare_digest(cert.signature, expected):
            reasons.append("CA_SIGNATURE_INVALID")
        return {
            "verified": len(reasons) == 0,
            "spiffe_id": cert.spiffe_id,
            "namespace": m.group(2) if m else "",
            "service_account": m.group(3) if m else "",
            "reasons": reasons,
        }

    def authorize_mtls_call(
        self,
        client_cert: SVIDCertificate,
        server_cert: SVIDCertificate,
        allowed_client_ids: set[str],
        now_epoch: int,
        mtls_mode: str = "STRICT",
    ) -> dict[str, Any]:
        if mtls_mode != "STRICT":
            return {"allowed": False, "reasons": ["MTLS_MODE_MUST_BE_STRICT"]}
        cv = self.verify_svid(client_cert, now_epoch)
        sv = self.verify_svid(server_cert, now_epoch)
        reasons = [f"CLIENT:{r}" for r in cv["reasons"]] + [f"SERVER:{r}" for r in sv["reasons"]]
        if cv["verified"] and client_cert.spiffe_id not in allowed_client_ids:
            reasons.append("SPIFFE_L7_AUTHZ_DENIED")
        return {"allowed": len(reasons) == 0, "reasons": reasons}


class MTLSCertificateRotationEngine:
    """Evaluates proactive zero-downtime SVID certificate rotation windows (rotate at >= 50% lifetime)."""

    def __init__(self, rotate_fraction: float = 0.50) -> None:
        self.rotate_fraction = rotate_fraction

    def evaluate_rotation(self, cert: SVIDCertificate, now_epoch: int) -> dict[str, Any]:
        lifetime = max(1, cert.expires_at - cert.issued_at)
        elapsed = now_epoch - cert.issued_at
        remaining = cert.expires_at - now_epoch
        ratio = elapsed / lifetime
        if remaining <= 0:
            state = "EXPIRED_CRITICAL"
            action = "EMERGENCY_REISSUE"
        elif ratio >= self.rotate_fraction:
            state = "ROTATION_DUE"
            action = "ROTATE_SVID_NOW"
        else:
            state = "HEALTHY"
            action = "HOLD"
        return {
            "state": state,
            "action": action,
            "elapsed_ratio": round(ratio, 4),
            "remaining_seconds": remaining,
        }


class ZeroTrustNetworkPolicySimulator:
    """Simulates default-deny Kubernetes NetworkPolicies across namespace/pod labels and TCP/UDP ports."""

    def __init__(self, default_deny_ingress: bool = True, default_deny_egress: bool = True) -> None:
        self.default_deny_ingress = default_deny_ingress
        self.default_deny_egress = default_deny_egress
        self.allow_rules: list[dict[str, Any]] = []

    def add_allow_rule(
        self,
        direction: str,
        src_ns: str,
        src_app: str,
        dst_ns: str,
        dst_app: str,
        port: int,
        protocol: str = "TCP",
    ) -> None:
        self.allow_rules.append(
            {
                "direction": direction.upper(),
                "src_ns": src_ns,
                "src_app": src_app,
                "dst_ns": dst_ns,
                "dst_app": dst_app,
                "port": port,
                "protocol": protocol.upper(),
            }
        )

    def evaluate_flow(
        self,
        src_ns: str,
        src_app: str,
        dst_ns: str,
        dst_app: str,
        port: int,
        protocol: str = "TCP",
    ) -> dict[str, Any]:
        proto = protocol.upper()
        egress_ok = not self.default_deny_egress
        ingress_ok = not self.default_deny_ingress
        for r in self.allow_rules:
            match = (
                (r["src_ns"] in (src_ns, "*"))
                and (r["src_app"] in (src_app, "*"))
                and (r["dst_ns"] in (dst_ns, "*"))
                and (r["dst_app"] in (dst_app, "*"))
                and r["port"] == port
                and r["protocol"] == proto
            )
            if match:
                if r["direction"] in ("EGRESS", "BOTH"):
                    egress_ok = True
                if r["direction"] in ("INGRESS", "BOTH"):
                    ingress_ok = True
        allowed = egress_ok and ingress_ok
        reason = "ALLOWED_BY_EXPLICIT_POLICY" if allowed else (
            "DENIED_EGRESS_AND_INGRESS"
            if (not egress_ok and not ingress_ok)
            else ("DENIED_EGRESS_POLICY" if not egress_ok else "DENIED_INGRESS_POLICY")
        )
        return {"allowed": allowed, "egress_ok": egress_ok, "ingress_ok": ingress_ok, "reason": reason}


class EgressDNSPolicyFirewall:
    """Blocks cloud metadata SSRF (169.254.169.254), private lateral ranges, and non-allowlisted FQDN egress."""

    BLOCKED_IPS = {"169.254.169.254", "169.254.170.2", "fd00:ec2::254"}

    def __init__(self, allowed_domains: set[str]) -> None:
        self.allowed_domains = {d.lower().lstrip(".") for d in allowed_domains}

    def check_egress(self, target_host: str, port: int) -> dict[str, Any]:
        host = target_host.strip().lower()
        if host in self.BLOCKED_IPS:
            return {"allowed": False, "reason": "BLOCKED_IMDS_SSRF_ENDPOINT"}
        if port not in (443, 8443):
            return {"allowed": False, "reason": "NON_TLS_EGRESS_PORT_DENIED"}
        for dom in self.allowed_domains:
            if host == dom or host.endswith(f".{dom}"):
                return {"allowed": True, "reason": "ALLOWLISTED_TLS_FQDN"}
        return {"allowed": False, "reason": "FQDN_NOT_IN_ZERO_TRUST_ALLOWLIST"}
