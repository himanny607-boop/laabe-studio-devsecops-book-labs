#!/usr/bin/env python3
"""Zero-Trust API Gateways, mTLS & Streaming Data Security 18-rule static auditor + SARIF 2.1.0."""
from __future__ import annotations

from copy import deepcopy
from typing import Any, Callable

RULE_CATALOG: list[tuple[str, str, str, str]] = [
    ("ZTGW001", "error", "StrictMtlsEveryHopEnabled", "Ingress gateways, service meshes, and streaming brokers must enforce strict TLS 1.3 mutual TLS."),
    ("ZTGW002", "error", "SpiffeWorkloadSvidRotation", "Short-lived X.509 SVID / SPIFFE workload certificates must rotate automatically within <= 24 hours."),
    ("ZTGW003", "error", "JwtJwksStrictVerification", "Gateways must validate JWT iss, aud, exp, nbf, and pinned JWKS kid while rejecting alg=none."),
    ("ZTGW004", "error", "DenyByDefaultTenantAuthz", "Every API route and streaming topic must enforce deny-by-default tenant-scoped RBAC/ABAC."),
    ("ZTGW005", "error", "AdaptiveTokenBucketRateLimits", "Public and internal gateways must enforce per-tenant adaptive token-bucket rate limiting."),
    ("ZTGW006", "error", "StreamingTopicAclAndSchemaPin", "Kafka, NATS, and WebSocket streams must enforce per-topic ACLs and pinned Protobuf/JSON schemas."),
    ("ZTGW007", "error", "FieldLevelPayloadEncryption", "PII and regulated fields must be envelope-encrypted or tokenized before streaming broker persistence."),
    ("ZTGW008", "error", "ReplayNonceAndTimestampGuard", "Signed webhooks and streaming frames must enforce <= 300s timestamp drift and nonce deduplication."),
    ("ZTGW009", "error", "ZeroWildcardCorsAndSsrfEgress", "Gateways must block wildcard CORS with credentials and deny RFC1918/metadata SSRF egress."),
    ("ZTGW010", "error", "CertRevocationAndShortTtl", "CRL/OCSP stapling or short-TTL SVID expiration must block revoked client certificates immediately."),
    ("ZTGW011", "error", "ZeroRawTokensInGatewayLogs", "Gateway access logs and DLQ payloads must redact Bearer JWTs, mTLS private keys, and API keys."),
    ("ZTGW012", "error", "BoundedPayloadAndBackpressure", "Gateways and stream consumers must enforce max payload size limits and bounded backpressure."),
    ("ZTGW013", "warning", "EdgeWafAndBotAnomalyScoring", "Public API ingress routes should enable adaptive WAF rules and behavioral bot scoring."),
    ("ZTGW014", "warning", "CanaryGatewayPolicySimulation", "Gateway route and ACL updates must pass shadow-traffic auth simulation before cutover."),
    ("ZTGW015", "warning", "StreamConsumerLagAndDlqFloor", "Streaming pipelines should keep consumer lag <= 10s and dead-letter ratio <= 0.1%."),
    ("ZTGW016", "warning", "ZeroDowntimeCertOverlapWindow", "Certificate rotations must preserve >= 25% dual-valid overlap window to prevent handshake drops."),
    ("ZTGW017", "warning", "MandatoryZeroTrustGatewayTags", "Every gateway route and stream topic must carry service, owner, cost_center, and env tags."),
    ("ZTGW018", "warning", "WeeklyAuthzDriftAuditCadence", "Effective gateway route ACLs and topic permissions must be reconciled at least every 7 days."),
]


def build_hardened_zt_gateway_policy() -> dict[str, Any]:
    """Return a compliant 2027 Zero-Trust API Gateway & Streaming Security manifest."""
    return {
        "gateway_name": "laabe-zt-edge-mesh-prod",
        "strict_mtls_every_hop": True,
        "svid_rotation_hours": 12,
        "jwt_jwks_strict_verify": True,
        "deny_by_default_tenant_authz": True,
        "adaptive_rate_limit_enabled": True,
        "stream_topic_acl_schema_pinned": True,
        "field_level_encryption_enabled": True,
        "replay_window_seconds": 180,
        "ssrf_and_wildcard_cors_blocked": True,
        "cert_revocation_enforced": True,
        "token_redaction_in_logs": True,
        "max_payload_bytes": 1_048_576,
        "edge_waf_bot_scoring_enabled": True,
        "canary_shadow_simulation_enabled": True,
        "max_stream_lag_seconds": 4.0,
        "cert_overlap_window_pct": 35.0,
        "tags": {
            "service": "zt-api-gateway",
            "owner": "platform-secops",
            "cost_center": "cc-4200",
            "env": "prod",
        },
        "authz_drift_audit_days": 7,
    }


def _check_rules(policy: dict[str, Any]) -> list[tuple[str, str, str, str]]:
    checks: dict[str, Callable[[dict[str, Any]], bool]] = {
        "ZTGW001": lambda p: bool(p.get("strict_mtls_every_hop")),
        "ZTGW002": lambda p: 1 <= int(p.get("svid_rotation_hours", 999)) <= 24,
        "ZTGW003": lambda p: bool(p.get("jwt_jwks_strict_verify")),
        "ZTGW004": lambda p: bool(p.get("deny_by_default_tenant_authz")),
        "ZTGW005": lambda p: bool(p.get("adaptive_rate_limit_enabled")),
        "ZTGW006": lambda p: bool(p.get("stream_topic_acl_schema_pinned")),
        "ZTGW007": lambda p: bool(p.get("field_level_encryption_enabled")),
        "ZTGW008": lambda p: 1 <= int(p.get("replay_window_seconds", 9999)) <= 300,
        "ZTGW009": lambda p: bool(p.get("ssrf_and_wildcard_cors_blocked")),
        "ZTGW010": lambda p: bool(p.get("cert_revocation_enforced")),
        "ZTGW011": lambda p: bool(p.get("token_redaction_in_logs")),
        "ZTGW012": lambda p: 1024 <= int(p.get("max_payload_bytes", 0)) <= 4_194_304,
        "ZTGW013": lambda p: bool(p.get("edge_waf_bot_scoring_enabled")),
        "ZTGW014": lambda p: bool(p.get("canary_shadow_simulation_enabled")),
        "ZTGW015": lambda p: 0.1 <= float(p.get("max_stream_lag_seconds", 999.0)) <= 10.0,
        "ZTGW016": lambda p: float(p.get("cert_overlap_window_pct", 0.0)) >= 25.0,
        "ZTGW017": lambda p: all(bool(p.get("tags", {}).get(k)) for k in ("service", "owner", "cost_center", "env")),
        "ZTGW018": lambda p: 1 <= int(p.get("authz_drift_audit_days", 99)) <= 7,
    }
    return [(rid, sev, name, msg) for rid, sev, name, msg in RULE_CATALOG if not checks[rid](policy)]


def audit_zt_gateway_policy(policy: dict[str, Any]) -> dict[str, Any]:
    """Audit Zero-Trust API Gateway & Streaming manifest against all 18 ZTGW rules."""
    findings = _check_rules(policy)
    errors = [f for f in findings if f[1] == "error"]
    warnings = [f for f in findings if f[1] == "warning"]
    score = max(0, 100 - len(errors) * 8 - len(warnings) * 3)
    return {
        "passed": len(errors) == 0,
        "score": score,
        "error_count": len(errors),
        "warning_count": len(warnings),
        "failed_rule_ids": [f[0] for f in findings],
        "error_rule_ids": [f[0] for f in errors],
        "findings": [
            {"rule_id": r, "severity": s, "name": n, "message": m}
            for r, s, n, m in findings
        ],
    }


def export_zt_gateway_sarif(policy: dict[str, Any], uri: str = "zt-gateway-streaming-manifest.json") -> dict[str, Any]:
    """Export findings as an OASIS SARIF 2.1.0 compliant JSON object."""
    audit = audit_zt_gateway_policy(policy)
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "laabe-zt-gateway-auditor",
                        "version": "2.50.0",
                        "rules": [
                            {"id": r, "name": n, "shortDescription": {"text": m}}
                            for r, _, n, m in RULE_CATALOG
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": f["rule_id"],
                        "level": "error" if f["severity"] == "error" else "warning",
                        "message": {"text": f["message"]},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}],
                    }
                    for f in audit["findings"]
                ],
            }
        ],
    }


RULE_MUTATIONS: dict[str, Callable[[dict[str, Any]], None]] = {
    "ZTGW001": lambda p: p.__setitem__("strict_mtls_every_hop", False),
    "ZTGW002": lambda p: p.__setitem__("svid_rotation_hours", 720),
    "ZTGW003": lambda p: p.__setitem__("jwt_jwks_strict_verify", False),
    "ZTGW004": lambda p: p.__setitem__("deny_by_default_tenant_authz", False),
    "ZTGW005": lambda p: p.__setitem__("adaptive_rate_limit_enabled", False),
    "ZTGW006": lambda p: p.__setitem__("stream_topic_acl_schema_pinned", False),
    "ZTGW007": lambda p: p.__setitem__("field_level_encryption_enabled", False),
    "ZTGW008": lambda p: p.__setitem__("replay_window_seconds", 3600),
    "ZTGW009": lambda p: p.__setitem__("ssrf_and_wildcard_cors_blocked", False),
    "ZTGW010": lambda p: p.__setitem__("cert_revocation_enforced", False),
    "ZTGW011": lambda p: p.__setitem__("token_redaction_in_logs", False),
    "ZTGW012": lambda p: p.__setitem__("max_payload_bytes", 67_108_864),
    "ZTGW013": lambda p: p.__setitem__("edge_waf_bot_scoring_enabled", False),
    "ZTGW014": lambda p: p.__setitem__("canary_shadow_simulation_enabled", False),
    "ZTGW015": lambda p: p.__setitem__("max_stream_lag_seconds", 120.0),
    "ZTGW016": lambda p: p.__setitem__("cert_overlap_window_pct", 5.0),
    "ZTGW017": lambda p: p["tags"].pop("cost_center", None),
    "ZTGW018": lambda p: p.__setitem__("authz_drift_audit_days", 60),
}


def clone_and_mutate(rule_id: str) -> dict[str, Any]:
    """Clone hardened Zero-Trust gateway policy and inject a single deterministic violation."""
    p = deepcopy(build_hardened_zt_gateway_policy())
    RULE_MUTATIONS[rule_id](p)
    return p
