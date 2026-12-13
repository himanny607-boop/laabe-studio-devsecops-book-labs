#!/usr/bin/env python3
"""
Book248 Production Lab Module 2: Self-Hosted n8n Hardening & Webhook SSRF/HMAC Guard.
Zero external dependencies (Python 3.11+ stdlib only).
Provides:
  - 12-rule n8n environment & workflow security auditor (N8N001-N8N012)
  - Constant-time HMAC-SHA256 webhook signature generator & replay-window verifier
  - Strict IPv4/IPv6 SSRF egress filter blocking loopback, RFC1918, cloud metadata & link-local CIDRs
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import re
import time
from dataclasses import asdict, dataclass
from typing import Any
from urllib.parse import urlparse

N8N_RULES: list[tuple[str, str, str]] = [
    ("N8N001", "CRITICAL", "Missing or low-entropy N8N_ENCRYPTION_KEY (<32 chars or placeholder)"),
    ("N8N002", "HIGH", "N8N_SECURE_COOKIE is not enabled (true)"),
    ("N8N003", "CRITICAL", "N8N_BLOCK_ENV_ACCESS_IN_NODE is not enabled (true)"),
    ("N8N004", "CRITICAL", "High-risk shell/file nodes not excluded via NODES_EXCLUDE"),
    ("N8N005", "HIGH", "Production n8n uses sqlite instead of postgresdb"),
    ("N8N006", "HIGH", "n8n webhook URL uses plaintext http:// instead of https://"),
    ("N8N007", "HIGH", "Queue mode enabled without Redis authentication password"),
    ("N8N008", "MEDIUM", "Basic auth / legacy unauthenticated user management misconfigured"),
    ("N8N009", "CRITICAL", "Workflow JSON uses unrestricted executeCommand node"),
    ("N8N010", "CRITICAL", "Workflow HTTP Request targets blocked internal/metadata SSRF endpoint"),
    ("N8N011", "HIGH", "Workflow webhook node has authentication set to none"),
    ("N8N012", "CRITICAL", "Workflow JSON embeds hardcoded API token or bearer secret"),
]

BLOCKED_NETWORKS = [
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
]

BLOCKED_HOSTNAMES = {
    "localhost",
    "metadata.google.internal",
    "metadata.goog",
    "instance-data",
    "host.docker.internal",
}

INLINE_SECRET_RE = re.compile(
    r"(?:" + "sk" + r"_(?:live|test)_[0-9A-Za-z]{12,}|Bearer\s+[A-Za-z0-9._-]{24,}|" + "ghp" + r"_[0-9A-Za-z]{20,})"
)


@dataclass
class N8nFinding:
    rule_id: str
    severity: str
    message: str


def check_ssrf_url(url: str, allowed_hosts: set[str] | None = None) -> tuple[bool, str]:
    """Return (is_safe, reason). Denies non-https, metadata hosts, and private/loopback IPs."""
    parsed = urlparse(url.strip())
    if parsed.scheme not in {"https"}:
        return False, f"Disallowed scheme '{parsed.scheme}'; only https is permitted."
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return False, "Missing hostname."
    if host in BLOCKED_HOSTNAMES or host.endswith(".internal") or host.endswith(".local"):
        return False, f"Blocked internal/metadata hostname '{host}'."
    try:
        ip = ipaddress.ip_address(host)
        for net in BLOCKED_NETWORKS:
            if ip in net:
                return False, f"IP {ip} falls inside blocked CIDR {net}."
    except ValueError:
        pass
    if allowed_hosts is not None and host not in allowed_hosts:
        return False, f"Host '{host}' is not in explicit egress allowlist."
    return True, "OK"


def sign_webhook_payload(secret: str, timestamp: int, raw_body: bytes) -> str:
    msg = f"{timestamp}.".encode("utf-8") + raw_body
    digest = hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    return f"t={timestamp},v1={digest}"


def verify_webhook_signature(
    secret: str,
    header_value: str,
    raw_body: bytes,
    *,
    now: int | None = None,
    max_skew_seconds: int = 300,
    seen_nonces: set[str] | None = None,
) -> tuple[bool, str]:
    """Verify HMAC-SHA256 webhook signature with replay-window and optional nonce deduplication."""
    parts: dict[str, list[str]] = {}
    for seg in header_value.split(","):
        if "=" not in seg:
            continue
        k, v = seg.split("=", 1)
        parts.setdefault(k.strip(), []).append(v.strip())
    if "t" not in parts or "v1" not in parts:
        return False, "Malformed signature header: missing t or v1."
    try:
        ts = int(parts["t"][0])
    except ValueError:
        return False, "Invalid integer timestamp."
    cur = int(time.time()) if now is None else now
    if abs(cur - ts) > max_skew_seconds:
        return False, f"Timestamp skew {abs(cur - ts)}s exceeds {max_skew_seconds}s replay window."

    expected = hmac.new(secret.encode("utf-8"), f"{ts}.".encode("utf-8") + raw_body, hashlib.sha256).hexdigest()
    matched = any(hmac.compare_digest(expected, cand) for cand in parts["v1"])
    if not matched:
        return False, "HMAC-SHA256 signature mismatch."

    if seen_nonces is not None:
        nonce_key = f"{ts}:{expected[:24]}"
        if nonce_key in seen_nonces:
            return False, "Replay detected: duplicate signed payload."
        seen_nonces.add(nonce_key)
    return True, "VERIFIED"


def audit_n8n_env(env: dict[str, str]) -> dict[str, Any]:
    findings: list[N8nFinding] = []
    enc = env.get("N8N_ENCRYPTION_KEY", "")
    if len(enc) < 32 or enc.lower() in {"changeme", "default", "secret"} or len(set(enc)) < 10:
        findings.append(N8nFinding("N8N001", "CRITICAL", "N8N_ENCRYPTION_KEY must be >=32 high-entropy characters."))
    if env.get("N8N_SECURE_COOKIE", "").lower() != "true":
        findings.append(N8nFinding("N8N002", "HIGH", "Set N8N_SECURE_COOKIE=true for HTTPS-only session cookies."))
    if env.get("N8N_BLOCK_ENV_ACCESS_IN_NODE", "").lower() != "true":
        findings.append(N8nFinding("N8N003", "CRITICAL", "Set N8N_BLOCK_ENV_ACCESS_IN_NODE=true to stop expression env exfiltration."))
    excl = env.get("NODES_EXCLUDE", "")
    if "n8n-nodes-base.executeCommand" not in excl:
        findings.append(N8nFinding("N8N004", "CRITICAL", "Exclude n8n-nodes-base.executeCommand in NODES_EXCLUDE."))
    if env.get("DB_TYPE", "sqlite").lower() != "postgresdb":
        findings.append(N8nFinding("N8N005", "HIGH", "Use DB_TYPE=postgresdb in production instead of sqlite."))
    wh_url = env.get("WEBHOOK_URL", "")
    if wh_url and not wh_url.startswith("https://"):
        findings.append(N8nFinding("N8N006", "HIGH", f"WEBHOOK_URL must use https:// (got '{wh_url}')."))
    if env.get("EXECUTIONS_MODE", "").lower() == "queue" and not env.get("QUEUE_BULL_REDIS_PASSWORD"):
        findings.append(N8nFinding("N8N007", "HIGH", "Queue mode requires QUEUE_BULL_REDIS_PASSWORD."))
    if env.get("N8N_BASIC_AUTH_ACTIVE", "").lower() == "true":
        findings.append(N8nFinding("N8N008", "MEDIUM", "Legacy basic auth active; enforce native RBAC + SSO/MFA."))

    score = max(0, 100 - sum(20 if f.severity == "CRITICAL" else 12 if f.severity == "HIGH" else 6 for f in findings))
    return {"score": score, "passed": len(findings) == 0, "findings": [asdict(f) for f in findings]}


def audit_n8n_workflow(workflow: dict[str, Any], allowed_hosts: set[str] | None = None) -> dict[str, Any]:
    findings: list[N8nFinding] = []
    nodes = workflow.get("nodes", [])
    for node in nodes:
        ntype = str(node.get("type", ""))
        nname = str(node.get("name", "unnamed"))
        params = node.get("parameters", {})
        if ntype.endswith("executeCommand"):
            findings.append(N8nFinding("N8N009", "CRITICAL", f"Node '{nname}' uses dangerous executeCommand."))
        if ntype.endswith("httpRequest"):
            url = str(params.get("url", ""))
            if url:
                ok, reason = check_ssrf_url(url, allowed_hosts=allowed_hosts)
                if not ok:
                    findings.append(N8nFinding("N8N010", "CRITICAL", f"Node '{nname}' SSRF violation: {reason}"))
        if ntype.endswith("webhook"):
            auth = str(params.get("authentication", "none")).lower()
            if auth in {"", "none"}:
                findings.append(N8nFinding("N8N011", "HIGH", f"Webhook node '{nname}' lacks authentication."))
        raw_params = json.dumps(params, sort_keys=True)
        if INLINE_SECRET_RE.search(raw_params):
            findings.append(N8nFinding("N8N012", "CRITICAL", f"Node '{nname}' embeds plaintext token/secret."))

    score = max(0, 100 - sum(20 if f.severity == "CRITICAL" else 12 for f in findings))
    return {"nodes_scanned": len(nodes), "score": score, "passed": len(findings) == 0, "findings": [asdict(f) for f in findings]}
