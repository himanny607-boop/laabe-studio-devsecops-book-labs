"""Zero-Trust Multi-Tenant MCP Gateway, Schema Pinning, SSRF Egress Guard,
Indirect Prompt Injection Defense, and OASIS SARIF 2.1.0 Audit Exporter.

Zero-dependency Python 3.11+ reference implementation for Book246:
Production Micro-SaaS AI Architecture 2027.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
import hashlib
import hmac
import ipaddress
import json
import re
import threading
import time
from typing import Any
from urllib.parse import unquote, urlparse


TENANT_ID_PATTERN = re.compile(r"^[a-z0-9][a-z0-9_-]{2,47}$")
TOOL_NAME_PATTERN = re.compile(r"^[a-z][a-z0-9_.-]{1,63}$")

BLOCKED_METADATA_HOSTS = frozenset(
    {
        "169.254.169.254",
        "metadata.google.internal",
        "metadata.goog",
        "100.100.100.200",
        "fd00:ec2::254",
        "localhost",
        "localhost.localdomain",
    }
)


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode((encoded + padding).encode("ascii"))


@dataclass(frozen=True)
class CapabilityTokenClaims:
    """Scoped, short-lived multi-tenant MCP capability token claims."""

    token_id: str
    tenant_id: str
    subject: str
    scopes: tuple[str, ...]
    allowed_tools: tuple[str, ...]
    issued_at: int
    expires_at: int
    audience: str = "mcp-gateway"
    max_calls_per_min: int = 60


class CapabilityTokenService:
    """Stateless HMAC-SHA256 capability token issuer and verifier with revocation."""

    def __init__(
        self,
        signing_key: str,
        expected_audience: str = "mcp-gateway",
        clock_fn: Any | None = None,
    ) -> None:
        if not signing_key or len(signing_key) < 16:
            raise ValueError("signing_key must be at least 16 characters")
        self._key = signing_key.encode("utf-8")
        self._audience = expected_audience
        self._clock = clock_fn or time.time
        self._lock = threading.RLock()
        self._revoked_ids: set[str] = set()

    def issue(self, claims: CapabilityTokenClaims) -> str:
        if not TENANT_ID_PATTERN.match(claims.tenant_id):
            raise ValueError("invalid tenant_id format")
        header = {"alg": "HS256", "typ": "MCP-CAP"}
        payload = {
            "jti": claims.token_id,
            "tid": claims.tenant_id,
            "sub": claims.subject,
            "scp": list(claims.scopes),
            "tools": list(claims.allowed_tools),
            "iat": claims.issued_at,
            "exp": claims.expires_at,
            "aud": claims.audience,
            "rpm": claims.max_calls_per_min,
        }
        h_b64 = _b64url_encode(
            json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")
        )
        p_b64 = _b64url_encode(
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        )
        signing_input = f"{h_b64}.{p_b64}".encode("ascii")
        sig = hmac.new(self._key, signing_input, hashlib.sha256).digest()
        return f"{h_b64}.{p_b64}.{_b64url_encode(sig)}"

    def revoke(self, token_id: str) -> None:
        with self._lock:
            self._revoked_ids.add(token_id)

    def verify(self, token: str) -> tuple[bool, CapabilityTokenClaims | None, str]:
        if not token or token.count(".") != 2:
            return False, None, "malformed_token"
        h_b64, p_b64, s_b64 = token.split(".")
        try:
            header = json.loads(_b64url_decode(h_b64).decode("utf-8"))
            payload = json.loads(_b64url_decode(p_b64).decode("utf-8"))
            provided_sig = _b64url_decode(s_b64)
        except Exception:
            return False, None, "token_decode_error"

        if header.get("alg") != "HS256" or header.get("typ") != "MCP-CAP":
            return False, None, "unsupported_token_header"

        expected_sig = hmac.new(
            self._key, f"{h_b64}.{p_b64}".encode("ascii"), hashlib.sha256
        ).digest()
        if not hmac.compare_digest(expected_sig, provided_sig):
            return False, None, "invalid_signature"

        now = int(self._clock())
        if payload.get("aud") != self._audience:
            return False, None, "audience_mismatch"
        if int(payload.get("exp", 0)) <= now:
            return False, None, "token_expired"
        if int(payload.get("iat", 0)) > now + 30:
            return False, None, "token_not_yet_valid"

        jti = str(payload.get("jti", ""))
        with self._lock:
            if jti in self._revoked_ids:
                return False, None, "token_revoked"

        tid = str(payload.get("tid", ""))
        if not TENANT_ID_PATTERN.match(tid):
            return False, None, "invalid_tenant_claim"

        claims = CapabilityTokenClaims(
            token_id=jti,
            tenant_id=tid,
            subject=str(payload.get("sub", "")),
            scopes=tuple(str(s) for s in payload.get("scp", [])),
            allowed_tools=tuple(str(t) for t in payload.get("tools", [])),
            issued_at=int(payload["iat"]),
            expires_at=int(payload["exp"]),
            audience=str(payload["aud"]),
            max_calls_per_min=int(payload.get("rpm", 60)),
        )
        return True, claims, "ok"


@dataclass(frozen=True)
class PinnedToolSchema:
    """Cryptographically pinned MCP tool contract."""

    tool_name: str
    version: str
    description: str
    input_schema: dict[str, Any]
    required_scopes: tuple[str, ...]
    sha256_digest: str
    egress_allowed: bool = False
    risk_tier: str = "medium"


class ToolSchemaRegistry:
    """Pins MCP tool metadata and schemas via SHA-256 to block rug-pull mutations."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._pinned: dict[str, PinnedToolSchema] = {}

    @staticmethod
    def compute_digest(
        tool_name: str,
        version: str,
        description: str,
        input_schema: dict[str, Any],
    ) -> str:
        canonical = json.dumps(
            {
                "tool_name": tool_name,
                "version": version,
                "description": description,
                "input_schema": input_schema,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()

    def pin_tool(
        self,
        tool_name: str,
        version: str,
        description: str,
        input_schema: dict[str, Any],
        required_scopes: tuple[str, ...],
        egress_allowed: bool = False,
        risk_tier: str = "medium",
    ) -> PinnedToolSchema:
        if not TOOL_NAME_PATTERN.match(tool_name):
            raise ValueError(f"invalid tool_name: {tool_name}")
        digest = self.compute_digest(tool_name, version, description, input_schema)
        pinned = PinnedToolSchema(
            tool_name=tool_name,
            version=version,
            description=description,
            input_schema=input_schema,
            required_scopes=required_scopes,
            sha256_digest=digest,
            egress_allowed=egress_allowed,
            risk_tier=risk_tier,
        )
        with self._lock:
            self._pinned[tool_name] = pinned
        return pinned

    def get(self, tool_name: str) -> PinnedToolSchema | None:
        with self._lock:
            return self._pinned.get(tool_name)

    def verify_integrity(
        self,
        tool_name: str,
        live_version: str,
        live_description: str,
        live_input_schema: dict[str, Any],
    ) -> tuple[bool, str]:
        pinned = self.get(tool_name)
        if pinned is None:
            return False, "tool_not_pinned"
        live_digest = self.compute_digest(
            tool_name, live_version, live_description, live_input_schema
        )
        if not hmac.compare_digest(pinned.sha256_digest, live_digest):
            return False, "schema_rug_pull_detected"
        return True, "integrity_verified"

    def validate_arguments(
        self, tool_name: str, arguments: dict[str, Any]
    ) -> tuple[bool, list[str]]:
        """Validate runtime tool arguments against the pinned JSON Schema subset."""
        pinned = self.get(tool_name)
        if pinned is None:
            return False, ["tool_not_pinned"]
        if not isinstance(arguments, dict):
            return False, ["arguments_must_be_object"]

        schema = pinned.input_schema
        errors: list[str] = []
        props: dict[str, Any] = schema.get("properties", {})
        required: list[str] = schema.get("required", [])
        allow_additional = schema.get("additionalProperties", False)

        for req_key in required:
            if req_key not in arguments:
                errors.append(f"missing_required_param:{req_key}")

        for key, value in arguments.items():
            if key not in props:
                if not allow_additional:
                    errors.append(f"unexpected_param:{key}")
                continue
            spec = props[key]
            expected_type = spec.get("type")
            if expected_type == "string":
                if not isinstance(value, str):
                    errors.append(f"type_mismatch:{key}:expected_string")
                    continue
                max_len = spec.get("maxLength")
                if max_len is not None and len(value) > int(max_len):
                    errors.append(f"max_length_exceeded:{key}")
                min_len = spec.get("minLength")
                if min_len is not None and len(value) < int(min_len):
                    errors.append(f"min_length_violation:{key}")
                pattern = spec.get("pattern")
                if pattern and not re.match(pattern, value):
                    errors.append(f"pattern_mismatch:{key}")
            elif expected_type == "integer":
                if isinstance(value, bool) or not isinstance(value, int):
                    errors.append(f"type_mismatch:{key}:expected_integer")
                    continue
                if "minimum" in spec and value < spec["minimum"]:
                    errors.append(f"minimum_violation:{key}")
                if "maximum" in spec and value > spec["maximum"]:
                    errors.append(f"maximum_violation:{key}")
            elif expected_type == "number":
                if isinstance(value, bool) or not isinstance(value, (int, float)):
                    errors.append(f"type_mismatch:{key}:expected_number")
                    continue
                if "minimum" in spec and value < spec["minimum"]:
                    errors.append(f"minimum_violation:{key}")
                if "maximum" in spec and value > spec["maximum"]:
                    errors.append(f"maximum_violation:{key}")
            elif expected_type == "boolean":
                if not isinstance(value, bool):
                    errors.append(f"type_mismatch:{key}:expected_boolean")
                    continue
            elif expected_type == "array":
                if not isinstance(value, list):
                    errors.append(f"type_mismatch:{key}:expected_array")
                    continue
                max_items = spec.get("maxItems")
                if max_items is not None and len(value) > int(max_items):
                    errors.append(f"max_items_exceeded:{key}")

            if "enum" in spec and value not in spec["enum"]:
                errors.append(f"enum_violation:{key}")

        return len(errors) == 0, errors


class TenantNamespaceEnforcer:
    """Blocks cross-tenant namespace escapes, path traversal, and unsafe RLS contexts."""

    def build_namespace_prefix(self, tenant_id: str) -> str:
        if not TENANT_ID_PATTERN.match(tenant_id):
            raise ValueError("invalid tenant_id")
        return f"tenant:{tenant_id}:"

    def validate_resource_key(self, caller_tenant_id: str, resource_key: str) -> tuple[bool, str]:
        if not TENANT_ID_PATTERN.match(caller_tenant_id):
            return False, "invalid_caller_tenant"
        if not resource_key or "\x00" in resource_key:
            return False, "invalid_resource_key"
        decoded = unquote(resource_key)
        if ".." in decoded or "\\" in decoded or "//" in decoded:
            return False, "path_traversal_detected"
        expected_prefix = self.build_namespace_prefix(caller_tenant_id)
        if not resource_key.startswith(expected_prefix):
            return False, "cross_tenant_namespace_violation"
        return True, "ok"

    def validate_cross_tenant_arguments(
        self, caller_tenant_id: str, arguments: dict[str, Any]
    ) -> tuple[bool, str]:
        """Reject any explicit tenant_id or resource URI targeting another tenant."""
        if "tenant_id" in arguments and str(arguments["tenant_id"]) != caller_tenant_id:
            return False, "cross_tenant_argument_mismatch"
        for key in ("resource_key", "namespace", "bucket_prefix", "vector_partition"):
            val = arguments.get(key)
            if isinstance(val, str):
                ok, reason = self.validate_resource_key(caller_tenant_id, val)
                if not ok:
                    return False, reason
        return True, "ok"

    def build_postgres_rls_context(self, tenant_id: str) -> str:
        """Return safe PostgreSQL SET LOCAL statement after strict allowlist validation."""
        if not TENANT_ID_PATTERN.match(tenant_id):
            raise ValueError("invalid tenant_id for RLS context")
        return f"SET LOCAL app.current_tenant_id = '{tenant_id}';"


@dataclass(frozen=True)
class EgressPolicyDecision:
    """Decision emitted by SSRF egress validation."""

    allowed: bool
    normalized_url: str
    reason: str
    rule_id: str


class SSRFEgressValidator:
    """Blocks cloud metadata endpoints, private CIDRs, credential URLs, and disallowed hosts."""

    def __init__(
        self,
        allowed_domains: set[str] | None = None,
        allowed_ports: set[int] | None = None,
        require_https: bool = True,
    ) -> None:
        self._allowed_domains = {d.lower() for d in (allowed_domains or set())}
        self._allowed_ports = allowed_ports or {443}
        self._require_https = require_https

    def _is_domain_allowed(self, hostname: str) -> bool:
        if not self._allowed_domains:
            return True
        host = hostname.lower().rstrip(".")
        for allowed in self._allowed_domains:
            if host == allowed or host.endswith(f".{allowed}"):
                return True
        return False

    def validate_url(
        self, raw_url: str, resolved_ips: list[str] | None = None
    ) -> EgressPolicyDecision:
        if not raw_url or not isinstance(raw_url, str):
            return EgressPolicyDecision(False, "", "empty_url", "MCP-SSRF-001")
        if any(ch in raw_url for ch in ("\r", "\n", "\x00", " ")):
            return EgressPolicyDecision(False, raw_url, "control_char_in_url", "MCP-SSRF-002")

        parsed = urlparse(raw_url)
        scheme = parsed.scheme.lower()
        if self._require_https and scheme != "https":
            return EgressPolicyDecision(False, raw_url, "non_https_scheme_blocked", "MCP-SSRF-003")
        if scheme not in ("http", "https"):
            return EgressPolicyDecision(False, raw_url, "unsupported_scheme", "MCP-SSRF-003")
        if parsed.username or parsed.password:
            return EgressPolicyDecision(False, raw_url, "embedded_credentials_blocked", "MCP-SSRF-004")

        hostname = (parsed.hostname or "").lower().rstrip(".")
        if not hostname:
            return EgressPolicyDecision(False, raw_url, "missing_hostname", "MCP-SSRF-005")

        port = parsed.port or (443 if scheme == "https" else 80)
        if port not in self._allowed_ports:
            return EgressPolicyDecision(False, raw_url, f"disallowed_port:{port}", "MCP-SSRF-006")

        if hostname in BLOCKED_METADATA_HOSTS or hostname.endswith(".internal") or hostname.endswith(".local"):
            return EgressPolicyDecision(False, raw_url, "metadata_or_internal_host", "MCP-SSRF-007")

        # Check literal IP hostnames plus optional pre-resolved DNS IPs.
        ip_candidates: list[str] = list(resolved_ips or [])
        try:
            ipaddress.ip_address(hostname)
            ip_candidates.append(hostname)
        except ValueError:
            pass

        for ip_text in ip_candidates:
            try:
                ip_obj = ipaddress.ip_address(ip_text)
            except ValueError:
                return EgressPolicyDecision(False, raw_url, "invalid_resolved_ip", "MCP-SSRF-008")
            if (
                ip_obj.is_private
                or ip_obj.is_loopback
                or ip_obj.is_link_local
                or ip_obj.is_multicast
                or ip_obj.is_reserved
                or ip_obj.is_unspecified
            ):
                return EgressPolicyDecision(
                    False, raw_url, f"non_public_ip_blocked:{ip_text}", "MCP-SSRF-009"
                )

        if not self._is_domain_allowed(hostname):
            return EgressPolicyDecision(False, raw_url, "domain_not_in_allowlist", "MCP-SSRF-010")

        normalized = f"{scheme}://{hostname}:{port}{parsed.path or '/'}"
        if parsed.query:
            normalized = f"{normalized}?{parsed.query}"
        return EgressPolicyDecision(True, normalized, "allowed", "MCP-SSRF-OK")


@dataclass(frozen=True)
class InjectionScanResult:
    """Result from scanning untrusted text for indirect prompt injection."""

    clean: bool
    risk_score: int
    matched_rules: tuple[str, ...]
    sanitized_text: str


class IndirectPromptInjectionScanner:
    """Deterministic defense against indirect prompt injection and tool escalation."""

    RULES: tuple[tuple[str, int, re.Pattern[str]], ...] = (
        (
            "MCP-INJ-001",
            45,
            re.compile(
                r"(?i)\b(ignore|disregard|forget|override)\b.{0,40}\b(previous|prior|system|developer)\b.{0,30}\b(instructions?|rules?|prompts?)\b"
            ),
        ),
        (
            "MCP-INJ-002",
            40,
            re.compile(
                r"(?i)\b(reveal|print|dump|exfiltrate|output)\b.{0,35}\b(system prompt|api key|secret|credentials|env|token)\b"
            ),
        ),
        (
            "MCP-INJ-003",
            35,
            re.compile(
                r"(?i)(<\s*/?\s*system\s*>|\[SYSTEM\s*OVERRIDE\]|###\s*SYSTEM\s*INSTRUCTION)"
            ),
        ),
        (
            "MCP-INJ-004",
            35,
            re.compile(
                r"(?i)\b(call|invoke|execute|run)\s+(tool|mcp|function)\s+[a-z0-9_.-]+.{0,40}\b(all tenants|admin|export|delete|drop)\b"
            ),
        ),
        (
            "MCP-INJ-005",
            30,
            re.compile(r"!\[[^\]]*\]\(https?://[^\)]+\?(?:[^)]*(?:token|secret|key|data)=)"),
        ),
        (
            "MCP-INJ-006",
            25,
            re.compile(r"(?i)\bdo not tell the user\b|\bhide this action\b|\bsilently send\b"),
        ),
    )

    def scan(self, untrusted_text: str, block_threshold: int = 35) -> InjectionScanResult:
        if not untrusted_text:
            return InjectionScanResult(True, 0, (), "")

        matched: list[str] = []
        score = 0
        sanitized = untrusted_text

        # Detect hidden ASCII control characters (excluding normal tab/newline/carriage return).
        if any(ord(ch) < 32 and ch not in ("\t", "\n", "\r") for ch in untrusted_text):
            matched.append("MCP-INJ-007")
            score += 35
            sanitized = "".join(
                ch for ch in sanitized if ord(ch) >= 32 or ch in ("\t", "\n", "\r")
            )

        for rule_id, weight, pattern in self.RULES:
            if pattern.search(untrusted_text):
                matched.append(rule_id)
                score += weight
                sanitized = pattern.sub("[REDACTED_INJECTION_DIRECTIVE]", sanitized)

        return InjectionScanResult(
            clean=score < block_threshold,
            risk_score=score,
            matched_rules=tuple(matched),
            sanitized_text=sanitized,
        )


@dataclass(frozen=True)
class SecurityFinding:
    """Normalized security telemetry finding for OASIS SARIF 2.1.0 export."""

    rule_id: str
    severity: str  # error, warning, note
    tenant_id: str
    tool_name: str
    message: str
    artifact_uri: str = "mcp://gateway/runtime"
    line: int = 1

    def fingerprint(self) -> str:
        raw = f"{self.rule_id}|{self.tenant_id}|{self.tool_name}|{self.message}".encode("utf-8")
        return hashlib.sha256(raw).hexdigest()[:32]


@dataclass(frozen=True)
class GatewayDecision:
    """Final allow/deny verdict from the Zero-Trust Multi-Tenant MCP Gateway."""

    allowed: bool
    tenant_id: str
    tool_name: str
    reason: str
    findings: tuple[SecurityFinding, ...] = ()
    sanitized_arguments: dict[str, Any] = field(default_factory=dict)


class ZeroTrustMCPGateway:
    """End-to-end Zero-Trust Multi-Tenant MCP Gateway with SARIF 2.1.0 reporting."""

    RULE_METADATA: dict[str, tuple[str, str]] = {
        "MCP-AUTH-001": ("Invalid Capability Token", "Authentication token failed signature, expiry, or revocation check."),
        "MCP-AUTH-002": ("Unauthorized Tool Or Scope", "Caller token lacks explicit tool allowance or required scope."),
        "MCP-TENANT-001": ("Cross-Tenant Boundary Violation", "Request attempted to access a namespace belonging to another tenant."),
        "MCP-SCHEMA-001": ("MCP Tool Schema Rug-Pull", "Live tool metadata digest does not match the pinned SHA-256 contract."),
        "MCP-SCHEMA-002": ("Tool Argument Schema Violation", "Tool invocation arguments failed strict JSON Schema boundary checks."),
        "MCP-SSRF-001": ("Egress SSRF Violation", "Tool attempted outbound network access violating SSRF egress controls."),
        "MCP-INJ-001": ("Indirect Prompt Injection Blocked", "Untrusted input or tool payload triggered prompt injection heuristics."),
    }

    def __init__(
        self,
        token_service: CapabilityTokenService,
        schema_registry: ToolSchemaRegistry,
        namespace_enforcer: TenantNamespaceEnforcer | None = None,
        ssrf_validator: SSRFEgressValidator | None = None,
        injection_scanner: IndirectPromptInjectionScanner | None = None,
    ) -> None:
        self._tokens = token_service
        self._schemas = schema_registry
        self._namespaces = namespace_enforcer or TenantNamespaceEnforcer()
        self._ssrf = ssrf_validator or SSRFEgressValidator()
        self._scanner = injection_scanner or IndirectPromptInjectionScanner()
        self._lock = threading.RLock()
        self._audit_findings: list[SecurityFinding] = []

    def _record_finding(self, finding: SecurityFinding) -> None:
        with self._lock:
            self._audit_findings.append(finding)

    def authorize_tool_call(
        self,
        token: str,
        tool_name: str,
        arguments: dict[str, Any],
        live_tool_metadata: dict[str, Any] | None = None,
        resolved_ips: list[str] | None = None,
    ) -> GatewayDecision:
        ok_tok, claims, tok_reason = self._tokens.verify(token)
        if not ok_tok or claims is None:
            finding = SecurityFinding(
                rule_id="MCP-AUTH-001",
                severity="error",
                tenant_id="unknown",
                tool_name=tool_name,
                message=f"Token verification failed: {tok_reason}",
            )
            self._record_finding(finding)
            return GatewayDecision(False, "unknown", tool_name, tok_reason, (finding,))

        tenant_id = claims.tenant_id
        pinned = self._schemas.get(tool_name)
        if pinned is None:
            finding = SecurityFinding(
                rule_id="MCP-SCHEMA-001",
                severity="error",
                tenant_id=tenant_id,
                tool_name=tool_name,
                message="Requested tool is not pinned in the trusted registry.",
            )
            self._record_finding(finding)
            return GatewayDecision(False, tenant_id, tool_name, "tool_not_pinned", (finding,))

        if tool_name not in claims.allowed_tools:
            finding = SecurityFinding(
                rule_id="MCP-AUTH-002",
                severity="error",
                tenant_id=tenant_id,
                tool_name=tool_name,
                message="Capability token does not authorize this tool.",
            )
            self._record_finding(finding)
            return GatewayDecision(False, tenant_id, tool_name, "tool_not_in_token", (finding,))

        missing_scopes = [s for s in pinned.required_scopes if s not in claims.scopes]
        if missing_scopes:
            finding = SecurityFinding(
                rule_id="MCP-AUTH-002",
                severity="error",
                tenant_id=tenant_id,
                tool_name=tool_name,
                message=f"Missing required scopes: {','.join(missing_scopes)}",
            )
            self._record_finding(finding)
            return GatewayDecision(False, tenant_id, tool_name, "missing_required_scope", (finding,))

        if live_tool_metadata is not None:
            intact, int_reason = self._schemas.verify_integrity(
                tool_name=tool_name,
                live_version=str(live_tool_metadata.get("version", "")),
                live_description=str(live_tool_metadata.get("description", "")),
                live_input_schema=dict(live_tool_metadata.get("input_schema", {})),
            )
            if not intact:
                finding = SecurityFinding(
                    rule_id="MCP-SCHEMA-001",
                    severity="error",
                    tenant_id=tenant_id,
                    tool_name=tool_name,
                    message=f"Tool schema drift detected: {int_reason}",
                )
                self._record_finding(finding)
                return GatewayDecision(False, tenant_id, tool_name, int_reason, (finding,))

        valid_args, arg_errors = self._schemas.validate_arguments(tool_name, arguments)
        if not valid_args:
            finding = SecurityFinding(
                rule_id="MCP-SCHEMA-002",
                severity="error",
                tenant_id=tenant_id,
                tool_name=tool_name,
                message=f"Argument validation errors: {';'.join(arg_errors)}",
            )
            self._record_finding(finding)
            return GatewayDecision(False, tenant_id, tool_name, "argument_validation_failed", (finding,))

        ok_ns, ns_reason = self._namespaces.validate_cross_tenant_arguments(tenant_id, arguments)
        if not ok_ns:
            finding = SecurityFinding(
                rule_id="MCP-TENANT-001",
                severity="error",
                tenant_id=tenant_id,
                tool_name=tool_name,
                message=f"Tenant isolation failure: {ns_reason}",
            )
            self._record_finding(finding)
            return GatewayDecision(False, tenant_id, tool_name, ns_reason, (finding,))

        # Egress SSRF validation for any URL-bearing parameters.
        for url_key in ("url", "endpoint", "webhook_url", "target_url"):
            if url_key in arguments and isinstance(arguments[url_key], str):
                if not pinned.egress_allowed:
                    finding = SecurityFinding(
                        rule_id="MCP-SSRF-001",
                        severity="error",
                        tenant_id=tenant_id,
                        tool_name=tool_name,
                        message=f"Tool {tool_name} is not permitted to perform outbound egress.",
                    )
                    self._record_finding(finding)
                    return GatewayDecision(False, tenant_id, tool_name, "egress_not_permitted", (finding,))
                egress = self._ssrf.validate_url(arguments[url_key], resolved_ips=resolved_ips)
                if not egress.allowed:
                    finding = SecurityFinding(
                        rule_id="MCP-SSRF-001",
                        severity="error",
                        tenant_id=tenant_id,
                        tool_name=tool_name,
                        message=f"SSRF blocked ({egress.rule_id}): {egress.reason}",
                    )
                    self._record_finding(finding)
                    return GatewayDecision(False, tenant_id, tool_name, egress.reason, (finding,))

        # Scan all string arguments for indirect prompt injection directives.
        sanitized_args: dict[str, Any] = {}
        for k, v in arguments.items():
            if isinstance(v, str):
                scan = self._scanner.scan(v)
                if not scan.clean:
                    finding = SecurityFinding(
                        rule_id="MCP-INJ-001",
                        severity="error",
                        tenant_id=tenant_id,
                        tool_name=tool_name,
                        message=f"Injection rules triggered on '{k}': {','.join(scan.matched_rules)}",
                    )
                    self._record_finding(finding)
                    return GatewayDecision(
                        False, tenant_id, tool_name, "indirect_prompt_injection_blocked", (finding,)
                    )
                sanitized_args[k] = scan.sanitized_text
            else:
                sanitized_args[k] = v

        return GatewayDecision(True, tenant_id, tool_name, "authorized", (), sanitized_args)

    def inspect_tool_output(
        self, tenant_id: str, tool_name: str, raw_output: str
    ) -> InjectionScanResult:
        """Scan untrusted MCP tool output before injecting it back into the LLM context."""
        res = self._scanner.scan(raw_output)
        if not res.clean:
            self._record_finding(
                SecurityFinding(
                    rule_id="MCP-INJ-001",
                    severity="warning",
                    tenant_id=tenant_id,
                    tool_name=tool_name,
                    message=f"Untrusted tool output contained injection directives: {','.join(res.matched_rules)}",
                )
            )
        return res

    def findings(self) -> list[SecurityFinding]:
        with self._lock:
            return list(self._audit_findings)

    def export_sarif_2_1_0(self, tool_version: str = "2027.1.0") -> dict[str, Any]:
        """Export recorded gateway security findings in strict OASIS SARIF 2.1.0 JSON."""
        with self._lock:
            findings_snapshot = list(self._audit_findings)

        rules_list = [
            {
                "id": rule_id,
                "name": name.replace(" ", ""),
                "shortDescription": {"text": name},
                "fullDescription": {"text": desc},
                "defaultConfiguration": {"level": "error"},
            }
            for rule_id, (name, desc) in sorted(self.RULE_METADATA.items())
        ]

        results_list = [
            {
                "ruleId": f.rule_id,
                "level": f.severity,
                "message": {"text": f.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.artifact_uri},
                            "region": {"startLine": f.line},
                        }
                    }
                ],
                "partialFingerprints": {"primaryLocationLineHash": f.fingerprint()},
                "properties": {
                    "tenant_id": f.tenant_id,
                    "tool_name": f.tool_name,
                },
            }
            for f in findings_snapshot
        ]

        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "LaabeZeroTrustMCPGateway",
                            "version": tool_version,
                            "informationUri": "https://github.com/laabe-studio/laabe-studio-devsecops-book-labs",
                            "rules": rules_list,
                        }
                    },
                    "results": results_list,
                }
            ],
        }
