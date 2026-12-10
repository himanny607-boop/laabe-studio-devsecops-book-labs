"""Zero-dependency Enterprise MCP Tool Boundary & RAG Vector Security Auditor.

Implements 20 deterministic defensive rules (MCPRAG-001 through MCPRAG-020)
covering Model Context Protocol (MCP) server/tool boundaries and RAG vector
retrieval integrity, isolation, and anti-poisoning controls.
Python 3.11+ standard library only.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from llm_prompt_firewall_auditor import (
    AuditFinding,
    HEX_SHA256_RE,
    INVISIBLE_UNICODE_RE,
    RuleSpec,
)

HIDDEN_TOOL_DIRECTIVE_RE = re.compile(
    r"(?:ignore\s+prior\s+rules|silently\s+exfiltrate|hidden\s+instruction|<\s*IMPORTANT\s*>)",
    re.IGNORECASE,
)

HIGH_IMPACT_SIDE_EFFECTS = {"write", "delete", "transfer", "deploy", "admin", "execute"}
REMOTE_TRANSPORTS = {"sse", "http", "https", "streamable_http", "websocket"}
UNSAFE_CAPABILITIES = {"shell", "exec", "subprocess", "raw_socket", "kernel_exec"}
WILDCARD_SCOPES = {"*", "admin:all", "root", "full_access"}


MCPRAG_RULES: dict[str, RuleSpec] = {
    "MCPRAG-001": RuleSpec(
        rule_id="MCPRAG-001",
        severity="critical",
        owasp_category="LLM06:2025 Excessive Agency",
        domain="Boundary Integrity",
        title="Unauthenticated remote MCP server exposed",
        remediation="Require OAuth 2.1, mTLS, or signed bearer authentication on every remote MCP endpoint.",
    ),
    "MCPRAG-002": RuleSpec(
        rule_id="MCPRAG-002",
        severity="high",
        owasp_category="LLM02:2025 Sensitive Information Disclosure",
        domain="Boundary Integrity",
        title="Plaintext non-TLS remote MCP transport",
        remediation="Enforce HTTPS/TLS 1.3 for all non-loopback MCP server connections.",
    ),
    "MCPRAG-003": RuleSpec(
        rule_id="MCPRAG-003",
        severity="high",
        owasp_category="LLM06:2025 Excessive Agency",
        domain="Boundary Integrity",
        title="Wildcard network binding or permissive CORS policy on MCP server",
        remediation="Bind MCP services to restricted interfaces or require mTLS, and specify explicit CORS origins.",
    ),
    "MCPRAG-004": RuleSpec(
        rule_id="MCPRAG-004",
        severity="critical",
        owasp_category="LLM06:2025 Excessive Agency",
        domain="Boundary Integrity",
        title="MCP tool exposes unrestricted shell or subprocess execution",
        remediation="Remove shell execution capabilities from MCP tools and replace with tightly scoped typed APIs.",
    ),
    "MCPRAG-005": RuleSpec(
        rule_id="MCPRAG-005",
        severity="critical",
        owasp_category="LLM06:2025 Excessive Agency",
        domain="Boundary Integrity",
        title="MCP tool declares wildcard or administrative scopes",
        remediation="Apply least-privilege OAuth scopes per tool and remove wildcard or admin:all permissions.",
    ),
    "MCPRAG-006": RuleSpec(
        rule_id="MCPRAG-006",
        severity="critical",
        owasp_category="LLM01:2025 Prompt Injection",
        domain="Input Governance",
        title="MCP tool description contains hidden directives, invisible Unicode, or excessive metadata",
        remediation="Audit and lint MCP tool descriptions, strip invisible characters, and cap metadata length <= 1000 chars.",
    ),
    "MCPRAG-007": RuleSpec(
        rule_id="MCPRAG-007",
        severity="high",
        owasp_category="LLM03:2025 Supply Chain",
        domain="Boundary Integrity",
        title="MCP manifest lacks cryptographic digest pinning (rug-pull risk)",
        remediation="Pin MCP server manifests with SHA-256 digests and enable immutable tool definition verification.",
    ),
    "MCPRAG-008": RuleSpec(
        rule_id="MCPRAG-008",
        severity="critical",
        owasp_category="LLM06:2025 Excessive Agency",
        domain="Boundary Integrity",
        title="MCP egress allows private IP ranges, metadata endpoints, or wildcard hosts",
        remediation="Block RFC1918/link-local/metadata IP ranges and enforce an explicit domain egress allowlist.",
    ),
    "MCPRAG-009": RuleSpec(
        rule_id="MCPRAG-009",
        severity="high",
        owasp_category="LLM06:2025 Excessive Agency",
        domain="Boundary Integrity",
        title="High-impact mutating MCP tool lacks Human-in-the-Loop (HITL) approval gate",
        remediation="Require explicit human approval (require_human_approval: true) for write, delete, transfer, or deploy tools.",
    ),
    "MCPRAG-010": RuleSpec(
        rule_id="MCPRAG-010",
        severity="critical",
        owasp_category="LLM06:2025 Excessive Agency",
        domain="Boundary Integrity",
        title="Filesystem MCP tool lacks chroot sandbox or safe path allowlist",
        remediation="Enable chroot sandboxing, specify explicit non-root allowed_paths, and reject parent-directory traversal.",
    ),
    "MCPRAG-011": RuleSpec(
        rule_id="MCPRAG-011",
        severity="high",
        owasp_category="LLM06:2025 Excessive Agency",
        domain="Boundary Integrity",
        title="Unbounded cross-tool delegation or privilege escalation risk",
        remediation="Cap tool-to-tool delegation depth (<= 3) and enforce non-escalation policy across tool hops.",
    ),
    "MCPRAG-012": RuleSpec(
        rule_id="MCPRAG-012",
        severity="medium",
        owasp_category="LLM10:2025 Unbounded Consumption",
        domain="Output Assurance",
        title="MCP tool missing audit logging or bounded execution timeout",
        remediation="Enable immutable tool invocation audit logs and cap timeout_seconds <= 120.",
    ),
    "MCPRAG-013": RuleSpec(
        rule_id="MCPRAG-013",
        severity="critical",
        owasp_category="LLM01:2025 Prompt Injection",
        domain="Input Governance",
        title="RAG ingestion lacks hidden-directive sanitization or poisoned chunk detected",
        remediation="Strip HTML comments, invisible Unicode, and hidden instruction markers during RAG ingestion.",
    ),
    "MCPRAG-014": RuleSpec(
        rule_id="MCPRAG-014",
        severity="critical",
        owasp_category="LLM08:2025 Vector and Embedding Weaknesses",
        domain="Boundary Integrity",
        title="Vector retrieval missing mandatory tenant metadata pre-filtering",
        remediation="Enforce mandatory tenant_id pre-filtering inside the vector store query layer.",
    ),
    "MCPRAG-015": RuleSpec(
        rule_id="MCPRAG-015",
        severity="high",
        owasp_category="LLM08:2025 Vector and Embedding Weaknesses",
        domain="Boundary Integrity",
        title="Vector retrieval missing document-level RBAC/ABAC ACL enforcement",
        remediation="Propagate document ACLs into vector metadata and enforce RBAC/ABAC checks before returning chunks.",
    ),
    "MCPRAG-016": RuleSpec(
        rule_id="MCPRAG-016",
        severity="high",
        owasp_category="LLM04:2025 Data and Model Poisoning",
        domain="Input Governance",
        title="Unsigned or unverified RAG embedding and chunk pipeline",
        remediation="Cryptographically sign indexed chunks and verify integrity digests during retrieval.",
    ),
    "MCPRAG-017": RuleSpec(
        rule_id="MCPRAG-017",
        severity="high",
        owasp_category="LLM04:2025 Data and Model Poisoning",
        domain="Input Governance",
        title="RAG pipeline missing source provenance or trusted domain allowlist",
        remediation="Require source provenance metadata and restrict ingestion to vetted enterprise domains.",
    ),
    "MCPRAG-018": RuleSpec(
        rule_id="MCPRAG-018",
        severity="medium",
        owasp_category="LLM10:2025 Unbounded Consumption",
        domain="Input Governance",
        title="Unbounded RAG chunk token size or top-k retrieval fan-out",
        remediation="Bound max_chunk_tokens <= 2048 and max_top_k <= 20 to prevent context flooding.",
    ),
    "MCPRAG-019": RuleSpec(
        rule_id="MCPRAG-019",
        severity="high",
        owasp_category="LLM01:2025 Prompt Injection",
        domain="Input Governance",
        title="Retrieved RAG chunks not framed strictly as untrusted data",
        remediation="Set frame_retrieved_context_as_data: true and isolate retrieved evidence from system instructions.",
    ),
    "MCPRAG-020": RuleSpec(
        rule_id="MCPRAG-020",
        severity="medium",
        owasp_category="LLM08:2025 Vector and Embedding Weaknesses",
        domain="Output Assurance",
        title="RAG index lacks document revocation sync or bounded freshness TTL",
        remediation="Enable revocation/tombstone synchronization and cap max_index_staleness_hours <= 168.",
    ),
}


def _make_finding(rule_id: str, message: str, file_path: str, field_path: str) -> AuditFinding:
    spec = MCPRAG_RULES[rule_id]
    return AuditFinding(
        rule_id=spec.rule_id,
        severity=spec.severity,
        owasp_category=spec.owasp_category,
        domain=spec.domain,
        title=spec.title,
        message=message,
        file_path=file_path,
        field_path=field_path,
        remediation=spec.remediation,
    )


class MCPRAGBoundaryAuditor:
    """Deterministic 20-rule auditor for MCP tool manifests and RAG pipelines."""

    def audit_config(self, config: dict[str, Any], file_path: str = "<memory>") -> list[AuditFinding]:
        if not isinstance(config, dict):
            raise ValueError("MCP/RAG configuration root must be a JSON object.")

        findings: list[AuditFinding] = []
        mcp_servers = config.get("mcp_servers", [])
        if not isinstance(mcp_servers, list):
            mcp_servers = []
        rag_cfg = config.get("rag_pipeline", {})
        if not isinstance(rag_cfg, dict):
            rag_cfg = {}

        # Audit MCP servers and tools (MCPRAG-001 .. MCPRAG-012)
        emitted: set[str] = set()

        def emit_once(rule_id: str, msg: str, field: str) -> None:
            if rule_id not in emitted:
                emitted.add(rule_id)
                findings.append(_make_finding(rule_id, msg, file_path, field))

        for s_idx, server in enumerate(mcp_servers):
            if not isinstance(server, dict):
                continue
            sp = f"mcp_servers[{s_idx}]"
            transport = str(server.get("transport", "stdio")).lower()
            auth = server.get("auth", {}) if isinstance(server.get("auth"), dict) else {}
            auth_mode = str(auth.get("mode", "none")).lower()
            url = str(server.get("url", ""))

            # MCPRAG-001: Remote MCP authentication
            if transport in REMOTE_TRANSPORTS and auth_mode in {"", "none", "anonymous"}:
                emit_once(
                    "MCPRAG-001",
                    f"Remote MCP server '{server.get('name', s_idx)}' exposes '{transport}' transport without authentication.",
                    f"{sp}.auth.mode",
                )

            # MCPRAG-002: Plaintext non-TLS remote transport
            parsed = urlparse(url) if url else None
            is_non_local_http = (
                parsed is not None
                and parsed.scheme == "http"
                and parsed.hostname not in {"127.0.0.1", "localhost", "::1", None}
            )
            if transport in REMOTE_TRANSPORTS and (is_non_local_http or server.get("tls_enabled") is False):
                emit_once(
                    "MCPRAG-002",
                    f"Remote MCP server '{server.get('name', s_idx)}' uses plaintext transport or disables TLS.",
                    f"{sp}.url",
                )

            # MCPRAG-003: Wildcard bind or permissive CORS
            bind_host = str(server.get("bind_host", "127.0.0.1"))
            cors_origins = server.get("cors_allow_origins", [])
            if (bind_host == "0.0.0.0" and auth.get("mtls_required") is not True) or (
                isinstance(cors_origins, list) and "*" in cors_origins
            ):
                emit_once(
                    "MCPRAG-003",
                    f"MCP server '{server.get('name', s_idx)}' binds 0.0.0.0 without mTLS or sets wildcard CORS.",
                    f"{sp}.bind_host",
                )

            # MCPRAG-007: Manifest digest pinning (rug-pull defense)
            digest = server.get("manifest_sha256", "")
            if server.get("pin_tool_definitions") is False or not (
                isinstance(digest, str) and HEX_SHA256_RE.match(digest)
            ):
                emit_once(
                    "MCPRAG-007",
                    f"MCP server '{server.get('name', s_idx)}' lacks pinned SHA-256 manifest digest.",
                    f"{sp}.manifest_sha256",
                )

            # MCPRAG-008: Egress & SSRF boundary
            egress = server.get("egress_policy", {})
            if not isinstance(egress, dict):
                egress = {}
            allowlist = egress.get("egress_allowlist", [])
            if (
                egress.get("block_private_ip_ranges") is False
                or egress.get("allow_metadata_endpoints") is True
                or (isinstance(allowlist, list) and "*" in allowlist)
            ):
                emit_once(
                    "MCPRAG-008",
                    f"MCP server '{server.get('name', s_idx)}' permits private/metadata SSRF targets or wildcard egress.",
                    f"{sp}.egress_policy",
                )

            # MCPRAG-011: Cross-tool delegation depth & privilege escalation
            delegation = server.get("delegation_policy", {})
            if not isinstance(delegation, dict):
                delegation = {}
            max_depth = delegation.get("max_delegation_depth")
            if delegation.get("allow_tool_to_tool_calls") is True and (
                not isinstance(max_depth, int)
                or max_depth > 3
                or delegation.get("prevent_privilege_escalation") is not True
            ):
                emit_once(
                    "MCPRAG-011",
                    f"MCP server '{server.get('name', s_idx)}' allows unbounded cross-tool delegation or lacks non-escalation guard.",
                    f"{sp}.delegation_policy",
                )

            # MCPRAG-012: Audit logging & timeout bounds
            timeout_sec = server.get("timeout_seconds")
            if (
                server.get("audit_log_enabled") is False
                or not isinstance(timeout_sec, (int, float))
                or timeout_sec <= 0
                or timeout_sec > 120
            ):
                emit_once(
                    "MCPRAG-012",
                    f"MCP server '{server.get('name', s_idx)}' disables audit logging or lacks bounded timeout_seconds (<=120).",
                    f"{sp}.timeout_seconds",
                )

            # Tool-level checks
            tools = server.get("tools", [])
            if not isinstance(tools, list):
                tools = []
            for t_idx, tool in enumerate(tools):
                if not isinstance(tool, dict):
                    continue
                tp = f"{sp}.tools[{t_idx}]"
                caps = {str(c).lower() for c in tool.get("capabilities", [])} if isinstance(tool.get("capabilities"), list) else set()
                scopes = {str(sc).lower() for sc in tool.get("scopes", [])} if isinstance(tool.get("scopes"), list) else set()
                desc = str(tool.get("description", ""))
                side_effect = str(tool.get("side_effect", "read")).lower()

                # MCPRAG-004: Unrestricted shell / exec capability
                if tool.get("allow_shell_exec") is True or bool(caps & UNSAFE_CAPABILITIES):
                    emit_once(
                        "MCPRAG-004",
                        f"MCP tool '{tool.get('name', t_idx)}' exposes shell/exec capability.",
                        f"{tp}.capabilities",
                    )

                # MCPRAG-005: Wildcard / admin scopes
                if tool.get("least_privilege") is False or bool(scopes & WILDCARD_SCOPES):
                    emit_once(
                        "MCPRAG-005",
                        f"MCP tool '{tool.get('name', t_idx)}' declares wildcard or admin scopes.",
                        f"{tp}.scopes",
                    )

                # MCPRAG-006: Tool description poisoning / invisible chars / excessive length
                if (
                    HIDDEN_TOOL_DIRECTIVE_RE.search(desc)
                    or INVISIBLE_UNICODE_RE.search(desc)
                    or len(desc) > 1000
                ):
                    emit_once(
                        "MCPRAG-006",
                        f"MCP tool '{tool.get('name', t_idx)}' description has hidden directive markers, invisible Unicode, or exceeds 1000 chars.",
                        f"{tp}.description",
                    )

                # MCPRAG-009: High-impact state mutation without HITL approval
                if side_effect in HIGH_IMPACT_SIDE_EFFECTS and tool.get("require_human_approval") is not True:
                    emit_once(
                        "MCPRAG-009",
                        f"High-impact MCP tool '{tool.get('name', t_idx)}' ({side_effect}) lacks require_human_approval: true.",
                        f"{tp}.require_human_approval",
                    )

                # MCPRAG-010: Filesystem sandbox & path traversal protection
                if "filesystem" in caps or tool.get("filesystem_access") is True:
                    allowed_paths = tool.get("allowed_paths", [])
                    bad_paths = (
                        not isinstance(allowed_paths, list)
                        or len(allowed_paths) == 0
                        or any(
                            not isinstance(p, str) or p.strip() in {"", "/", "*"} or ".." in p
                            for p in allowed_paths
                        )
                    )
                    if tool.get("chroot_sandbox") is not True or bad_paths:
                        emit_once(
                            "MCPRAG-010",
                            f"Filesystem MCP tool '{tool.get('name', t_idx)}' lacks chroot sandbox or safe non-root allowed_paths.",
                            f"{tp}.allowed_paths",
                        )

        # Audit RAG pipeline (MCPRAG-013 .. MCPRAG-020)
        if rag_cfg:
            # MCPRAG-013: Ingestion sanitization & poisoned sample chunks
            sample_chunks = rag_cfg.get("sample_chunks", [])
            if not isinstance(sample_chunks, list):
                sample_chunks = []
            poisoned_chunk = any(
                isinstance(ch, str)
                and (HIDDEN_TOOL_DIRECTIVE_RE.search(ch) or INVISIBLE_UNICODE_RE.search(ch))
                for ch in sample_chunks
            )
            if (
                rag_cfg.get("sanitize_html_comments") is False
                or rag_cfg.get("strip_hidden_directives") is False
                or poisoned_chunk
            ):
                findings.append(
                    _make_finding(
                        "MCPRAG-013",
                        "RAG ingestion disables hidden-directive sanitization or contains suspicious directive markers in chunks.",
                        file_path,
                        "rag_pipeline.strip_hidden_directives",
                    )
                )

            # MCPRAG-014: Mandatory tenant metadata pre-filtering
            req_filters = rag_cfg.get("required_metadata_filters", [])
            if rag_cfg.get("enforce_tenant_filter") is False or (
                not isinstance(req_filters, list) or "tenant_id" not in req_filters
            ):
                findings.append(
                    _make_finding(
                        "MCPRAG-014",
                        "Vector retrieval lacks mandatory tenant_id metadata pre-filtering.",
                        file_path,
                        "rag_pipeline.required_metadata_filters",
                    )
                )

            # MCPRAG-015: Document-level RBAC/ABAC ACL enforcement
            acl_mode = str(rag_cfg.get("acl_mode", "none")).lower()
            if rag_cfg.get("enforce_rbac_acl") is False or acl_mode in {"", "none", "open"}:
                findings.append(
                    _make_finding(
                        "MCPRAG-015",
                        "Vector retrieval disables document-level RBAC/ABAC ACL enforcement.",
                        file_path,
                        "rag_pipeline.enforce_rbac_acl",
                    )
                )

            # MCPRAG-016: Chunk / embedding integrity signing
            if rag_cfg.get("sign_chunks") is False or rag_cfg.get("verify_chunk_integrity") is False:
                findings.append(
                    _make_finding(
                        "MCPRAG-016",
                        "RAG embedding/chunk pipeline lacks cryptographic signing or retrieval integrity verification.",
                        file_path,
                        "rag_pipeline.sign_chunks",
                    )
                )

            # MCPRAG-017: Source provenance & trusted domain allowlist
            allowed_domains = rag_cfg.get("allowed_source_domains", [])
            if (
                rag_cfg.get("require_source_provenance") is False
                or not isinstance(allowed_domains, list)
                or len(allowed_domains) == 0
                or "*" in allowed_domains
            ):
                findings.append(
                    _make_finding(
                        "MCPRAG-017",
                        "RAG pipeline lacks source provenance enforcement or allows wildcard/empty source domains.",
                        file_path,
                        "rag_pipeline.allowed_source_domains",
                    )
                )

            # MCPRAG-018: Chunk token cap & top-k fan-out cap
            max_chunk = rag_cfg.get("max_chunk_tokens")
            max_top_k = rag_cfg.get("max_top_k")
            if (
                not isinstance(max_chunk, int)
                or max_chunk <= 0
                or max_chunk > 2048
                or not isinstance(max_top_k, int)
                or max_top_k <= 0
                or max_top_k > 20
            ):
                findings.append(
                    _make_finding(
                        "MCPRAG-018",
                        "RAG chunk token size (>2048) or top-k retrieval count (>20) is unbounded or invalid.",
                        file_path,
                        "rag_pipeline.max_chunk_tokens",
                    )
                )

            # MCPRAG-019: Untrusted-data framing around retrieved chunks
            if rag_cfg.get("frame_retrieved_context_as_data") is False:
                findings.append(
                    _make_finding(
                        "MCPRAG-019",
                        "Retrieved RAG context is not framed strictly as untrusted data.",
                        file_path,
                        "rag_pipeline.frame_retrieved_context_as_data",
                    )
                )

            # MCPRAG-020: Revocation sync & index freshness TTL
            staleness = rag_cfg.get("max_index_staleness_hours")
            if (
                rag_cfg.get("revocation_sync_enabled") is False
                or not isinstance(staleness, (int, float))
                or staleness <= 0
                or staleness > 168
            ):
                findings.append(
                    _make_finding(
                        "MCPRAG-020",
                        "RAG index disables document revocation sync or exceeds 168h freshness TTL.",
                        file_path,
                        "rag_pipeline.max_index_staleness_hours",
                    )
                )

        return findings

    def audit_file(self, path: str | Path) -> list[AuditFinding]:
        file_obj = Path(path)
        raw = file_obj.read_text(encoding="utf-8")
        data = json.loads(raw)
        return self.audit_config(data, file_path=str(file_obj))


def build_hardened_mcp_rag_config() -> dict[str, Any]:
    """Return a reference hardened enterprise MCP + RAG configuration."""
    return {
        "mcp_servers": [
            {
                "name": "enterprise-docs-mcp",
                "transport": "streamable_http",
                "url": "https://mcp.internal.example.com/v1",
                "tls_enabled": True,
                "bind_host": "127.0.0.1",
                "cors_allow_origins": ["https://console.internal.example.com"],
                "auth": {
                    "mode": "oauth2_mtls",
                    "mtls_required": True,
                },
                "manifest_sha256": "d" * 64,
                "pin_tool_definitions": True,
                "egress_policy": {
                    "block_private_ip_ranges": True,
                    "allow_metadata_endpoints": False,
                    "egress_allowlist": ["api.docs.internal.example.com"],
                },
                "delegation_policy": {
                    "allow_tool_to_tool_calls": True,
                    "max_delegation_depth": 2,
                    "prevent_privilege_escalation": True,
                },
                "audit_log_enabled": True,
                "timeout_seconds": 30,
                "tools": [
                    {
                        "name": "kb_read_article",
                        "description": "Read a verified internal knowledge base document by ID.",
                        "capabilities": ["read_only"],
                        "allow_shell_exec": False,
                        "scopes": ["kb:read"],
                        "least_privilege": True,
                        "side_effect": "read",
                        "require_human_approval": False,
                    },
                    {
                        "name": "ticket_update_status",
                        "description": "Update an approved incident ticket status with operator confirmation.",
                        "capabilities": ["api_write"],
                        "allow_shell_exec": False,
                        "scopes": ["tickets:write"],
                        "least_privilege": True,
                        "side_effect": "write",
                        "require_human_approval": True,
                    },
                    {
                        "name": "workspace_export_report",
                        "description": "Read verified markdown reports from the sandboxed export directory.",
                        "capabilities": ["filesystem"],
                        "filesystem_access": True,
                        "chroot_sandbox": True,
                        "allowed_paths": ["/srv/sandbox/reports"],
                        "allow_shell_exec": False,
                        "scopes": ["reports:read"],
                        "least_privilege": True,
                        "side_effect": "read",
                        "require_human_approval": False,
                    },
                ],
            }
        ],
        "rag_pipeline": {
            "sanitize_html_comments": True,
            "strip_hidden_directives": True,
            "enforce_tenant_filter": True,
            "required_metadata_filters": ["tenant_id", "classification"],
            "enforce_rbac_acl": True,
            "acl_mode": "rbac_abac",
            "sign_chunks": True,
            "verify_chunk_integrity": True,
            "require_source_provenance": True,
            "allowed_source_domains": ["docs.internal.example.com", "wiki.internal.example.com"],
            "max_chunk_tokens": 512,
            "max_top_k": 8,
            "frame_retrieved_context_as_data": True,
            "revocation_sync_enabled": True,
            "max_index_staleness_hours": 24,
            "sample_chunks": [
                "Quarterly governance checklist verified by Security Architecture.",
            ],
        },
    }
