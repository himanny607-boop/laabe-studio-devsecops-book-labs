#!/usr/bin/env python3
"""
Pillar II: Temporal Server, Namespace, Worker & Payload Codec Security Auditor
==============================================================================
Rules TMP-001..TMP-015 (Zero-Dependency Python 3.11+ stdlib).

Analyzes:
  - Temporal Server YAML/JSON configuration (global.tls, global.authorization,
    persistence/visibility TLS, namespace retention, Nexus endpoints, dynamicconfig)
  - Temporal Web UI YAML/JSON/env configs (OIDC auth, CORS, write actions)
  - Python Temporal SDK Workflow, Activity & Worker source files via AST
    (DataConverter/PayloadCodec encryption, determinism hygiene inside @workflow.defn,
    TaskQueue isolation, RetryPolicy amplification, TLS verification, secret literals)

Product & Ecosystem Alignment:
  - LS-127: Apache Airflow DAG & Temporal Workflow Orchestration Security Guard Pro
  - tool_277: AutoFactory Airflow DAG & Temporal Workflow Security Auditor
  - LS-115 ($799): 900th Empire 300-Seat Enterprise Complete DevSecOps Master Suite
"""

from __future__ import annotations

import argparse
import ast
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from airflow_dag_security_auditor import (
    SEVERITY_ORDER,
    Finding,
    RuleSpec,
    parse_simple_yaml_documents,
    walk_dict_paths,
)

# ---------------------------------------------------------------------------
# Pillar II Rule Catalog (TMP-001 .. TMP-015)
# ---------------------------------------------------------------------------

TEMPORAL_RULES: Dict[str, RuleSpec] = {
    "TMP-001": RuleSpec(
        rule_id="TMP-001",
        pillar="TEMPORAL_ORCHESTRATION",
        severity="CRITICAL",
        title="Plaintext Temporal Frontend gRPC Transport or Missing Client mTLS",
        description=(
            "Temporal server configuration disables TLS or mTLS (`requireClientAuth: false`) "
            "on global.tls.frontend.server, exposing Workflow start/signal/query RPCs to "
            "cleartext eavesdropping and unauthenticated client connections."
        ),
        remediation=(
            "Enable TLS 1.3 and `requireClientAuth: true` with pinned `clientCaFiles` under "
            "`global.tls.frontend.server` and rotate leaf certificates via SPIFFE/cert-manager."
        ),
        cwe="CWE-319",
        compliance={
            "SOC2": "CC6.1 / CC6.7",
            "ISO27001": "A.8.20 / A.8.24",
            "HIPAA": "§164.312(e)(1)",
            "GDPR": "Art. 32",
            "PCI-DSS": "Req 4.2",
            "NIST-800-53": "SC-8 / IA-3",
        },
        product="LS-127 / tool_277",
    ),
    "TMP-002": RuleSpec(
        rule_id="TMP-002",
        pillar="TEMPORAL_ORCHESTRATION",
        severity="CRITICAL",
        title="Plaintext Temporal Internode Service-to-Service Communication",
        description=(
            "Temporal `global.tls.internode` omits mTLS (`server.requireClientAuth` or "
            "`client.serverName`), leaving Frontend, History, Matching, and Worker cluster "
            "RPC traffic unencrypted inside the cluster network."
        ),
        remediation=(
            "Configure strict mutual TLS under `global.tls.internode.server` and "
            "`global.tls.internode.client` with dedicated internal PKI CA certificates."
        ),
        cwe="CWE-319",
        compliance={
            "SOC2": "CC6.6 / CC6.7",
            "ISO27001": "A.8.20",
            "HIPAA": "§164.312(e)(1)",
            "GDPR": "Art. 32",
            "PCI-DSS": "Req 4.2",
            "NIST-800-53": "SC-8",
        },
        product="LS-127 / tool_277",
    ),
    "TMP-003": RuleSpec(
        rule_id="TMP-003",
        pillar="TEMPORAL_ORCHESTRATION",
        severity="CRITICAL",
        title="Temporal Authorizer or JWT ClaimMapper Disabled (Noop Authorization)",
        description=(
            "Temporal `global.authorization` uses `noop` authorizer/claimMapper or omits "
            "authorization entirely, granting any network-reachable gRPC caller unrestricted "
            "admin operations across every Temporal namespace."
        ),
        remediation=(
            "Set `authorizer: default` (or custom OPA/Cedar authorizer) paired with "
            "`claimMapper: default` backed by OIDC/JWKS JWT verification."
        ),
        cwe="CWE-862",
        compliance={
            "SOC2": "CC6.1 / CC6.2",
            "ISO27001": "A.8.2 / A.8.3",
            "HIPAA": "§164.312(a)(1)",
            "GDPR": "Art. 32",
            "PCI-DSS": "Req 7.2",
            "NIST-800-53": "AC-3",
        },
        product="LS-127 / tool_277",
    ),
    "TMP-004": RuleSpec(
        rule_id="TMP-004",
        pillar="TEMPORAL_ORCHESTRATION",
        severity="CRITICAL",
        title="Missing Client-Side Encrypted Payload Codec / DataConverter in Temporal SDK",
        description=(
            "Temporal Client/Worker connects without a custom encrypted `DataConverter` / "
            "`PayloadCodec` (AES-256-GCM envelope encryption), persisting raw PII, tokens, "
            "or financial payloads in plaintext inside Temporal Event History storage."
        ),
        remediation=(
            "Configure `Client.connect(..., data_converter=dataclasses.replace(default(), "
            "payload_codec=KmsAesGcmCodec(...)))` across all Clients and Workers."
        ),
        cwe="CWE-312",
        compliance={
            "SOC2": "CC6.7",
            "ISO27001": "A.8.24",
            "HIPAA": "§164.312(a)(2)(iv)",
            "GDPR": "Art. 25 / Art. 32",
            "PCI-DSS": "Req 3.5",
            "NIST-800-53": "SC-28",
        },
        product="LS-127 / tool_277",
    ),
    "TMP-005": RuleSpec(
        rule_id="TMP-005",
        pillar="TEMPORAL_ORCHESTRATION",
        severity="HIGH",
        title="Non-Deterministic Operations Inside Temporal @workflow.defn",
        description=(
            "Workflow code directly invokes non-deterministic primitives (random.*, "
            "time.time, datetime.now, uuid.uuid4, open(), requests/urllib, subprocess) "
            "instead of Temporal workflow-safe APIs or isolated Activities."
        ),
        remediation=(
            "Use `workflow.now()`, `workflow.random()`, `workflow.uuid4()` for deterministic "
            "values and move all filesystem, network, and subprocess I/O into `@activity.defn`."
        ),
        cwe="CWE-362",
        compliance={
            "SOC2": "CC7.1 / CC8.1",
            "ISO27001": "A.8.28",
            "HIPAA": "§164.312(c)(1)",
            "GDPR": "Art. 32(1)(b)",
            "PCI-DSS": "Req 6.2",
            "NIST-800-53": "SI-7",
        },
        product="LS-127 / tool_277",
    ),
    "TMP-006": RuleSpec(
        rule_id="TMP-006",
        pillar="TEMPORAL_ORCHESTRATION",
        severity="HIGH",
        title="Wildcard Namespace RBAC Grants or Over-Privileged ClaimMapper Roles",
        description=(
            "Temporal authorization or JWT permission mapping grants wildcard namespace "
            "access (`*`), wildcard permissions (`[\"*\"]`), or `system:admin` to broad "
            "application groups, breaking multi-tenant isolation."
        ),
        remediation=(
            "Bind each microservice principal strictly to its dedicated namespace with "
            "least-privilege `read`/`write` claims and reserve `system:admin` for break-glass ops."
        ),
        cwe="CWE-732",
        compliance={
            "SOC2": "CC6.1 / CC6.3",
            "ISO27001": "A.8.2 / A.8.3",
            "HIPAA": "§164.312(a)(1)",
            "GDPR": "Art. 25",
            "PCI-DSS": "Req 7.2",
            "NIST-800-53": "AC-6",
        },
        product="LS-127 / tool_277",
    ),
    "TMP-007": RuleSpec(
        rule_id="TMP-007",
        pillar="TEMPORAL_ORCHESTRATION",
        severity="CRITICAL",
        title="Unauthenticated Temporal Web UI or Wildcard CORS Origin",
        description=(
            "Temporal Web UI disables OIDC/SSO authentication (`auth.enabled: false`), "
            "allows wildcard CORS (`allowOrigins: [\"*\"]`), or exposes mutating workflow "
            "termination/signal actions without authentication."
        ),
        remediation=(
            "Enable OIDC authentication (`auth.enabled: true`), restrict `cors.allowOrigins` "
            "to explicit HTTPS admin origins, and enforce RBAC or `disableWriteActions: true`."
        ),
        cwe="CWE-306",
        compliance={
            "SOC2": "CC6.1 / CC6.6",
            "ISO27001": "A.8.2",
            "HIPAA": "§164.312(d)",
            "GDPR": "Art. 32",
            "PCI-DSS": "Req 8.2",
            "NIST-800-53": "IA-2 / AC-3",
        },
        product="LS-127 / tool_277",
    ),
    "TMP-008": RuleSpec(
        rule_id="TMP-008",
        pillar="TEMPORAL_ORCHESTRATION",
        severity="HIGH",
        title="Plaintext Persistence or Visibility Datastore Connection",
        description=(
            "Temporal persistence (PostgreSQL/MySQL/Cassandra) or visibility (OpenSearch/"
            "Elasticsearch) datastore disables TLS (`tls.enabled: false`) or disables host "
            "certificate verification (`enableHostVerification: false`)."
        ),
        remediation=(
            "Enable `tls.enabled: true` and `enableHostVerification: true` with pinned CA "
            "bundles on every Temporal SQL, Cassandra, and Visibility datastore."
        ),
        cwe="CWE-319",
        compliance={
            "SOC2": "CC6.7",
            "ISO27001": "A.8.20 / A.8.24",
            "HIPAA": "§164.312(e)(1)",
            "GDPR": "Art. 32",
            "PCI-DSS": "Req 4.2",
            "NIST-800-53": "SC-8",
        },
        product="LS-127 / tool_277",
    ),
    "TMP-009": RuleSpec(
        rule_id="TMP-009",
        pillar="TEMPORAL_ORCHESTRATION",
        severity="MEDIUM",
        title="Excessive Workflow Event History Retention Without Erasure Governance",
        description=(
            "Namespace retention exceeds 90 days (2160h) without encrypted archival or "
            "crypto-shredding controls, inflating GDPR/CCPA data-minimization liability."
        ),
        remediation=(
            "Cap active Temporal namespace history retention to <= 30–90 days and pair "
            "archival buckets with per-tenant KMS keys to support cryptographic erasure."
        ),
        cwe="CWE-212",
        compliance={
            "SOC2": "C1.2",
            "ISO27001": "A.8.10",
            "HIPAA": "§164.310(d)(2)",
            "GDPR": "Art. 5(1)(e) / Art. 17",
            "PCI-DSS": "Req 3.2",
            "NIST-800-53": "SI-12",
        },
        product="LS-127 / tool_277",
    ),
    "TMP-010": RuleSpec(
        rule_id="TMP-010",
        pillar="TEMPORAL_ORCHESTRATION",
        severity="HIGH",
        title="Hardcoded Credentials, JWT Keys, or Datastore Passwords in Temporal Artifacts",
        description=(
            "Temporal YAML configuration or Python Worker source embeds static plaintext "
            "passwords, API keys, JWT signing secrets, or inline private keys."
        ),
        remediation=(
            "Inject Temporal datastore passwords, mTLS keys, and OIDC client secrets via "
            "Kubernetes CSI SecretProviderClass or KMS-backed environment variables."
        ),
        cwe="CWE-798",
        compliance={
            "SOC2": "CC6.1",
            "ISO27001": "A.8.24",
            "HIPAA": "§164.312(d)",
            "GDPR": "Art. 32",
            "PCI-DSS": "Req 3.5 / Req 8.2",
            "NIST-800-53": "IA-5 / SC-12",
        },
        product="LS-127 / tool_277",
    ),
    "TMP-011": RuleSpec(
        rule_id="TMP-011",
        pillar="TEMPORAL_ORCHESTRATION",
        severity="HIGH",
        title="Missing Worker Task-Queue Isolation or Unbounded Concurrency Limits",
        description=(
            "Temporal Worker subscribes to a shared generic `default` task queue or sets "
            "unbounded/excessive `max_concurrent_activities` (> 5000), allowing untrusted "
            "workflows to starve or hijack sensitive privileged workers."
        ),
        remediation=(
            "Isolate sensitive lakehouse/credential activities onto dedicated tenant-scoped "
            "task queues and enforce explicit concurrency and rate-limit caps."
        ),
        cwe="CWE-400",
        compliance={
            "SOC2": "CC6.6 / A1.2",
            "ISO27001": "A.8.6 / A.8.22",
            "HIPAA": "§164.312(a)(1)",
            "GDPR": "Art. 32",
            "PCI-DSS": "Req 1.3",
            "NIST-800-53": "SC-5 / AC-4",
        },
        product="LS-127 / tool_277",
    ),
    "TMP-012": RuleSpec(
        rule_id="TMP-012",
        pillar="TEMPORAL_ORCHESTRATION",
        severity="MEDIUM",
        title="Unsafe Activity RetryPolicy Causing Credential Flooding or Retry Storm",
        description=(
            "Temporal `RetryPolicy` sets `maximum_attempts=0` (infinite retries) without "
            "`non_retryable_error_types`, or configures `backoff_coefficient <= 1.0`, "
            "amplifying transient auth/API failures into downstream DoS storms."
        ),
        remediation=(
            "Cap `maximum_attempts`, specify `non_retryable_error_types` for 4xx/AuthError "
            "classes, and enforce exponential backoff (`backoff_coefficient >= 2.0`)."
        ),
        cwe="CWE-835",
        compliance={
            "SOC2": "A1.2 / CC7.1",
            "ISO27001": "A.8.6",
            "HIPAA": "§164.308(a)(7)",
            "GDPR": "Art. 32(1)(b)",
            "PCI-DSS": "Req 6.2",
            "NIST-800-53": "SC-5",
        },
        product="LS-127 / tool_277",
    ),
    "TMP-013": RuleSpec(
        rule_id="TMP-013",
        pillar="TEMPORAL_ORCHESTRATION",
        severity="HIGH",
        title="Temporal TLS Certificate Verification Bypass or Legacy TLS Protocol",
        description=(
            "Temporal client/server configuration sets `insecureSkipVerify: true`, "
            "`disableHostVerification: true`, `tls=False`, or permits deprecated TLS 1.0/1.1."
        ),
        remediation=(
            "Remove all TLS verification bypass flags, enforce minimum TLS 1.2/1.3, and "
            "verify server_root_ca_cert and domain SANs in TLSConfig."
        ),
        cwe="CWE-295",
        compliance={
            "SOC2": "CC6.7",
            "ISO27001": "A.8.20",
            "HIPAA": "§164.312(e)(1)",
            "GDPR": "Art. 32",
            "PCI-DSS": "Req 4.2",
            "NIST-800-53": "SC-8 / IA-3",
        },
        product="LS-127 / tool_277",
    ),
    "TMP-014": RuleSpec(
        rule_id="TMP-014",
        pillar="TEMPORAL_ORCHESTRATION",
        severity="HIGH",
        title="Over-Permissive Cross-Namespace Temporal Nexus Endpoint",
        description=(
            "Temporal Nexus endpoint allows wildcard caller namespaces (`[\"*\"]`) or "
            "disables authentication/TLS validation for cross-namespace RPC execution."
        ),
        remediation=(
            "Restrict Nexus `allowedCallerNamespaces` to an explicit allowlist of verified "
            "producer namespaces and enforce mTLS/JWT claim verification on Nexus handlers."
        ),
        cwe="CWE-863",
        compliance={
            "SOC2": "CC6.1 / CC6.6",
            "ISO27001": "A.8.3 / A.8.22",
            "HIPAA": "§164.312(a)(1)",
            "GDPR": "Art. 25",
            "PCI-DSS": "Req 7.2",
            "NIST-800-53": "AC-3 / AC-4",
        },
        product="LS-127 / tool_277",
    ),
    "TMP-015": RuleSpec(
        rule_id="TMP-015",
        pillar="TEMPORAL_ORCHESTRATION",
        severity="MEDIUM",
        title="Sensitive PII Exposed in Unencrypted Search Attributes or Debug Logging",
        description=(
            "Temporal workflow registers PII or secret fields (`ssn`, `email`, `password`, "
            "`token`, `credit_card`) as plaintext Visibility Search Attributes, or server "
            "runs with `log.level: debug` leaking payloads to centralized logs."
        ),
        remediation=(
            "Store only opaque hashed/surrogate IDs in Temporal Search Attributes and set "
            "production Temporal server log level to `info` or `warn` with structured audit logs."
        ),
        cwe="CWE-532",
        compliance={
            "SOC2": "CC7.2 / C1.1",
            "ISO27001": "A.8.15",
            "HIPAA": "§164.312(b)",
            "GDPR": "Art. 25 / Art. 32",
            "PCI-DSS": "Req 10.2",
            "NIST-800-53": "AU-2 / AU-9",
        },
        product="LS-127 / tool_277",
    ),
}

_NON_DET_CALLS = {
    "random.random",
    "random.randint",
    "random.choice",
    "random.randrange",
    "random.uniform",
    "time.time",
    "time.sleep",
    "datetime.now",
    "datetime.utcnow",
    "datetime.datetime.now",
    "datetime.datetime.utcnow",
    "uuid.uuid4",
    "open",
    "os.urandom",
    "os.system",
    "subprocess.run",
    "subprocess.Popen",
    "requests.get",
    "requests.post",
    "urllib.request.urlopen",
}

_PII_SEARCH_ATTR_KEYS = (
    "ssn",
    "social_security",
    "credit_card",
    "card_number",
    "password",
    "secret",
    "token",
    "api_key",
    "email",
    "phone",
    "dob",
    "patient_name",
)

_TEMPORAL_SECRET_KEYS = (
    "password",
    "passwd",
    "jwtkey",
    "jwt_key",
    "clientsecret",
    "client_secret",
    "apikey",
    "api_key",
    "privatekey",
    "signingkey",
    "passphrase",
)


def _make_finding(
    rule_id: str,
    file_path: str,
    line: int,
    message: str,
    evidence: str = "",
) -> Finding:
    spec = TEMPORAL_RULES[rule_id]
    return Finding(
        rule_id=spec.rule_id,
        pillar=spec.pillar,
        severity=spec.severity,
        title=spec.title,
        message=message,
        file_path=file_path,
        line=line,
        evidence=evidence[:240],
        remediation=spec.remediation,
        cwe=spec.cwe,
        compliance=dict(spec.compliance),
        product=spec.product,
    )


def _find_line(text: str, needle: str) -> int:
    low = needle.lower()
    for idx, line in enumerate(text.splitlines(), start=1):
        if low in line.lower():
            return idx
    return 1


def _get_call_name(node: ast.Call) -> str:
    if isinstance(node.func, ast.Name):
        return node.func.id
    if isinstance(node.func, ast.Attribute):
        parts: List[str] = [node.func.attr]
        cur = node.func.value
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
        return ".".join(reversed(parts))
    return ""


def _kw_map(call: ast.Call) -> Dict[str, ast.AST]:
    return {kw.arg: kw.value for kw in call.keywords if kw.arg is not None}


def _const_str(node: Optional[ast.AST]) -> Optional[str]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _const_bool(node: Optional[ast.AST]) -> Optional[bool]:
    if isinstance(node, ast.Constant) and isinstance(node.value, bool):
        return node.value
    return None


def _const_num(node: Optional[ast.AST]) -> Optional[float]:
    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)) and not isinstance(node.value, bool):
        return float(node.value)
    return None


def _parse_retention_hours(val: Any) -> Optional[float]:
    """Parse Go/Temporal duration strings like '120d', '4320h', '90d' into hours."""
    if isinstance(val, (int, float)):
        # Treat large integer seconds or days? Only parse explicit duration strings cleanly
        return None
    if not isinstance(val, str):
        return None
    s = val.strip().lower()
    m = re.fullmatch(r"(\d+(?:\.\d+)?)\s*d(?:ays?)?", s)
    if m:
        return float(m.group(1)) * 24.0
    m = re.fullmatch(r"(\d+(?:\.\d+)?)\s*h(?:ours?)?", s)
    if m:
        return float(m.group(1))
    return None


def _looks_like_temporal_yaml(text: str, file_path: str) -> bool:
    low = file_path.lower()
    if "temporal" in low and low.endswith((".yaml", ".yml", ".json")):
        return True
    markers = (
        "internode",
        "claimMapper",
        "authorizer",
        "temporalAddress",
        "allowedCallerNamespaces",
        "defaultStore",
        "visibilityStore",
        "disableWriteActions",
        "namespaceDefaults",
        "nexusEndpoints",
    )
    return any(m in text for m in markers)


def _looks_like_temporal_python(source: str, file_path: str) -> bool:
    low = file_path.lower()
    if "temporal" in low and low.endswith(".py"):
        return True
    markers = (
        "temporalio",
        "@workflow.defn",
        "@activity.defn",
        "PayloadCodec",
        "DataConverter",
        "RetryPolicy",
        "Client.connect",
        "Worker(",
    )
    return any(m in source for m in markers)


# ---------------------------------------------------------------------------
# Temporal YAML / JSON Configuration Auditor
# ---------------------------------------------------------------------------


def audit_temporal_config(text: str, file_path: str = "temporal.yaml") -> List[Finding]:
    """Audit Temporal Server, DynamicConfig, Nexus, and Web UI YAML/JSON configs."""
    findings: List[Finding] = []
    if not _looks_like_temporal_yaml(text, file_path):
        return findings

    docs = parse_simple_yaml_documents(text)
    for doc in docs:
        if not isinstance(doc, dict):
            continue

        # --- Global TLS (TMP-001 frontend, TMP-002 internode) ---
        glob = doc.get("global")
        if isinstance(glob, dict):
            tls = glob.get("tls")
            if tls is None:
                # Server config declaring global/services/persistence without tls block
                if any(k in doc for k in ("services", "persistence", "clusterMetadata")):
                    findings.append(
                        _make_finding(
                            "TMP-001",
                            file_path,
                            _find_line(text, "global"),
                            "Temporal server `global` configuration omits `tls` section; frontend gRPC runs in plaintext.",
                            evidence="global: missing tls.frontend",
                        )
                    )
                    findings.append(
                        _make_finding(
                            "TMP-002",
                            file_path,
                            _find_line(text, "global"),
                            "Temporal server `global` configuration omits `tls.internode`; cluster internode RPCs run unencrypted.",
                            evidence="global: missing tls.internode",
                        )
                    )
            elif isinstance(tls, dict):
                # Frontend TLS
                frontend = tls.get("frontend")
                if not isinstance(frontend, dict) or not frontend:
                    findings.append(
                        _make_finding(
                            "TMP-001",
                            file_path,
                            _find_line(text, "tls"),
                            "Temporal `global.tls` omits `frontend` TLS configuration.",
                            evidence="global.tls.frontend missing",
                        )
                    )
                else:
                    f_srv = frontend.get("server")
                    if not isinstance(f_srv, dict) or f_srv.get("enabled") is False:
                        findings.append(
                            _make_finding(
                                "TMP-001",
                                file_path,
                                _find_line(text, "frontend"),
                                "Temporal `global.tls.frontend.server` is disabled or missing.",
                                evidence=str(frontend)[:160],
                            )
                        )
                    elif f_srv.get("requireClientAuth") is False or (
                        not f_srv.get("certFile") and not f_srv.get("certData")
                    ):
                        findings.append(
                            _make_finding(
                                "TMP-001",
                                file_path,
                                _find_line(text, "frontend"),
                                "Temporal frontend TLS disables mTLS (`requireClientAuth: false`) or omits server certificate.",
                                evidence=str(f_srv)[:160],
                            )
                        )

                # Internode mTLS
                internode = tls.get("internode")
                if not isinstance(internode, dict) or not internode:
                    findings.append(
                        _make_finding(
                            "TMP-002",
                            file_path,
                            _find_line(text, "tls"),
                            "Temporal `global.tls` omits `internode` mTLS configuration.",
                            evidence="global.tls.internode missing",
                        )
                    )
                else:
                    i_srv = internode.get("server")
                    if not isinstance(i_srv, dict) or i_srv.get("enabled") is False or i_srv.get("requireClientAuth") is False:
                        findings.append(
                            _make_finding(
                                "TMP-002",
                                file_path,
                                _find_line(text, "internode"),
                                "Temporal `global.tls.internode.server` disables TLS or mTLS client authentication.",
                                evidence=str(internode)[:160],
                            )
                        )

            # --- Global Authorization (TMP-003, TMP-006) ---
            authz = glob.get("authorization")
            if authz is None:
                if any(k in doc for k in ("services", "persistence", "clusterMetadata")):
                    findings.append(
                        _make_finding(
                            "TMP-003",
                            file_path,
                            _find_line(text, "global"),
                            "Temporal server omits `global.authorization`, defaulting to noop allow-all authorization.",
                            evidence="global.authorization missing",
                        )
                    )
            elif isinstance(authz, dict):
                authorizer = str(authz.get("authorizer", "")).strip().lower()
                claim_mapper = str(authz.get("claimMapper", "")).strip().lower()
                if authorizer in ("", "noop", "none", "disabled") or claim_mapper in ("", "noop", "none", "disabled"):
                    findings.append(
                        _make_finding(
                            "TMP-003",
                            file_path,
                            _find_line(text, "authorization"),
                            f"Temporal authorization uses insecure noop/empty configuration (authorizer={authorizer!r}, claimMapper={claim_mapper!r}).",
                            evidence=str(authz)[:180],
                        )
                    )

        # --- Persistence & Visibility Datastore TLS (TMP-008) ---
        persistence = doc.get("persistence")
        if isinstance(persistence, dict):
            datastores = persistence.get("datastores")
            if isinstance(datastores, dict):
                for ds_name, ds_cfg in datastores.items():
                    if not isinstance(ds_cfg, dict):
                        continue
                    for sub_key in ("sql", "cassandra", "elasticsearch", "opensearch"):
                        sub = ds_cfg.get(sub_key)
                        if isinstance(sub, dict):
                            ds_tls = sub.get("tls")
                            if not isinstance(ds_tls, dict) or ds_tls.get("enabled") is not True:
                                findings.append(
                                    _make_finding(
                                        "TMP-008",
                                        file_path,
                                        _find_line(text, ds_name),
                                        f"Temporal datastore `{ds_name}.{sub_key}` disables or omits TLS encryption.",
                                        evidence=f"{ds_name}.{sub_key}.tls={ds_tls!r}",
                                    )
                                )
                            elif ds_tls.get("enableHostVerification") is False:
                                findings.append(
                                    _make_finding(
                                        "TMP-008",
                                        file_path,
                                        _find_line(text, "enableHostVerification"),
                                        f"Temporal datastore `{ds_name}.{sub_key}` disables TLS hostname verification (`enableHostVerification: false`).",
                                        evidence=str(ds_tls)[:160],
                                    )
                                )

        # --- Temporal Web UI Auth & CORS (TMP-007) ---
        if any(k in doc for k in ("temporalAddress", "cors", "disableWriteActions", "ui")):
            ui_root = doc.get("ui") if isinstance(doc.get("ui"), dict) else doc
            if isinstance(ui_root, dict):
                auth_cfg = ui_root.get("auth")
                if isinstance(auth_cfg, dict) and auth_cfg.get("enabled") is False:
                    findings.append(
                        _make_finding(
                            "TMP-007",
                            file_path,
                            _find_line(text, "auth"),
                            "Temporal Web UI explicitly disables authentication (`auth.enabled: false`).",
                            evidence=str(auth_cfg)[:160],
                        )
                    )
                elif "temporalAddress" in ui_root and not auth_cfg:
                    findings.append(
                        _make_finding(
                            "TMP-007",
                            file_path,
                            _find_line(text, "temporalAddress"),
                            "Temporal Web UI configuration omits `auth` OIDC/SSO block, exposing UI unauthenticated.",
                            evidence="temporalAddress configured without auth block",
                        )
                    )
                cors_cfg = ui_root.get("cors")
                if isinstance(cors_cfg, dict):
                    origins = cors_cfg.get("allowOrigins", [])
                    if origins == "*" or (isinstance(origins, list) and "*" in origins):
                        findings.append(
                            _make_finding(
                                "TMP-007",
                                file_path,
                                _find_line(text, "allowOrigins"),
                                "Temporal Web UI sets wildcard CORS `allowOrigins: [\"*\"]`, enabling cross-origin session hijacking.",
                                evidence=str(cors_cfg)[:160],
                            )
                        )

        # --- Generic recursive tree checks for TMP-006, TMP-009, TMP-010, TMP-013, TMP-014, TMP-015 ---
        for path, val in walk_dict_paths(doc):
            low_path = path.lower()
            leaf = path.split(".")[-1].lower()

            # TMP-006: Wildcard namespace permissions / over-privileged RBAC
            if leaf in ("permissions", "namespaces", "roles") and (
                val == "*"
                or (isinstance(val, list) and any(str(x).strip() in ("*", "namespace:*", "*:admin", "system:admin") for x in val))
            ):
                if "admin" not in low_path or "*" in str(val):
                    findings.append(
                        _make_finding(
                            "TMP-006",
                            file_path,
                            _find_line(text, path.split(".")[-1]),
                            f"Over-permissive wildcard Temporal RBAC grant at `{path}` = `{val}`.",
                            evidence=f"{path}: {val}",
                        )
                    )

            # TMP-009: Retention > 90 days (2160h)
            if "retention" in leaf and isinstance(val, str):
                hours = _parse_retention_hours(val)
                if hours is not None and hours > 2160.0:
                    findings.append(
                        _make_finding(
                            "TMP-009",
                            file_path,
                            _find_line(text, val),
                            f"Temporal workflow history retention `{val}` ({int(hours // 24)}d) exceeds 90-day governance threshold.",
                            evidence=f"{path}: {val}",
                        )
                    )

            # TMP-010: Hardcoded secrets in Temporal config
            if leaf in _TEMPORAL_SECRET_KEYS and isinstance(val, str):
                cleaned = val.strip()
                if cleaned and not cleaned.startswith(("$", "{{", "file:", "/etc/", "/var/", "/run/")):
                    findings.append(
                        _make_finding(
                            "TMP-010",
                            file_path,
                            _find_line(text, path.split(".")[-1]),
                            f"Hardcoded secret literal detected at Temporal config path `{path}`.",
                            evidence=f"{path}: <redacted:{len(cleaned)} chars>",
                        )
                    )

            # TMP-013: TLS verification bypass or legacy TLS version
            if leaf in ("insecureskipverify", "disablehostverification") and val is True:
                findings.append(
                    _make_finding(
                        "TMP-013",
                        file_path,
                        _find_line(text, path.split(".")[-1]),
                        f"Temporal TLS certificate verification bypassed (`{path}: true`).",
                        evidence=f"{path}: true",
                    )
                )
            if leaf in ("mintlsversion", "tlsversion") and isinstance(val, str) and val.lower() in ("1.0", "1.1", "tls1.0", "tls1.1"):
                findings.append(
                    _make_finding(
                        "TMP-013",
                        file_path,
                        _find_line(text, val),
                        f"Temporal allows deprecated TLS version `{val}` at `{path}`; enforce TLS 1.2 or 1.3.",
                        evidence=f"{path}: {val}",
                    )
                )

            # TMP-014: Wildcard Nexus allowedCallerNamespaces
            if leaf == "allowedcallernamespaces":
                if val == "*" or (isinstance(val, list) and "*" in val):
                    findings.append(
                        _make_finding(
                            "TMP-014",
                            file_path,
                            _find_line(text, "allowedCallerNamespaces"),
                            "Temporal Nexus endpoint allows wildcard `allowedCallerNamespaces: [\"*\"]`.",
                            evidence=f"{path}: {val}",
                        )
                    )

            # TMP-015: Debug logging or PII in customSearchAttributes
            if low_path in ("log.level", "logging.level") and isinstance(val, str) and val.lower() in ("debug", "trace"):
                findings.append(
                    _make_finding(
                        "TMP-015",
                        file_path,
                        _find_line(text, val),
                        f"Temporal server runs with `{path}: {val}`, risking workflow payload leakage into logs.",
                        evidence=f"{path}: {val}",
                    )
                )
            if "searchattributes" in low_path and isinstance(val, dict):
                for attr_name in val.keys():
                    if any(pii in str(attr_name).lower() for pii in _PII_SEARCH_ATTR_KEYS):
                        findings.append(
                            _make_finding(
                                "TMP-015",
                                file_path,
                                _find_line(text, str(attr_name)),
                                f"Sensitive PII attribute `{attr_name}` registered in unencrypted Temporal Visibility Search Attributes.",
                                evidence=f"{path}.{attr_name}",
                            )
                        )

    return findings


# ---------------------------------------------------------------------------
# Python Temporal SDK AST Auditor
# ---------------------------------------------------------------------------


def _has_workflow_decorator(node: ast.AST) -> bool:
    decs = getattr(node, "decorator_list", [])
    for dec in decs:
        src = ast.unparse(dec)
        if "workflow.defn" in src or "workflow.run" in src:
            return True
    return False


def audit_temporal_python(source: str, file_path: str = "<memory>.py") -> List[Finding]:
    """Audit Python Temporal SDK Workflows, Activities, Clients, and Workers via AST."""
    findings: List[Finding] = []
    if not _looks_like_temporal_python(source, file_path):
        return findings

    try:
        tree = ast.parse(source, filename=file_path)
    except SyntaxError:
        return findings

    lines = source.splitlines()

    def _line_text(lineno: int) -> str:
        return lines[lineno - 1].strip() if 1 <= lineno <= len(lines) else ""

    # Check non-deterministic calls inside @workflow.defn classes / functions (TMP-005)
    for node in ast.walk(tree):
        if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and _has_workflow_decorator(node):
            for sub in ast.walk(node):
                if isinstance(sub, ast.Call):
                    cname = _get_call_name(sub)
                    if cname in _NON_DET_CALLS:
                        lineno = getattr(sub, "lineno", 1)
                        findings.append(
                            _make_finding(
                                "TMP-005",
                                file_path,
                                lineno,
                                f"Non-deterministic call `{cname}()` invoked inside Temporal @workflow.defn; move to Activity or use workflow.* deterministic API.",
                                evidence=_line_text(lineno),
                            )
                        )

    # Walk all calls for TMP-004, TMP-010, TMP-011, TMP-012, TMP-013, TMP-015
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        cname = _get_call_name(node)
        short = cname.split(".")[-1]
        kws = _kw_map(node)
        lineno = getattr(node, "lineno", 1)

        # TMP-004 & TMP-013: Client.connect missing data_converter or tls=False
        if cname.endswith("Client.connect") or short == "connect" and "Client" in cname:
            if "data_converter" not in kws:
                findings.append(
                    _make_finding(
                        "TMP-004",
                        file_path,
                        lineno,
                        "Temporal `Client.connect()` omits encrypted `data_converter` (PayloadCodec), storing workflow payloads in plaintext.",
                        evidence=_line_text(lineno),
                    )
                )
            tls_node = kws.get("tls")
            if _const_bool(tls_node) is False:
                findings.append(
                    _make_finding(
                        "TMP-013",
                        file_path,
                        lineno,
                        "Temporal `Client.connect(..., tls=False)` explicitly disables gRPC transport encryption.",
                        evidence=_line_text(lineno),
                    )
                )
            api_key = _const_str(kws.get("api_key"))
            if api_key and len(api_key) >= 8 and not api_key.startswith("$"):
                findings.append(
                    _make_finding(
                        "TMP-010",
                        file_path,
                        lineno,
                        "Temporal `Client.connect()` embeds a hardcoded plaintext `api_key` literal.",
                        evidence=_line_text(lineno),
                    )
                )

        # TMP-011: Worker task_queue isolation & concurrency bounds
        if short == "Worker":
            tq = _const_str(kws.get("task_queue"))
            if tq and tq.lower() in ("default", "shared", "global", "all"):
                findings.append(
                    _make_finding(
                        "TMP-011",
                        file_path,
                        lineno,
                        f"Temporal Worker binds to generic shared task queue `{tq}`, violating tenant/activity isolation.",
                        evidence=_line_text(lineno),
                    )
                )
            max_act = _const_num(kws.get("max_concurrent_activities"))
            max_wf = _const_num(kws.get("max_concurrent_workflow_tasks"))
            if (max_act is not None and max_act > 5000) or (max_wf is not None and max_wf > 5000):
                findings.append(
                    _make_finding(
                        "TMP-011",
                        file_path,
                        lineno,
                        "Temporal Worker configures excessive concurrency (> 5000), risking memory exhaustion and downstream flooding.",
                        evidence=_line_text(lineno),
                    )
                )

        # TMP-012: RetryPolicy amplification
        if short == "RetryPolicy":
            max_att = _const_num(kws.get("maximum_attempts"))
            backoff = _const_num(kws.get("backoff_coefficient"))
            has_non_retry = "non_retryable_error_types" in kws
            if max_att == 0 and not has_non_retry:
                findings.append(
                    _make_finding(
                        "TMP-012",
                        file_path,
                        lineno,
                        "Temporal `RetryPolicy(maximum_attempts=0)` allows infinite retries without `non_retryable_error_types`.",
                        evidence=_line_text(lineno),
                    )
                )
            if backoff is not None and backoff <= 1.0:
                findings.append(
                    _make_finding(
                        "TMP-012",
                        file_path,
                        lineno,
                        f"Temporal `RetryPolicy(backoff_coefficient={backoff})` lacks exponential backoff, amplifying downstream retry storms.",
                        evidence=_line_text(lineno),
                    )
                )

        # TMP-015: upsert_search_attributes with PII keys
        if short in ("upsert_search_attributes", "TypedSearchAttributes"):
            call_src = ast.unparse(node).lower()
            for pii in _PII_SEARCH_ATTR_KEYS:
                if f"'{pii}'" in call_src or f'"{pii}"' in call_src:
                    findings.append(
                        _make_finding(
                            "TMP-015",
                            file_path,
                            lineno,
                            f"Sensitive PII key `{pii}` written to unencrypted Temporal Search Attributes.",
                            evidence=_line_text(lineno),
                        )
                    )
                    break

    return findings


def audit_temporal_file(file_path: Path) -> List[Finding]:
    try:
        text = file_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    ext = file_path.suffix.lower()
    if ext == ".py":
        return audit_temporal_python(text, str(file_path))
    if ext in (".yaml", ".yml", ".json"):
        return audit_temporal_config(text, str(file_path))
    return []


def audit_temporal_target(target: Path) -> List[Finding]:
    findings: List[Finding] = []
    if target.is_file():
        return audit_temporal_file(target)
    if not target.is_dir():
        return findings
    for root, dirs, files in os.walk(target):
        dirs[:] = sorted(d for d in dirs if d not in (".git", "__pycache__", ".venv", "node_modules"))
        for fname in sorted(files):
            fpath = Path(root) / fname
            if fpath.suffix.lower() in (".py", ".yaml", ".yml", ".json"):
                findings.extend(audit_temporal_file(fpath))
    return findings


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Pillar II: Temporal Server, Namespace, Worker & Payload Codec Security Auditor (TMP-001..TMP-015 | LS-127 / tool_277)"
    )
    parser.add_argument("--target", required=True, help="Target file or directory to audit")
    parser.add_argument("--json", dest="json_out", help="Optional path to write JSON report")
    parser.add_argument(
        "--fail-on",
        default="HIGH",
        choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
        help="Minimum severity threshold causing fail-closed exit code 2 (default: HIGH)",
    )
    args = parser.parse_args(argv)

    target = Path(args.target)
    if not target.exists():
        sys.stderr.write(f"[ERROR] Target path does not exist: {target}\n")
        return 2

    findings = audit_temporal_target(target)
    threshold = SEVERITY_ORDER[args.fail_on]
    blocked = any(SEVERITY_ORDER.get(f.severity, 0) >= threshold for f in findings)

    report = {
        "auditor": "temporal_workflow_security_auditor",
        "product_alignment": "LS-127 / tool_277 / LS-115 ($799)",
        "target": str(target),
        "total_findings": len(findings),
        "fail_on": args.fail_on,
        "gate_decision": "BLOCKED" if blocked else "PASSED",
        "findings": [f.to_dict() for f in findings],
    }

    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2), encoding="utf-8")
    else:
        print(json.dumps(report, indent=2))

    return 2 if blocked else 0


if __name__ == "__main__":
    raise SystemExit(main())
