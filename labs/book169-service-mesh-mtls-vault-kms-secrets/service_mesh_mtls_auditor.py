#!/usr/bin/env python3
"""Service Mesh mTLS, SPIFFE/SPIRE, and Certificate Lifecycle Static Auditor.

Zero-dependency Python 3.11+ deterministic security auditor implementing
20 rules (SMMTLS-001 through SMMTLS-020) across Istio, Envoy, SPIFFE/SPIRE,
Linkerd, Cilium, and Cert-Manager manifests.

Part of Book169_EN: Service Mesh mTLS & Vault/KMS Secrets Architecture.
Ecosystem alignment: LS-91 (ServiceMeshMTLSGuard Pro) & tool_181.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from pathlib import Path
import re
from typing import Iterable, Sequence

SEVERITY_ORDER: dict[str, int] = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
}

SEVERITY_TO_SARIF_LEVEL: dict[str, str] = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
}

SEVERITY_TO_SCORE: dict[str, str] = {
    "CRITICAL": "9.5",
    "HIGH": "7.8",
    "MEDIUM": "5.3",
    "LOW": "3.1",
}


@dataclass(frozen=True)
class AuditRule:
    """Metadata descriptor for a deterministic static audit rule."""

    rule_id: str
    title: str
    severity: str
    category: str
    description: str
    remediation: str
    references: tuple[str, ...] = ()


@dataclass(frozen=True)
class AuditFinding:
    """Single deterministic finding emitted by an auditor."""

    rule_id: str
    title: str
    severity: str
    category: str
    file_path: str
    line: int
    message: str
    evidence: str
    remediation: str

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


MESH_RULES: dict[str, AuditRule] = {
    "SMMTLS-001": AuditRule(
        rule_id="SMMTLS-001",
        title="Istio PeerAuthentication mTLS Downgraded to PERMISSIVE or DISABLE",
        severity="CRITICAL",
        category="istio-mtls",
        description=(
            "PeerAuthentication allows plaintext traffic via PERMISSIVE or DISABLE "
            "mode, enabling on-path sniffing and unauthenticated lateral movement."
        ),
        remediation="Set spec.mtls.mode and all portLevelMtls entries to STRICT.",
        references=("LS-91", "tool_181", "Istio Security Best Practices"),
    ),
    "SMMTLS-002": AuditRule(
        rule_id="SMMTLS-002",
        title="Istio DestinationRule TLS Mode Downgraded",
        severity="CRITICAL",
        category="istio-mtls",
        description=(
            "DestinationRule overrides mesh TLS with DISABLE or one-way SIMPLE mode "
            "for east-west service traffic."
        ),
        remediation="Use trafficPolicy.tls.mode: ISTIO_MUTUAL (or MUTUAL with pinned CA).",
        references=("LS-91", "tool_181"),
    ),
    "SMMTLS-003": AuditRule(
        rule_id="SMMTLS-003",
        title="TLS Certificate Verification Bypassed or Missing CA Pinning",
        severity="HIGH",
        category="tls-verification",
        description=(
            "DestinationRule or Envoy upstream TLS enables insecureSkipVerify or "
            "omits caCertificates / subjectAltNames validation."
        ),
        remediation="Set insecureSkipVerify: false and configure caCertificates and subjectAltNames.",
        references=("LS-91", "CWE-295"),
    ),
    "SMMTLS-004": AuditRule(
        rule_id="SMMTLS-004",
        title="Istio AuthorizationPolicy Wildcard Principal or Allow-All Rule",
        severity="CRITICAL",
        category="istio-authz",
        description=(
            "AuthorizationPolicy permits wildcard principals/namespaces ('*') or "
            "uses an empty ALLOW rule that authorizes every workload."
        ),
        remediation="Pin explicit SPIFFE principals and apply a default-deny mesh AuthorizationPolicy.",
        references=("LS-91", "tool_181"),
    ),
    "SMMTLS-005": AuditRule(
        rule_id="SMMTLS-005",
        title="Istio AuthorizationPolicy Wildcard HTTP Methods or Paths",
        severity="HIGH",
        category="istio-authz",
        description=(
            "AuthorizationPolicy allows wildcard HTTP methods ('*') or unrestricted "
            "path globs ('*', '/*') at Layer 7."
        ),
        remediation="Restrict L7 operations to exact HTTP methods and minimal API path prefixes.",
        references=("LS-91",),
    ),
    "SMMTLS-006": AuditRule(
        rule_id="SMMTLS-006",
        title="Deprecated TLS Protocol Version Enabled (TLS 1.0 / 1.1 / SSLv3)",
        severity="CRITICAL",
        category="envoy-crypto",
        description=(
            "Envoy, Gateway, or MeshConfig permits deprecated protocol versions "
            "(TLSv1_0, TLSv1_1, TLSv1.0, TLSv1.1, or SSLv3)."
        ),
        remediation="Enforce minimum TLS 1.2 (prefer TLSv1_3) across all listeners and gateways.",
        references=("LS-91", "NIST SP 800-52r2"),
    ),
    "SMMTLS-007": AuditRule(
        rule_id="SMMTLS-007",
        title="Weak or Non-AEAD Cipher Suite Configured in Mesh Proxy",
        severity="HIGH",
        category="envoy-crypto",
        description=(
            "TLS configuration includes weak or non-AEAD ciphers (RC4, 3DES, DES, "
            "NULL, EXPORT, MD5, or legacy CBC-SHA suites)."
        ),
        remediation="Restrict cipherSuites to TLS 1.3 AEAD and ECDHE-ECDSA/RSA-AES-GCM/CHACHA20.",
        references=("LS-91", "CWE-327"),
    ),
    "SMMTLS-008": AuditRule(
        rule_id="SMMTLS-008",
        title="Default or Wildcard SPIFFE Trust Domain Configuration",
        severity="HIGH",
        category="spiffe-identity",
        description=(
            "Mesh or SPIRE configuration retains default 'cluster.local' trust domain "
            "or configures wildcard trustDomainAliases, risking cross-cluster impersonation."
        ),
        remediation="Assign a unique organizational trustDomain per environment and pin aliases.",
        references=("LS-91", "SPIFFE Specification"),
    ),
    "SMMTLS-009": AuditRule(
        rule_id="SMMTLS-009",
        title="Excessive SPIFFE X.509 SVID or Workload Certificate TTL",
        severity="HIGH",
        category="spiffe-identity",
        description=(
            "Workload SVID lifetime exceeds 24 hours, expanding the replay window "
            "if a workload private key is compromised."
        ),
        remediation="Set default_x509_svid_ttl / WORKLOAD_CERT_TTL to <= 24h (recommended 1h-12h).",
        references=("LS-91", "tool_181"),
    ),
    "SMMTLS-010": AuditRule(
        rule_id="SMMTLS-010",
        title="Insecure SPIRE Federation or Bootstrap Trust Configuration",
        severity="MEDIUM",
        category="spiffe-identity",
        description=(
            "SPIRE agent/server enables insecure_bootstrap or wildcard federated "
            "trust domains without authenticated bundle verification."
        ),
        remediation="Disable insecure_bootstrap and pin explicit federated bundle endpoints and certs.",
        references=("LS-91",),
    ),
    "SMMTLS-011": AuditRule(
        rule_id="SMMTLS-011",
        title="Unbounded Sidecar Outbound Traffic Policy (ALLOW_ANY or Wildcard Egress)",
        severity="HIGH",
        category="mesh-egress",
        description=(
            "MeshConfig uses outboundTrafficPolicy.mode: ALLOW_ANY or Sidecar egress "
            "allows '*/*', permitting arbitrary external connections."
        ),
        remediation="Enforce outboundTrafficPolicy.mode: REGISTRY_ONLY and scope Sidecar egress hosts.",
        references=("LS-91", "tool_181"),
    ),
    "SMMTLS-012": AuditRule(
        rule_id="SMMTLS-012",
        title="Direct Unencrypted External Egress or Wildcard ServiceEntry",
        severity="HIGH",
        category="mesh-egress",
        description=(
            "ServiceEntry defines wildcard external hosts or plaintext HTTP external "
            "egress bypassing an Istio Egress Gateway."
        ),
        remediation="Route external traffic through an audited Egress Gateway with TLS origination.",
        references=("LS-91",),
    ),
    "SMMTLS-013": AuditRule(
        rule_id="SMMTLS-013",
        title="Ingress Gateway Plaintext HTTP Listener Without HTTPS Redirect",
        severity="CRITICAL",
        category="mesh-gateway",
        description=(
            "Istio Gateway exposes plaintext HTTP without httpsRedirect: true or "
            "configures PASSTHROUGH/insecure TLS termination without credential pinning."
        ),
        remediation="Enable tls.httpsRedirect: true on port 80 and enforce SIMPLE/MUTUAL TLS on 443.",
        references=("LS-91",),
    ),
    "SMMTLS-014": AuditRule(
        rule_id="SMMTLS-014",
        title="Insecure Envoy Admin Interface Exposure or Authz Bypass Filter",
        severity="HIGH",
        category="envoy-hardening",
        description=(
            "Envoy or EnvoyFilter exposes admin interface on 0.0.0.0:15000 or disables "
            "RBAC/ext_authz fail-closed behavior via failure_mode_allow: true."
        ),
        remediation="Bind Envoy admin strictly to 127.0.0.1 and set failure_mode_allow: false.",
        references=("LS-91", "CWE-284"),
    ),
    "SMMTLS-015": AuditRule(
        rule_id="SMMTLS-015",
        title="Linkerd Identity Disabled or Unauthenticated ServerAuthorization",
        severity="HIGH",
        category="linkerd-mtls",
        description=(
            "Linkerd configuration disables mTLS identity or allows unauthenticated "
            "connections via ServerAuthorization / AuthorizationPolicy."
        ),
        remediation="Keep Linkerd identity enabled and require meshTLS.identities or serviceAccounts.",
        references=("LS-91",),
    ),
    "SMMTLS-016": AuditRule(
        rule_id="SMMTLS-016",
        title="Cilium Mutual Authentication or Transparent Node Encryption Disabled",
        severity="HIGH",
        category="cilium-mtls",
        description=(
            "Cilium configuration disables WireGuard/IPsec node encryption or sets "
            "SPIRE mutual authentication mode to disabled."
        ),
        remediation="Enable encryption.enabled: true (wireguard) and authentication.mutual.spire.enabled: true.",
        references=("LS-91",),
    ),
    "SMMTLS-017": AuditRule(
        rule_id="SMMTLS-017",
        title="Cert-Manager SelfSigned Issuer Used for Mesh Workload PKI",
        severity="HIGH",
        category="cert-manager",
        description=(
            "Cert-Manager Issuer or ClusterIssuer relies on selfSigned: {} instead "
            "of a Vault or KMS-backed intermediate CA."
        ),
        remediation="Replace selfSigned with Vault, ACME, or KMS-backed CA Issuer with root separation.",
        references=("LS-91", "LS-92"),
    ),
    "SMMTLS-018": AuditRule(
        rule_id="SMMTLS-018",
        title="Cert-Manager Weak Private Key Algorithm or Key Size",
        severity="HIGH",
        category="cert-manager",
        description=(
            "Certificate requests RSA key smaller than 2048 bits or ECDSA smaller "
            "than 256 bits."
        ),
        remediation="Use ECDSA 256/384 (or RSA >= 3072) in spec.privateKey.",
        references=("LS-91", "CWE-326"),
    ),
    "SMMTLS-019": AuditRule(
        rule_id="SMMTLS-019",
        title="Cert-Manager Excessive Certificate Duration or Disabled Rotation",
        severity="MEDIUM",
        category="cert-manager",
        description=(
            "Certificate configures rotationPolicy: Never or duration exceeding 90 days "
            "(2160h) for leaf certificates."
        ),
        remediation="Set rotationPolicy: Always and duration <= 2160h with renewBefore >= 33%.",
        references=("LS-91",),
    ),
    "SMMTLS-020": AuditRule(
        rule_id="SMMTLS-020",
        title="Sidecar Injection Bypassed or Proxy Startup Race Condition",
        severity="MEDIUM",
        category="mesh-injection",
        description=(
            "Workload explicitly disables mesh sidecar injection or disables "
            "holdApplicationUntilProxyStarts, allowing plaintext startup traffic."
        ),
        remediation="Remove inject: false annotations and set holdApplicationUntilProxyStarts: true.",
        references=("LS-91", "tool_181"),
    ),
}


def _parse_duration_to_hours(raw_value: str) -> float | None:
    """Parse common Go/K8s/SPIRE duration strings (e.g. 24h, 86400s, 7d, 1440m) to hours."""
    token = raw_value.strip().strip("\"'")
    if not token:
        return None
    if re.fullmatch(r"\d+", token):
        return float(token) / 3600.0
    total_hours = 0.0
    matched_any = False
    for amount_str, unit in re.findall(r"(\d+(?:\.\d+)?)\s*([dhms])", token.lower()):
        matched_any = True
        amount = float(amount_str)
        if unit == "d":
            total_hours += amount * 24.0
        elif unit == "h":
            total_hours += amount
        elif unit == "m":
            total_hours += amount / 60.0
        elif unit == "s":
            total_hours += amount / 3600.0
    return total_hours if matched_any else None


def _split_yaml_documents(text: str) -> list[tuple[int, str]]:
    """Split multi-document YAML/text preserving starting 1-based line numbers."""
    lines = text.splitlines()
    docs: list[tuple[int, str]] = []
    buf: list[str] = []
    start_line = 1
    for idx, line in enumerate(lines, start=1):
        if re.match(r"^\s*---\s*$", line):
            if buf:
                docs.append((start_line, "\n".join(buf)))
                buf = []
            start_line = idx + 1
        else:
            buf.append(line)
    if buf:
        docs.append((start_line, "\n".join(buf)))
    return docs if docs else [(1, text)]


def _strip_comment(line: str) -> str:
    """Strip inline YAML/HCL comments outside quotes."""
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            return line[:idx]
    return line


def _extract_kind(doc: str) -> str:
    m = re.search(r"(?m)^\s*kind\s*:\s*['\"]?([A-Za-z0-9_-]+)['\"]?", doc)
    return m.group(1) if m else ""


def _find_line(doc: str, start_line: int, pattern: str, flags: int = 0) -> tuple[int, str] | None:
    for offset, raw_line in enumerate(doc.splitlines()):
        clean = _strip_comment(raw_line)
        if re.search(pattern, clean, flags):
            return start_line + offset, raw_line.strip()
    return None


def _find_all_lines(doc: str, start_line: int, pattern: str, flags: int = 0) -> list[tuple[int, str]]:
    matches: list[tuple[int, str]] = []
    for offset, raw_line in enumerate(doc.splitlines()):
        clean = _strip_comment(raw_line)
        if re.search(pattern, clean, flags):
            matches.append((start_line + offset, raw_line.strip()))
    return matches


def _emit(
    findings: list[AuditFinding],
    rule_id: str,
    file_path: str,
    line: int,
    message: str,
    evidence: str,
) -> None:
    rule = MESH_RULES[rule_id]
    findings.append(
        AuditFinding(
            rule_id=rule.rule_id,
            title=rule.title,
            severity=rule.severity,
            category=rule.category,
            file_path=file_path,
            line=max(1, line),
            message=message,
            evidence=evidence[:180],
            remediation=rule.remediation,
        )
    )


def audit_mesh_content(content: str, file_path: str = "<memory>") -> list[AuditFinding]:
    """Audit raw YAML/HCL/JSON/conf content against SMMTLS-001..SMMTLS-020."""
    if not content or not content.strip():
        return []

    findings: list[AuditFinding] = []
    docs = _split_yaml_documents(content)

    for start_line, doc in docs:
        if not doc.strip():
            continue
        kind = _extract_kind(doc)
        doc_lower = doc.lower()

        # SMMTLS-001: PeerAuthentication PERMISSIVE / DISABLE
        if kind == "PeerAuthentication" or "portlevelmtls" in doc_lower:
            for ln, ev in _find_all_lines(
                doc, start_line, r"\bmode\s*:\s*['\"]?(PERMISSIVE|DISABLE)['\"]?", re.IGNORECASE
            ):
                _emit(
                    findings,
                    "SMMTLS-001",
                    file_path,
                    ln,
                    "PeerAuthentication sets mTLS mode to PERMISSIVE or DISABLE.",
                    ev,
                )

        # SMMTLS-002: DestinationRule TLS mode downgrade
        if kind == "DestinationRule":
            for ln, ev in _find_all_lines(
                doc, start_line, r"\bmode\s*:\s*['\"]?(DISABLE|SIMPLE)['\"]?", re.IGNORECASE
            ):
                _emit(
                    findings,
                    "SMMTLS-002",
                    file_path,
                    ln,
                    "DestinationRule downgrades east-west TLS mode to DISABLE or SIMPLE.",
                    ev,
                )

        # SMMTLS-003: insecureSkipVerify or missing CA on MUTUAL DestinationRule
        hit_skip = _find_line(
            doc, start_line, r"\binsecureSkipVerify\s*:\s*['\"]?true['\"]?", re.IGNORECASE
        )
        if hit_skip:
            _emit(
                findings,
                "SMMTLS-003",
                file_path,
                hit_skip[0],
                "TLS certificate verification is bypassed via insecureSkipVerify: true.",
                hit_skip[1],
            )
        elif kind == "DestinationRule":
            hit_mutual = _find_line(doc, start_line, r"\bmode\s*:\s*['\"]?MUTUAL['\"]?", re.IGNORECASE)
            if hit_mutual and not re.search(r"\bcaCertificates\s*:", doc):
                _emit(
                    findings,
                    "SMMTLS-003",
                    file_path,
                    hit_mutual[0],
                    "DestinationRule uses custom MUTUAL TLS without caCertificates verification.",
                    hit_mutual[1],
                )

        # SMMTLS-004: AuthorizationPolicy wildcard principals/namespaces or empty ALLOW rule
        if kind == "AuthorizationPolicy":
            hit_star_princ = _find_line(
                doc,
                start_line,
                r"\b(principals|namespaces|notPrincipals)\s*:\s*\[\s*['\"]?\*['\"]?\s*\]",
            )
            if not hit_star_princ:
                # Multi-line YAML list format:
                # principals:
                #   - "*"
                lines = doc.splitlines()
                for idx, raw in enumerate(lines):
                    clean = _strip_comment(raw)
                    if re.search(r"\b(principals|namespaces)\s*:\s*$", clean):
                        if idx + 1 < len(lines) and re.search(
                            r"^\s*-\s*['\"]?\*['\"]?\s*$", _strip_comment(lines[idx + 1])
                        ):
                            hit_star_princ = (start_line + idx + 1, lines[idx + 1].strip())
                            break
            if hit_star_princ:
                _emit(
                    findings,
                    "SMMTLS-004",
                    file_path,
                    hit_star_princ[0],
                    "AuthorizationPolicy allows wildcard principal or namespace ('*').",
                    hit_star_princ[1],
                )
            hit_empty_allow = _find_line(doc, start_line, r"\brules\s*:\s*\[\s*\{\s*\}\s*\]")
            if not hit_empty_allow:
                lines = doc.splitlines()
                for idx, raw in enumerate(lines):
                    if re.search(r"^\s*rules\s*:\s*$", _strip_comment(raw)):
                        if idx + 1 < len(lines) and re.search(
                            r"^\s*-\s*\{\s*\}\s*$", _strip_comment(lines[idx + 1])
                        ):
                            hit_empty_allow = (start_line + idx + 1, lines[idx + 1].strip())
                            break
            if hit_empty_allow and not re.search(r"\baction\s*:\s*['\"]?DENY['\"]?", doc, re.IGNORECASE):
                _emit(
                    findings,
                    "SMMTLS-004",
                    file_path,
                    hit_empty_allow[0],
                    "AuthorizationPolicy ALLOW contains an empty rule '{}' permitting all requests.",
                    hit_empty_allow[1],
                )

            # SMMTLS-005: AuthorizationPolicy wildcard methods or paths
            hit_wild_op = _find_line(
                doc,
                start_line,
                r"\b(methods|paths)\s*:\s*\[\s*['\"]?(/\*|\*)['\"]?\s*\]",
            )
            if not hit_wild_op:
                lines = doc.splitlines()
                for idx, raw in enumerate(lines):
                    if re.search(r"\b(methods|paths)\s*:\s*$", _strip_comment(raw)):
                        if idx + 1 < len(lines) and re.search(
                            r"^\s*-\s*['\"]?(/\*|\*)['\"]?\s*$", _strip_comment(lines[idx + 1])
                        ):
                            hit_wild_op = (start_line + idx + 1, lines[idx + 1].strip())
                            break
            if hit_wild_op:
                _emit(
                    findings,
                    "SMMTLS-005",
                    file_path,
                    hit_wild_op[0],
                    "AuthorizationPolicy permits wildcard HTTP methods or unrestricted path globs.",
                    hit_wild_op[1],
                )

        # SMMTLS-006: Deprecated TLS protocol version
        hit_tls_ver = _find_line(
            doc,
            start_line,
            r"(minProtocolVersion|tls_minimum_protocol_version|min_version|minVersion|tlsVersion)"
            r"\s*[:=]\s*['\"]?(TLSv?1[_.]?[01]|SSLv3|TLS_1_[01])['\"]?",
            re.IGNORECASE,
        )
        if hit_tls_ver:
            _emit(
                findings,
                "SMMTLS-006",
                file_path,
                hit_tls_ver[0],
                "Deprecated TLS protocol version (TLS 1.0/1.1 or SSLv3) is allowed.",
                hit_tls_ver[1],
            )

        # SMMTLS-007: Weak or non-AEAD cipher suites
        hit_weak_cipher = _find_line(
            doc,
            start_line,
            r"(RC4|3DES|DES-CBC|EXPORT|NULL-SHA|MD5|TLS_RSA_WITH_AES_\d+_CBC_SHA\b|ECDHE-RSA-AES\d+-SHA\b)",
            re.IGNORECASE,
        )
        if hit_weak_cipher:
            _emit(
                findings,
                "SMMTLS-007",
                file_path,
                hit_weak_cipher[0],
                "Weak or legacy non-AEAD cipher suite detected in proxy TLS configuration.",
                hit_weak_cipher[1],
            )

        # SMMTLS-008: Default cluster.local trust domain or wildcard trustDomainAliases
        hit_td = _find_line(
            doc,
            start_line,
            r"\b(trustDomain|trust_domain)\s*[:=]\s*['\"]?(cluster\.local|\*)['\"]?",
            re.IGNORECASE,
        )
        if hit_td:
            _emit(
                findings,
                "SMMTLS-008",
                file_path,
                hit_td[0],
                "Default 'cluster.local' or wildcard SPIFFE trust domain configured.",
                hit_td[1],
            )
        else:
            hit_alias = _find_line(
                doc, start_line, r"\btrustDomainAliases\s*:\s*\[\s*['\"]?\*['\"]?\s*\]"
            )
            if hit_alias:
                _emit(
                    findings,
                    "SMMTLS-008",
                    file_path,
                    hit_alias[0],
                    "Wildcard trustDomainAliases weakens SPIFFE cross-cluster trust boundary.",
                    hit_alias[1],
                )

        # SMMTLS-009: Excessive SVID / Workload Cert TTL (> 24h)
        for ln, ev in _find_all_lines(
            doc,
            start_line,
            r"\b(default_x509_svid_ttl|default_svid_ttl|svid_ttl|WORKLOAD_CERT_TTL|workloadCertTtl|ca_ttl)\s*[:=]\s*['\"]?([0-9]+[dhms]?(?:[0-9]+[dhms])*)['\"]?",
            re.IGNORECASE,
        ):
            m_ttl = re.search(
                r"\b(?:default_x509_svid_ttl|default_svid_ttl|svid_ttl|WORKLOAD_CERT_TTL|workloadCertTtl|ca_ttl)\s*[:=]\s*['\"]?([0-9]+[dhms]?(?:[0-9]+[dhms])*)['\"]?",
                ev,
                re.IGNORECASE,
            )
            if m_ttl:
                hours = _parse_duration_to_hours(m_ttl.group(1))
                # ca_ttl is checked at > 720h only if explicitly ca_ttl; svid_ttl > 24h
                is_ca_ttl = "ca_ttl" in ev.lower()
                threshold = 720.0 if is_ca_ttl else 24.0
                if hours is not None and hours > threshold:
                    _emit(
                        findings,
                        "SMMTLS-009",
                        file_path,
                        ln,
                        f"Workload SVID/certificate TTL ({m_ttl.group(1)} = {hours:.1f}h) exceeds {threshold:.0f}h maximum.",
                        ev,
                    )

        # SMMTLS-010: Insecure SPIRE bootstrap or unverified federation
        hit_spire_insec = _find_line(
            doc,
            start_line,
            r"(\binsecure_bootstrap\s*[:=]\s*['\"]?true['\"]?|\bfederates_with\s*['\"]\*['\"]|\bskip_bundle_verification\s*[:=]\s*['\"]?true['\"]?)",
            re.IGNORECASE,
        )
        if hit_spire_insec:
            _emit(
                findings,
                "SMMTLS-010",
                file_path,
                hit_spire_insec[0],
                "SPIRE enables insecure bootstrap or unverified trust bundle federation.",
                hit_spire_insec[1],
            )

        # SMMTLS-011: Outbound ALLOW_ANY or Sidecar egress "*/*"
        hit_allow_any = _find_line(
            doc, start_line, r"\bmode\s*:\s*['\"]?ALLOW_ANY['\"]?", re.IGNORECASE
        )
        if hit_allow_any:
            _emit(
                findings,
                "SMMTLS-011",
                file_path,
                hit_allow_any[0],
                "Mesh outboundTrafficPolicy uses ALLOW_ANY instead of REGISTRY_ONLY.",
                hit_allow_any[1],
            )
        elif kind == "Sidecar":
            hit_star_egress = _find_line(doc, start_line, r"['\"]?\*/\*['\"]?")
            if hit_star_egress:
                _emit(
                    findings,
                    "SMMTLS-011",
                    file_path,
                    hit_star_egress[0],
                    "Sidecar egress hosts permits wildcard '*/*' outbound reachability.",
                    hit_star_egress[1],
                )

        # SMMTLS-012: ServiceEntry wildcard external host or plaintext external HTTP
        if kind == "ServiceEntry":
            hit_se_wild = _find_line(doc, start_line, r"^\s*-\s*['\"]?\*(\.[a-z0-9-]+)*['\"]?\s*$")
            hit_se_http = _find_line(doc, start_line, r"\bprotocol\s*:\s*['\"]?HTTP['\"]?(?:\s|$)", re.IGNORECASE)
            if hit_se_wild:
                _emit(
                    findings,
                    "SMMTLS-012",
                    file_path,
                    hit_se_wild[0],
                    "ServiceEntry defines wildcard external host bypassing strict egress governance.",
                    hit_se_wild[1],
                )
            elif hit_se_http and re.search(r"\blocation\s*:\s*['\"]?MESH_EXTERNAL['\"]?", doc, re.IGNORECASE):
                _emit(
                    findings,
                    "SMMTLS-012",
                    file_path,
                    hit_se_http[0],
                    "MESH_EXTERNAL ServiceEntry permits unencrypted plaintext HTTP egress.",
                    hit_se_http[1],
                )

        # SMMTLS-013: Gateway plaintext HTTP without httpsRedirect or insecure PASSTHROUGH
        if kind == "Gateway":
            hit_gw_http = _find_line(doc, start_line, r"\bprotocol\s*:\s*['\"]?HTTP['\"]?(?:\s|$)", re.IGNORECASE)
            if hit_gw_http and not re.search(r"\bhttpsRedirect\s*:\s*['\"]?true['\"]?", doc, re.IGNORECASE):
                _emit(
                    findings,
                    "SMMTLS-013",
                    file_path,
                    hit_gw_http[0],
                    "Ingress Gateway exposes plaintext HTTP without tls.httpsRedirect: true.",
                    hit_gw_http[1],
                )

        # SMMTLS-014: Envoy admin 0.0.0.0:15000 or ext_authz failure_mode_allow: true
        hit_envoy_admin = _find_line(
            doc,
            start_line,
            r"(address\s*[:=]\s*['\"]?0\.0\.0\.0['\"]?|0\.0\.0\.0:15000|\bfailure_mode_allow\s*[:=]\s*['\"]?true['\"]?|\bfailOpen\s*:\s*['\"]?true['\"]?)",
            re.IGNORECASE,
        )
        if hit_envoy_admin:
            if "0.0.0.0" in hit_envoy_admin[1] and not (
                "15000" in doc or "admin" in doc_lower or "envoy" in doc_lower
            ):
                pass
            else:
                _emit(
                    findings,
                    "SMMTLS-014",
                    file_path,
                    hit_envoy_admin[0],
                    "Envoy admin exposed on 0.0.0.0 or authz filter configured to fail-open.",
                    hit_envoy_admin[1],
                )

        # SMMTLS-015: Linkerd identity disabled or unauthenticated ServerAuthorization
        hit_linkerd = _find_line(
            doc,
            start_line,
            r"(\bdisableIdentity\s*:\s*['\"]?true['\"]?|\bunauthenticated\s*:\s*\{\s*\}|\bdisableTap\s*:\s*['\"]?false['\"]?)",
            re.IGNORECASE,
        )
        if hit_linkerd:
            _emit(
                findings,
                "SMMTLS-015",
                file_path,
                hit_linkerd[0],
                "Linkerd disables mTLS identity or allows unauthenticated mesh access.",
                hit_linkerd[1],
            )

        # SMMTLS-016: Cilium encryption or SPIRE mutual auth disabled
        if "cilium" in doc_lower or kind in {"CiliumNetworkPolicy", "CiliumClusterwideNetworkPolicy"}:
            hit_cilium = _find_line(
                doc,
                start_line,
                r"(\bencryption\s*:\s*\{\s*enabled\s*:\s*false\s*\}|\bauthentication\.mode\s*[:=]\s*['\"]?disabled['\"]?|\bmode\s*:\s*['\"]?disabled['\"]?)",
                re.IGNORECASE,
            )
            if not hit_cilium:
                lines = doc.splitlines()
                for idx, raw in enumerate(lines):
                    if re.search(r"^\s*encryption\s*:\s*$", _strip_comment(raw)):
                        if idx + 1 < len(lines) and re.search(
                            r"\benabled\s*:\s*['\"]?false['\"]?", _strip_comment(lines[idx + 1]), re.IGNORECASE
                        ):
                            hit_cilium = (start_line + idx + 1, lines[idx + 1].strip())
                            break
            if hit_cilium:
                _emit(
                    findings,
                    "SMMTLS-016",
                    file_path,
                    hit_cilium[0],
                    "Cilium transparent node encryption or mutual authentication is disabled.",
                    hit_cilium[1],
                )

        # SMMTLS-017: Cert-Manager selfSigned Issuer
        if kind in {"Issuer", "ClusterIssuer"}:
            hit_self = _find_line(doc, start_line, r"\bselfSigned\s*:")
            if hit_self:
                _emit(
                    findings,
                    "SMMTLS-017",
                    file_path,
                    hit_self[0],
                    "Cert-Manager Issuer uses selfSigned CA instead of Vault/KMS-backed PKI.",
                    hit_self[1],
                )

        # SMMTLS-018: Cert-Manager weak private key size
        if kind == "Certificate" or "privatekey" in doc_lower:
            hit_size = _find_line(doc, start_line, r"\bsize\s*:\s*(\d+)")
            if hit_size:
                m_sz = re.search(r"\bsize\s*:\s*(\d+)", hit_size[1])
                if m_sz:
                    key_bits = int(m_sz.group(1))
                    is_ecdsa = bool(re.search(r"\balgorithm\s*:\s*['\"]?ECDSA['\"]?", doc, re.IGNORECASE))
                    min_bits = 256 if is_ecdsa else 2048
                    if key_bits < min_bits:
                        _emit(
                            findings,
                            "SMMTLS-018",
                            file_path,
                            hit_size[0],
                            f"Certificate privateKey size ({key_bits} bits) is below minimum {min_bits} bits.",
                            hit_size[1],
                        )

        # SMMTLS-019: Cert-Manager rotationPolicy: Never or excessive duration (> 2160h)
        if kind == "Certificate":
            hit_rot = _find_line(doc, start_line, r"\brotationPolicy\s*:\s*['\"]?Never['\"]?", re.IGNORECASE)
            if hit_rot:
                _emit(
                    findings,
                    "SMMTLS-019",
                    file_path,
                    hit_rot[0],
                    "Certificate sets rotationPolicy: Never, preventing private key rotation.",
                    hit_rot[1],
                )
            hit_dur = _find_line(doc, start_line, r"\bduration\s*:\s*['\"]?([0-9]+[dhms])['\"]?", re.IGNORECASE)
            if hit_dur:
                m_dur = re.search(r"\bduration\s*:\s*['\"]?([0-9]+[dhms])['\"]?", hit_dur[1], re.IGNORECASE)
                if m_dur:
                    hours = _parse_duration_to_hours(m_dur.group(1))
                    is_ca_cert = bool(re.search(r"\bisCA\s*:\s*['\"]?true['\"]?", doc, re.IGNORECASE))
                    if hours is not None and not is_ca_cert and hours > 2160.0:
                        _emit(
                            findings,
                            "SMMTLS-019",
                            file_path,
                            hit_dur[0],
                            f"Leaf Certificate duration ({m_dur.group(1)}) exceeds 2160h (90d) maximum.",
                            hit_dur[1],
                        )

        # SMMTLS-020: Sidecar injection disabled or holdApplicationUntilProxyStarts: false
        hit_inject = _find_line(
            doc,
            start_line,
            r"(sidecar\.istio\.io/inject\s*:\s*['\"]?false['\"]?|linkerd\.io/inject\s*:\s*['\"]?disabled['\"]?|holdApplicationUntilProxyStarts\s*:\s*['\"]?false['\"]?)",
            re.IGNORECASE,
        )
        if hit_inject:
            _emit(
                findings,
                "SMMTLS-020",
                file_path,
                hit_inject[0],
                "Mesh sidecar injection is disabled or proxy startup hold is bypassed.",
                hit_inject[1],
            )

    return sort_findings(findings)


def sort_findings(findings: Sequence[AuditFinding]) -> list[AuditFinding]:
    """Deterministic ordering by severity desc, rule_id, file_path, line."""
    return sorted(
        findings,
        key=lambda f: (
            -SEVERITY_ORDER.get(f.severity, 0),
            f.rule_id,
            f.file_path,
            f.line,
            f.message,
        ),
    )


def audit_mesh_file(path: Path) -> list[AuditFinding]:
    """Read and audit a single file from disk."""
    text = path.read_text(encoding="utf-8", errors="replace")
    return audit_mesh_content(text, file_path=str(path))


def audit_mesh_paths(paths: Iterable[Path]) -> list[AuditFinding]:
    """Audit multiple files deterministically."""
    all_findings: list[AuditFinding] = []
    for p in paths:
        if p.is_file():
            all_findings.extend(audit_mesh_file(p))
    return sort_findings(all_findings)


if __name__ == "__main__":
    import json
    import sys

    if len(sys.argv) < 2:
        print("Usage: python3 -B service_mesh_mtls_auditor.py <file> [<file>...]", file=sys.stderr)
        sys.exit(2)
    targets = [Path(arg) for arg in sys.argv[1:]]
    results = audit_mesh_paths(targets)
    print(json.dumps([f.to_dict() for f in results], indent=2))
    sys.exit(1 if any(f.severity in {"CRITICAL", "HIGH"} for f in results) else 0)
