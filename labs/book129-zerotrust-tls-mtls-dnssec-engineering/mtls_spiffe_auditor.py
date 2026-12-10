#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Zero-Dependency Zero-Trust mTLS & SPIFFE/SPIRE Auditor (Book129 / LS-61 / tool_101).
Implements rules MTLS-001 through MTLS-020 for service mesh, workload identity,
SVID TTL governance, trust-domain federation, and revocation enforcement.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

from x509_tls_auditor import AuditFinding

SPIFFE_ID_RE = re.compile(
    r"^spiffe://([a-z0-9._-]{1,255})(/[A-Za-z0-9._~/-]+)?$"
)


def parse_spiffe_id(spiffe_id: str) -> Optional[Tuple[str, str]]:
    """Parse and validate a SPIFFE ID per the SPIFFE specification."""
    m = SPIFFE_ID_RE.match(spiffe_id)
    if not m:
        return None
    trust_domain = m.group(1)
    path = m.group(2) or ""
    if ".." in path or "//" in path or path.endswith("/"):
        return None
    return trust_domain, path


def audit_mtls_mesh(policy: Dict[str, Any]) -> List[AuditFinding]:
    """
    Audit a Zero-Trust mTLS / SPIFFE service-mesh policy against rules MTLS-001..MTLS-020.

    Expected policy fields:
      mesh_name: str
      mtls_mode: "STRICT" | "PERMISSIVE" | "DISABLE"
      require_client_cert: bool
      trust_domain: str
      federated_trust_domains: list[dict] ({domain, bundle_endpoint_https, auto_allow_all})
      svid_ttl_hours: float
      ca_root_rotation_days: int
      client_cert_revocation: "CRL" | "OCSP" | "SHORT_LIVED" | "NONE"
      authorization_rules: list[dict] ({source_spiffe, target_service, methods, paths})
      private_key_storage: "TPM" | "HSM" | "MEMORY_TMPFS" | "HOST_DISK" | "GIT_SECRET"
      verify_depth: int
      allow_legacy_cn_fallback: bool
      sni_host_match_enforced: bool
      header_x_fcc_sanitized: bool
      plaintext_bypass_ports: list[int]
      workload_attestation: list[str] (e.g. ["k8s_psat", "aws_iid", "tpm_devid"])
      allow_wildcard_principal: bool
      egress_mtls_verified: bool
      audit_logging_enabled: bool
      break_glass_ttl_minutes: int
      client_eku_enforced: bool
    """
    target = str(policy.get("mesh_name", "default-mesh"))
    findings: List[AuditFinding] = []

    mode = str(policy.get("mtls_mode", "STRICT")).upper()
    if mode != "STRICT":
        findings.append(AuditFinding(
            rule_id="MTLS-001", severity="CRITICAL", domain="MTLS", target=target,
            message=f"Service mesh mTLS mode is '{mode}' instead of STRICT.",
            remediation="Set PeerAuthentication / mesh default mode to STRICT to block plaintext downgrade.",
            evidence={"mtls_mode": mode},
        ))

    if policy.get("require_client_cert") is False:
        findings.append(AuditFinding(
            rule_id="MTLS-002", severity="CRITICAL", domain="MTLS", target=target,
            message="TLS listener does not require client certificates (one-way TLS only).",
            remediation="Configure verify_client=require / require_client_certificate=true on all east-west listeners.",
            evidence={"require_client_cert": False},
        ))

    # MTLS-003: SVID lifetime > 24 hours
    svid_ttl = float(policy.get("svid_ttl_hours", 1.0))
    if svid_ttl > 24.0:
        findings.append(AuditFinding(
            rule_id="MTLS-003", severity="HIGH", domain="MTLS", target=target,
            message=f"Workload X.509-SVID TTL is {svid_ttl}h (exceeds 24h zero-trust ceiling).",
            remediation="Reduce SVID TTL to 1–4 hours with automated SDS/SPIRE agent rotation.",
            evidence={"svid_ttl_hours": svid_ttl},
        ))

    # MTLS-004: Trust domain format and default placeholder check
    td = str(policy.get("trust_domain", ""))
    if not td or td in ("cluster.local", "example.org", "localhost"):
        findings.append(AuditFinding(
            rule_id="MTLS-004", severity="MEDIUM", domain="MTLS", target=target,
            message=f"Generic or missing SPIFFE trust domain: '{td}'.",
            remediation="Assign an organization-owned DNS trust domain (e.g., prod-us.quantong.internal) to prevent cross-cluster collision.",
            evidence={"trust_domain": td},
        ))

    # MTLS-005 & MTLS-006: Authorization rule SPIFFE validation & wildcard principals
    rules = policy.get("authorization_rules", []) or []
    for idx, rule in enumerate(rules):
        src = str(rule.get("source_spiffe", ""))
        if src in ("*", "spiffe://*", "spiffe://*/*") or src.endswith("/*"):
            findings.append(AuditFinding(
                rule_id="MTLS-005", severity="HIGH", domain="MTLS", target=target,
                message=f"Overly permissive wildcard SPIFFE principal '{src}' on target '{rule.get('target_service')}'.",
                remediation="Enumerate explicit workload SPIFFE IDs per namespace and service account.",
                evidence={"rule_index": idx, "source_spiffe": src, "target_service": rule.get("target_service")},
            ))
        elif src and parse_spiffe_id(src) is None:
            findings.append(AuditFinding(
                rule_id="MTLS-006", severity="MEDIUM", domain="MTLS", target=target,
                message=f"Malformed SPIFFE URI '{src}' in authorization rule #{idx + 1}.",
                remediation="Conform to spiffe://<trust-domain>/ns/<namespace>/sa/<service-account>.",
                evidence={"rule_index": idx, "source_spiffe": src},
            ))

    # MTLS-007: Revocation strategy missing for long-lived certs
    rev = str(policy.get("client_cert_revocation", "SHORT_LIVED")).upper()
    if rev == "NONE" or (rev == "SHORT_LIVED" and svid_ttl > 4.0):
        findings.append(AuditFinding(
            rule_id="MTLS-007", severity="HIGH", domain="MTLS", target=target,
            message=f"Client certificate revocation strategy '{rev}' is insufficient for {svid_ttl}h SVID TTL.",
            remediation="Enforce <= 4h SVID TTL or deploy online CRL/OCSP revocation checking.",
            evidence={"client_cert_revocation": rev, "svid_ttl_hours": svid_ttl},
        ))

    # MTLS-008: Private key storage hygiene
    pk_store = str(policy.get("private_key_storage", "MEMORY_TMPFS")).upper()
    if pk_store in ("HOST_DISK", "GIT_SECRET", "CONFIGMAP", "ENV_VAR"):
        findings.append(AuditFinding(
            rule_id="MTLS-008", severity="CRITICAL", domain="MTLS", target=target,
            message=f"Workload mTLS private keys stored insecurely in '{pk_store}'.",
            remediation="Keep ephemeral workload keys strictly in tmpfs RAM (SDS) or hardware-backed TPM/HSM.",
            evidence={"private_key_storage": pk_store},
        ))

    # MTLS-009: Federated trust domain auto-allow or insecure bundle endpoint
    for fed in policy.get("federated_trust_domains", []) or []:
        if fed.get("auto_allow_all"):
            findings.append(AuditFinding(
                rule_id="MTLS-009", severity="HIGH", domain="MTLS", target=target,
                message=f"Federated trust domain '{fed.get('domain')}' granted blanket auto_allow_all access.",
                remediation="Require explicit cross-domain SPIFFE allowlists per target service.",
                evidence={"federated_domain": fed.get("domain")},
            ))
        ep = str(fed.get("bundle_endpoint_https", ""))
        if ep and not ep.startswith("https://"):
            findings.append(AuditFinding(
                rule_id="MTLS-010", severity="CRITICAL", domain="MTLS", target=target,
                message=f"SPIFFE trust bundle endpoint for '{fed.get('domain')}' is not HTTPS: {ep}",
                remediation="Serve SPIFFE trust bundles strictly over authenticated HTTPS (Web PKI or SPIFFE profile).",
                evidence={"federated_domain": fed.get("domain"), "endpoint": ep},
            ))

    # MTLS-011: Excessive certificate chain verify depth
    vdepth = int(policy.get("verify_depth", 2))
    if vdepth > 4 or vdepth < 1:
        findings.append(AuditFinding(
            rule_id="MTLS-011", severity="MEDIUM", domain="MTLS", target=target,
            message=f"Unbounded or invalid mTLS certificate verify_depth={vdepth}.",
            remediation="Clamp verify_depth between 1 and 3 matching your intermediate CA hierarchy.",
            evidence={"verify_depth": vdepth},
        ))

    # MTLS-012: Legacy Common Name fallback enabled
    if policy.get("allow_legacy_cn_fallback") is True:
        findings.append(AuditFinding(
            rule_id="MTLS-012", severity="HIGH", domain="MTLS", target=target,
            message="Legacy Subject CN fallback enabled for client identity extraction.",
            remediation="Authenticate workloads exclusively via SAN URI (SPIFFE ID) and disable CN fallback.",
            evidence={"allow_legacy_cn_fallback": True},
        ))

    # MTLS-013: SNI-to-HTTP Host header mismatch not enforced
    if policy.get("sni_host_match_enforced") is False:
        findings.append(AuditFinding(
            rule_id="MTLS-013", severity="HIGH", domain="MTLS", target=target,
            message="SNI-to-Host header consistency check is disabled (domain fronting / virtual-host bypass risk).",
            remediation="Reject requests whose HTTP Host/:authority header does not match the negotiated TLS SNI.",
            evidence={"sni_host_match_enforced": False},
        ))

    # MTLS-014: X-Forwarded-Client-Cert (XFCC) spoofing risk at ingress
    if policy.get("header_x_fcc_sanitized") is False:
        findings.append(AuditFinding(
            rule_id="MTLS-014", severity="CRITICAL", domain="MTLS", target=target,
            message="Edge ingress does not sanitize untrusted X-Forwarded-Client-Cert (XFCC) headers.",
            remediation="Strip external XFCC headers at the edge proxy and overwrite with verified peer cert identity.",
            evidence={"header_x_fcc_sanitized": False},
        ))

    # MTLS-015: Plaintext bypass ports exposed
    bypass_ports = policy.get("plaintext_bypass_ports", []) or []
    if bypass_ports:
        findings.append(AuditFinding(
            rule_id="MTLS-015", severity="HIGH", domain="MTLS", target=target,
            message=f"Plaintext mTLS bypass ports configured: {bypass_ports}",
            remediation="Eliminate plaintext bypass ports or restrict health probes to loopback 127.0.0.1 only.",
            evidence={"plaintext_bypass_ports": bypass_ports},
        ))

    # MTLS-016: Weak or missing workload attestation
    attestors = [str(a) for a in policy.get("workload_attestation", [])]
    if "workload_attestation" in policy and (not attestors or "static_token" in attestors or "ip_allowlist" in attestors):
        findings.append(AuditFinding(
            rule_id="MTLS-016", severity="HIGH", domain="MTLS", target=target,
            message=f"Weak or missing cryptographic workload attestation: {attestors}",
            remediation="Use projected Kubernetes ServiceAccount tokens (k8s_psat), cloud IID, or TPM DevID attestation.",
            evidence={"workload_attestation": attestors},
        ))

    # MTLS-017: ClientAuth EKU not enforced on client certificates
    if policy.get("client_eku_enforced") is False:
        findings.append(AuditFinding(
            rule_id="MTLS-017", severity="MEDIUM", domain="MTLS", target=target,
            message="Client certificates are not checked for id-kp-clientAuth Extended Key Usage.",
            remediation="Require EKU clientAuth (1.3.6.1.5.5.7.3.2) to prevent server-only certs being replayed as clients.",
            evidence={"client_eku_enforced": False},
        ))

    # MTLS-018: Egress mTLS server verification disabled
    if policy.get("egress_mtls_verified") is False:
        findings.append(AuditFinding(
            rule_id="MTLS-018", severity="CRITICAL", domain="MTLS", target=target,
            message="Egress mTLS connections skip server certificate/SAN verification (MITM vulnerable).",
            remediation="Enforce strict CA chain and expected SAN verification on all outbound mTLS pools.",
            evidence={"egress_mtls_verified": False},
        ))

    # MTLS-019: Security audit logging for mTLS rejections disabled
    if policy.get("audit_logging_enabled") is False:
        findings.append(AuditFinding(
            rule_id="MTLS-019", severity="MEDIUM", domain="MTLS", target=target,
            message="mTLS handshake and RBAC authorization decision logging is disabled.",
            remediation="Emit structured JSON audit logs containing peer SPIFFE ID, cipher, and allow/deny decision.",
            evidence={"audit_logging_enabled": False},
        ))

    # MTLS-020: Break-glass bypass TTL excessive (> 60 minutes)
    bg_ttl = int(policy.get("break_glass_ttl_minutes", 0) or 0)
    if bg_ttl > 60:
        findings.append(AuditFinding(
            rule_id="MTLS-020", severity="HIGH", domain="MTLS", target=target,
            message=f"Break-glass mTLS exemption TTL is {bg_ttl} minutes (> 60 min maximum).",
            remediation="Cap emergency mTLS exemptions to <= 60 minutes with automatic policy rollback.",
            evidence={"break_glass_ttl_minutes": bg_ttl},
        ))

    return findings
