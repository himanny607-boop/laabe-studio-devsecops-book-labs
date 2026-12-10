#!/usr/bin/env python3
"""
HashiCorp Vault Dynamic PKI & X.509 Chain Lifecycle Auditor (Pillar II)
=======================================================================
Zero-dependency Python 3.11+ deterministic static security auditor for
HashiCorp Vault PKI secrets engine Terraform modules (.tf), Vault PKI ACL
policies (.hcl), and normalized Vault PKI JSON snapshots (.json).

Implements 15 deterministic security rules (VPKI-001 through VPKI-015) aligned
with LS-122 ($129), LS-115 ($799), and tool_262:
  - VPKI-001: Online Root CA Directly Issuing Leaf Certificates
  - VPKI-002: PKI Role Permits allow_any_name = true
  - VPKI-003: Unconstrained allowed_domains or Wildcard Glob Abuse
  - VPKI-004: Excessive Leaf Certificate TTL (> 72h) or Missing no_store
  - VPKI-005: Weak Cryptographic Key Algorithm or Key Bits (< RSA-3072 / EC-256)
  - VPKI-006: allow_bare_domains, allow_localhost, or Unconstrained allow_ip_sans
  - VPKI-007: enforce_hostnames = false or allow_wildcard_certificates = true
  - VPKI-008: Missing Key Usage / Extended Key Usage Separation
  - VPKI-009: Missing or Insecure AIA / Issuing Certs / CRL / OCSP URLs
  - VPKI-010: Missing PKI Auto-Tidy Configuration (Raft Storage Bloat Risk)
  - VPKI-011: CRL / Delta CRL & OCSP Expiry / Availability Deficit
  - VPKI-012: ACME Protocol Hardening Deficit (Unrestricted Roles / Missing EAB)
  - VPKI-013: Intermediate CA Rotation & Cross-Signing Governance Deficit
  - VPKI-014: Exportable CA Private Key Risk (exported vs internal/KMS)
  - VPKI-015: Over-Privileged Vault HCL Policy on PKI Root/Intermediate/Issue Paths

Usage:
  PYTHONDONTWRITEBYTECODE=1 python3 -B vault_pki_chain_auditor.py \
      --target ./pki_configs --json vault_pki_report.json
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

TOOL_NAME = "VaultPKIChainAuditor"
TOOL_VERSION = "1.0.0"
PILLAR = "PILLAR_II_VAULT_PKI"

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
MAX_LEAF_TTL_SECONDS = 72 * 3600  # 72 hours (259200s)
MAX_CRL_EXPIRY_SECONDS = 72 * 3600  # 72 hours
MAX_INTERMEDIATE_TTL_SECONDS = 5 * 365 * 86400  # 5 years


@dataclass(frozen=True)
class RuleSpec:
    rule_id: str
    title: str
    severity: str
    category: str
    description: str
    remediation: str
    compliance: tuple[str, ...]
    product_alignment: str = "LS-122 ($129) / tool_262"


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    category: str
    file_path: str
    line: int
    resource: str
    evidence: str
    remediation: str
    compliance: list[str] = field(default_factory=list)
    pillar: str = PILLAR
    product_alignment: str = "LS-122 ($129) / tool_262"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


RULES: dict[str, RuleSpec] = {
    "VPKI-001": RuleSpec(
        rule_id="VPKI-001",
        title="Online Root CA Issuing Leaf Certificates Directly",
        severity="CRITICAL",
        category="CA_HIERARCHY_ISOLATION",
        description=(
            "A Root CA mount directly exposes leaf certificate issuance roles instead of keeping "
            "the Root CA offline/isolated and delegating leaf issuance strictly to Intermediate CAs."
        ),
        remediation=(
            "Keep the Root CA offline or strictly isolated for signing Intermediate CSRs only; "
            "create dedicated Intermediate CA mounts (pki_int) for all workload leaf roles."
        ),
        compliance=("NIST SP 800-207", "SOC 2 CC6.1", "ISO 27001:2022 A.8.24", "PCI-DSS 4.0 Req 4.2", "FedRAMP SC-12"),
    ),
    "VPKI-002": RuleSpec(
        rule_id="VPKI-002",
        title="PKI Role Permits allow_any_name = true",
        severity="CRITICAL",
        category="SAN_DOMAIN_BOUNDARY",
        description=(
            "A Vault PKI role sets allow_any_name = true, permitting any authorized caller to "
            "mint trusted X.509 certificates for arbitrary corporate, SSO, or external domains."
        ),
        remediation=(
            "Set allow_any_name = false unconditionally on every PKI role and pin exact service "
            "namespaces under allowed_domains."
        ),
        compliance=("NIST SP 800-207", "SOC 2 CC6.1", "ISO 27001:2022 A.8.24", "PCI-DSS 4.0 Req 4.2", "FedRAMP IA-5"),
    ),
    "VPKI-003": RuleSpec(
        rule_id="VPKI-003",
        title="Unconstrained allowed_domains or Wildcard Glob Domain Abuse",
        severity="CRITICAL",
        category="SAN_DOMAIN_BOUNDARY",
        description=(
            "A PKI role omits allowed_domains, includes wildcard entries ('*'), uses a bare top-level "
            "domain, or combines allow_glob_domains = true with overly broad subdomain matching."
        ),
        remediation=(
            "Populate allowed_domains with narrow internal service zones (e.g., 'payments.svc.cluster.local'), "
            "disable allow_glob_domains, and restrict allow_subdomains strictly to isolated service zones."
        ),
        compliance=("NIST SP 800-207", "SOC 2 CC6.1", "ISO 27001:2022 A.8.24", "PCI-DSS 4.0 Req 4.2"),
    ),
    "VPKI-004": RuleSpec(
        rule_id="VPKI-004",
        title="Excessive Leaf Certificate TTL (> 72h) or Missing no_store Optimization",
        severity="HIGH",
        category="SHORT_LIVED_CERTIFICATES",
        description=(
            "A dynamic PKI leaf role configures max_ttl or ttl exceeding 72 hours (259200s) or "
            "stores high-volume short-lived leaf certificates in Vault storage (no_store = false) without justification."
        ),
        remediation=(
            "Enforce leaf certificate ttl <= 24h and max_ttl <= 72h for automated workload mTLS, "
            "and enable no_store = true for ephemeral high-churn service certificates."
        ),
        compliance=("NIST SP 800-207", "SOC 2 CC6.7", "ISO 27001:2022 A.8.24", "PCI-DSS 4.0 Req 4.2", "FedRAMP SC-12"),
    ),
    "VPKI-005": RuleSpec(
        rule_id="VPKI-005",
        title="Weak PKI Cryptographic Key Type, Key Bits, or Signature Algorithm",
        severity="HIGH",
        category="CRYPTOGRAPHIC_STRENGTH",
        description=(
            "A PKI CA or leaf role specifies RSA key_bits < 3072 (such as 2048 or 1024), "
            "ECDSA key_bits < 256, or deprecated SHA-1 signature hashes."
        ),
        remediation=(
            "Standardize on ECDSA P-256 (key_type='ec', key_bits=256), ECDSA P-384 (key_bits=384), "
            "Ed25519, or RSA >= 3072 bits with SHA-256/SHA-384 signatures."
        ),
        compliance=("SOC 2 CC6.7", "ISO 27001:2022 A.8.24", "PCI-DSS 4.0 Req 4.2", "HIPAA 164.312(e)", "FedRAMP SC-13"),
    ),
    "VPKI-006": RuleSpec(
        rule_id="VPKI-006",
        title="Permissive Bare Domain, Localhost, or IP SAN Issuance on PKI Role",
        severity="HIGH",
        category="SAN_DOMAIN_BOUNDARY",
        description=(
            "A workload PKI role sets allow_bare_domains = true, allow_localhost = true, "
            "or allows arbitrary IP SANs (allow_ip_sans = true) without strict network isolation."
        ),
        remediation=(
            "Set allow_bare_domains = false, allow_localhost = false, and allow_ip_sans = false "
            "on service PKI roles unless an explicitly segregated infrastructure role requires IP SANs."
        ),
        compliance=("NIST SP 800-207", "SOC 2 CC6.1", "ISO 27001:2022 A.8.24", "FedRAMP IA-5"),
    ),
    "VPKI-007": RuleSpec(
        rule_id="VPKI-007",
        title="Hostname Enforcement Disabled or Wildcard Certificates Permitted",
        severity="HIGH",
        category="SAN_DOMAIN_BOUNDARY",
        description=(
            "A PKI role sets enforce_hostnames = false or allow_wildcard_certificates = true, "
            "permitting malformed CN/SAN strings or broad wildcard certificates (*.prod.internal)."
        ),
        remediation=(
            "Enforce enforce_hostnames = true and allow_wildcard_certificates = false on all "
            "workload and microservice PKI roles."
        ),
        compliance=("NIST SP 800-207", "SOC 2 CC6.7", "ISO 27001:2022 A.8.24", "PCI-DSS 4.0 Req 4.2"),
    ),
    "VPKI-008": RuleSpec(
        rule_id="VPKI-008",
        title="Missing Key Usage / Extended Key Usage (EKU) Role Separation",
        severity="HIGH",
        category="CRYPTOGRAPHIC_STRENGTH",
        description=(
            "A PKI role enables code_signing_flag or email_protection_flag on server/workload roles, "
            "grants unconstrained ext_key_usage=['Any'], or omits explicit server_flag/client_flag scoping."
        ),
        remediation=(
            "Disable code_signing_flag and email_protection_flag on TLS roles, avoid 'Any' EKU, "
            "and explicitly bind ServerAuth/ClientAuth key_usage per workload identity role."
        ),
        compliance=("NIST SP 800-207", "SOC 2 CC6.1", "ISO 27001:2022 A.8.24", "FedRAMP IA-5"),
    ),
    "VPKI-009": RuleSpec(
        rule_id="VPKI-009",
        title="Missing or Misconfigured AIA Issuing Certificates, CRL, or OCSP URLs",
        severity="HIGH",
        category="REVOCATION_INFRASTRUCTURE",
        description=(
            "A Vault PKI mount omits issuing_certificates, crl_distribution_points, or ocsp_servers "
            "URLs, or references localhost/loopback endpoints unreachable by verifying clients."
        ),
        remediation=(
            "Configure resilient internal DNS URLs for issuing_certificates, crl_distribution_points, "
            "and ocsp_servers with Vault templated issuer paths (enable_templating = true)."
        ),
        compliance=("SOC 2 CC6.7", "ISO 27001:2022 A.8.24", "PCI-DSS 4.0 Req 4.2", "FedRAMP SC-17"),
    ),
    "VPKI-010": RuleSpec(
        rule_id="VPKI-010",
        title="Missing PKI Auto-Tidy Storage Hygiene Configuration",
        severity="HIGH",
        category="STORAGE_AND_AVAILABILITY",
        description=(
            "A Vault PKI mount lacks automated tidy (enabled = true, tidy_cert_store = true, "
            "tidy_revoked_certs = true) or sets an excessive safety_buffer, risking Raft storage OOM."
        ),
        remediation=(
            "Enable vault_pki_secret_backend_config_auto_tidy with enabled = true, "
            "tidy_cert_store = true, tidy_revoked_certs = true, tidy_expired_issuers = true, "
            "and safety_buffer <= 72h."
        ),
        compliance=("SOC 2 CC7.2", "ISO 27001:2022 A.8.6", "FedRAMP SC-5"),
    ),
    "VPKI-011": RuleSpec(
        rule_id="VPKI-011",
        title="CRL, Delta CRL, or OCSP Expiry and Availability Deficit",
        severity="MEDIUM",
        category="REVOCATION_INFRASTRUCTURE",
        description=(
            "A PKI mount sets crl_expiry > 72h, disables CRL generation without short-TTL/OCSP "
            "mitigation, disables delta CRLs on high-churn CAs, or sets ocsp_disable = true."
        ),
        remediation=(
            "Keep CRL expiry <= 72h (ideally 24h), enable delta CRLs (enable_delta = true) with "
            "auto_rebuild = true, and maintain OCSP responder availability."
        ),
        compliance=("SOC 2 CC6.7", "ISO 27001:2022 A.8.24", "PCI-DSS 4.0 Req 4.2", "FedRAMP SC-17"),
    ),
    "VPKI-012": RuleSpec(
        rule_id="VPKI-012",
        title="Vault ACME Protocol Hardening Deficit",
        severity="HIGH",
        category="ACME_AUTOMATION",
        description=(
            "Vault PKI enables ACME (enabled = true) with allowed_roles = ['*'], unrestricted "
            "default_directory_policy = 'sign-verbatim', or without External Account Binding (EAB)."
        ),
        remediation=(
            "Restrict ACME allowed_roles to explicit least-privilege roles, forbid 'sign-verbatim' "
            "default directory policies, and enforce eab_policy = 'always-required' for enterprise ACME."
        ),
        compliance=("NIST SP 800-207", "SOC 2 CC6.2", "ISO 27001:2022 A.8.5", "FedRAMP IA-5"),
    ),
    "VPKI-013": RuleSpec(
        rule_id="VPKI-013",
        title="Intermediate CA Rotation & Cross-Signing Governance Deficit",
        severity="HIGH",
        category="CA_LIFECYCLE_ROTATION",
        description=(
            "An Intermediate CA has <= 30 days until expiration without a staged cross-signed "
            "successor issuer, or configures an Intermediate CA TTL exceeding 5 years."
        ),
        remediation=(
            "Cap Intermediate CA lifetimes at <= 3-5 years and automate cross-signed issuer staging "
            "at least 90 days before expiration using Vault multi-issuer refs."
        ),
        compliance=("SOC 2 CC6.7", "ISO 27001:2022 A.8.24", "PCI-DSS 4.0 Req 4.2", "FedRAMP SC-12"),
    ),
    "VPKI-014": RuleSpec(
        rule_id="VPKI-014",
        title="Exportable CA Private Key Risk (exported vs internal / HSM KMS)",
        severity="HIGH",
        category="CA_KEY_PROTECTION",
        description=(
            "A Root or Intermediate CA generates keys using type = 'exported' instead of 'internal' "
            "or 'kms', exposing raw private key material to Vault API responses and Terraform state."
        ),
        remediation=(
            "Generate all Root and Intermediate CA keys using type = 'internal' (never leaving Vault "
            "barrier) or type = 'kms' backed by FIPS 140-3 Cloud KMS / PKCS#11 HSM."
        ),
        compliance=("SOC 2 CC6.1", "ISO 27001:2022 A.8.24", "PCI-DSS 4.0 Req 3.6", "HIPAA 164.312(a)", "FedRAMP SC-12"),
    ),
    "VPKI-015": RuleSpec(
        rule_id="VPKI-015",
        title="Over-Privileged Vault ACL Policy on PKI Mounts",
        severity="HIGH",
        category="PKI_ACCESS_CONTROL",
        description=(
            "A Vault HCL ACL policy grants broad wildcard access to pki*/root/*, pki*/intermediate/*, "
            "pki*/config/*, pki*/roles/*, or pki*/issue/* instead of pinning a single workload role."
        ),
        remediation=(
            "Grant workloads strictly ['create', 'update'] on 'pki_int/issue/<service-role>' "
            "and isolate PKI CA/config endpoints exclusively to quorum-governed CI pipelines."
        ),
        compliance=("NIST SP 800-207", "SOC 2 CC6.1", "ISO 27001:2022 A.8.2", "PCI-DSS 4.0 Req 7.2", "FedRAMP AC-6"),
    ),
}


def parse_duration_seconds(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return int(value)
    text = str(value).strip().strip('"').strip("'").lower()
    if not text:
        return None
    if text.isdigit():
        return int(text)
    unit_map = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800, "y": 31536000}
    matches = re.findall(r"(\d+)\s*([smhdwy])", text)
    if not matches:
        return None
    if "".join(f"{n}{u}" for n, u in matches) != re.sub(r"\s+", "", text):
        return None
    return sum(int(n) * unit_map[u] for n, u in matches)


def _strip_hcl_comments(text: str) -> str:
    out_lines: list[str] = []
    in_block = False
    for line in text.splitlines():
        chars: list[str] = []
        in_q = False
        i = 0
        n = len(line)
        while i < n:
            ch = line[i]
            if in_block:
                if ch == "*" and i + 1 < n and line[i + 1] == "/":
                    in_block = False
                    i += 2
                else:
                    i += 1
            elif in_q:
                chars.append(ch)
                if ch == '"' and (i == 0 or line[i - 1] != "\\"):
                    in_q = False
                i += 1
            else:
                if ch == '"':
                    in_q = True
                    chars.append(ch)
                    i += 1
                elif ch == "#":
                    break
                elif ch == "/" and i + 1 < n and line[i + 1] == "/":
                    break
                elif ch == "/" and i + 1 < n and line[i + 1] == "*":
                    in_block = True
                    i += 2
                else:
                    chars.append(ch)
                    i += 1
        out_lines.append("".join(chars))
    return "\n".join(out_lines)


def _extract_braced_blocks(text: str, header_pattern: str) -> list[tuple[re.Match[str], str, int]]:
    blocks: list[tuple[re.Match[str], str, int]] = []
    pattern = re.compile(header_pattern, re.MULTILINE)
    pos = 0
    while True:
        m = pattern.search(text, pos)
        if not m:
            break
        brace_idx = text.find("{", m.end() - 1)
        if brace_idx == -1:
            pos = m.end()
            continue
        depth = 0
        in_q = False
        i = brace_idx
        while i < len(text):
            ch = text[i]
            if ch == '"' and (i == 0 or text[i - 1] != "\\"):
                in_q = not in_q
            elif not in_q:
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 0:
                        body = text[brace_idx + 1 : i]
                        line_no = text.count("\n", 0, m.start()) + 1
                        blocks.append((m, body, line_no))
                        pos = i + 1
                        break
            i += 1
        else:
            break
    return blocks


def _hcl_scalar(body: str, key: str) -> str | None:
    m = re.search(rf'\b{re.escape(key)}\s*=\s*("[^"]*"|[^\s\n#]+)', body)
    return m.group(1).strip().strip('"') if m else None


def _hcl_bool(body: str, key: str) -> bool | None:
    val = _hcl_scalar(body, key)
    if val is None:
        return None
    if val.lower() in ("true", "1"):
        return True
    if val.lower() in ("false", "0"):
        return False
    return None


def _hcl_int(body: str, key: str) -> int | None:
    val = _hcl_scalar(body, key)
    if val is None:
        return None
    try:
        return int(val)
    except ValueError:
        return None


def _hcl_list(body: str, key: str) -> list[str] | None:
    m = re.search(rf"\b{re.escape(key)}\s*=\s*\[([^\]]*)\]", body, re.DOTALL)
    if not m:
        return None
    return re.findall(r'"([^"]*)"', m.group(1))


def _make_finding(rule_id: str, file_path: str, line: int, resource: str, evidence: str) -> Finding:
    spec = RULES[rule_id]
    return Finding(
        rule_id=spec.rule_id,
        title=spec.title,
        severity=spec.severity,
        category=spec.category,
        file_path=file_path,
        line=max(1, line),
        resource=resource,
        evidence=evidence,
        remediation=spec.remediation,
        compliance=list(spec.compliance),
        pillar=PILLAR,
        product_alignment=spec.product_alignment,
    )


def _is_weak_key(key_type: str | None, key_bits: int | None, sig_bits: int | None = None, sig_alg: str | None = None) -> str | None:
    kt = (key_type or "rsa").lower()
    if sig_alg and "sha1" in sig_alg.lower():
        return f"deprecated signature algorithm '{sig_alg}'"
    if sig_bits is not None and sig_bits < 256:
        return f"weak signature_bits={sig_bits} (< 256)"
    if kt == "rsa":
        if key_bits is not None and key_bits < 3072:
            return f"RSA key_bits={key_bits} (< 3072)"
    elif kt == "ec":
        if key_bits is not None and key_bits < 256:
            return f"ECDSA key_bits={key_bits} (< 256)"
    elif kt == "any":
        return "key_type='any' allows weak caller-supplied keys"
    elif kt not in ("ed25519", "ec", "rsa"):
        return f"unsupported/unverified key_type='{kt}'"
    return None


def _is_root_mount(backend: str | None) -> bool:
    b = (backend or "").lower()
    return bool(re.search(r"(^|[_/-])root($|[_/-])", b)) or b == "pki_root" or b == "root_pki"


def _evaluate_pki_role_dict(role: dict[str, Any], res_id: str, file_path: str, line: int, findings: list[Finding]) -> None:
    backend = str(role.get("backend", role.get("mount", "")))
    # VPKI-001: Leaf role on root mount
    if _is_root_mount(backend) or role.get("is_root_ca") is True:
        findings.append(
            _make_finding(
                "VPKI-001",
                file_path,
                line,
                res_id,
                f"Leaf issuance role bound directly to Root CA backend '{backend or 'root'}'",
            )
        )

    # VPKI-002: allow_any_name
    if role.get("allow_any_name") is True:
        findings.append(
            _make_finding("VPKI-002", file_path, line, res_id, "PKI role sets allow_any_name = true")
        )

    # VPKI-003: allowed_domains & glob abuse
    domains = role.get("allowed_domains")
    allow_glob = role.get("allow_glob_domains") is True
    allow_sub = role.get("allow_subdomains") is True
    if not role.get("allow_any_name"):
        if not domains or not isinstance(domains, list):
            findings.append(
                _make_finding("VPKI-003", file_path, line, res_id, "PKI role omits allowed_domains list")
            )
        else:
            bad_doms = [d for d in domains if d.strip() in ("*", ".*", "") or "." not in d.strip().strip("*")]
            if bad_doms:
                findings.append(
                    _make_finding("VPKI-003", file_path, line, res_id, f"Overly broad or wildcard allowed_domains={bad_doms}")
                )
            elif allow_glob and allow_sub:
                findings.append(
                    _make_finding(
                        "VPKI-003",
                        file_path,
                        line,
                        res_id,
                        "Combines allow_glob_domains=true with allow_subdomains=true expanding SAN spoofing surface",
                    )
                )

    # VPKI-004: Leaf TTL <= 72h & no_store
    ttl_s = parse_duration_seconds(role.get("ttl"))
    max_ttl_s = parse_duration_seconds(role.get("max_ttl"))
    no_store = role.get("no_store")
    high_churn = role.get("high_churn") is True
    ttl_issues: list[str] = []
    if max_ttl_s is not None and max_ttl_s > MAX_LEAF_TTL_SECONDS:
        ttl_issues.append(f"max_ttl={max_ttl_s}s exceeds 72h ({MAX_LEAF_TTL_SECONDS}s)")
    if ttl_s is not None and ttl_s > MAX_LEAF_TTL_SECONDS:
        ttl_issues.append(f"ttl={ttl_s}s exceeds 72h ({MAX_LEAF_TTL_SECONDS}s)")
    if high_churn and no_store is not True:
        ttl_issues.append("high_churn role leaves no_store=false (Vault storage bloat risk)")
    if ttl_issues:
        findings.append(_make_finding("VPKI-004", file_path, line, res_id, "; ".join(ttl_issues)))

    # VPKI-005: Key strength
    weak = _is_weak_key(
        role.get("key_type"),
        role.get("key_bits"),
        role.get("signature_bits"),
        role.get("signature_algorithm"),
    )
    if weak:
        findings.append(_make_finding("VPKI-005", file_path, line, res_id, weak))

    # VPKI-006: allow_bare_domains / allow_localhost / allow_ip_sans
    san_issues: list[str] = []
    if role.get("allow_bare_domains") is True:
        san_issues.append("allow_bare_domains=true")
    if role.get("allow_localhost") is True:
        san_issues.append("allow_localhost=true")
    if role.get("allow_ip_sans") is True:
        san_issues.append("allow_ip_sans=true")
    if san_issues:
        findings.append(_make_finding("VPKI-006", file_path, line, res_id, "; ".join(san_issues)))

    # VPKI-007: enforce_hostnames & allow_wildcard_certificates
    host_issues: list[str] = []
    if role.get("enforce_hostnames") is False:
        host_issues.append("enforce_hostnames=false")
    if role.get("allow_wildcard_certificates") is True:
        host_issues.append("allow_wildcard_certificates=true")
    if host_issues:
        findings.append(_make_finding("VPKI-007", file_path, line, res_id, "; ".join(host_issues)))

    # VPKI-008: EKU / Key usage separation
    eku = role.get("ext_key_usage") or []
    eku_lower = {str(x).lower() for x in eku} if isinstance(eku, list) else set()
    eku_issues: list[str] = []
    if role.get("code_signing_flag") is True:
        eku_issues.append("code_signing_flag=true on TLS role")
    if role.get("email_protection_flag") is True:
        eku_issues.append("email_protection_flag=true on TLS role")
    if "any" in eku_lower:
        eku_issues.append("ext_key_usage contains 'Any'")
    if role.get("server_flag") is False and role.get("client_flag") is False and not eku_lower:
        eku_issues.append("missing explicit server_flag/client_flag or ext_key_usage")
    if eku_issues:
        findings.append(_make_finding("VPKI-008", file_path, line, res_id, "; ".join(eku_issues)))


def _audit_pki_policy_hcl(cleaned: str, policy_name: str, file_path: str, base_line: int, findings: list[Finding]) -> None:
    """Detect VPKI-015 over-privileged PKI ACL paths."""
    blocks = _extract_braced_blocks(cleaned, r'path\s+"([^"]+)"\s*\{')
    for m, body, rel_line in blocks:
        raw_p = m.group(1).strip()
        p = raw_p.lstrip("/")
        caps = {c.lower() for c in (_hcl_list(body, "capabilities") or [])}
        if caps == {"deny"}:
            continue
        if not re.match(r"^pki[^/]*/", p):
            continue
        dangerous_pki = bool(
            re.match(r"^pki[^/]*/(\*|root/|intermediate/|config/|roles/\*|issue/\*|sign/\*)", p)
        )
        if dangerous_pki and (caps & {"create", "update", "delete", "sudo", "root", "read"}):
            # Allow read-only CA/CRL endpoints
            if p.endswith(("/ca", "/ca/pem", "/ca_chain", "/crl", "/crl/pem")) and caps <= {"read"}:
                continue
            findings.append(
                _make_finding(
                    "VPKI-015",
                    file_path,
                    base_line + rel_line - 1,
                    f"policy:{policy_name}[{raw_p}]",
                    f"Over-privileged PKI ACL path '{raw_p}' with capabilities {sorted(caps)}",
                )
            )


def _audit_terraform_pki_hcl(cleaned: str, file_path: str, findings: list[Finding]) -> None:
    resources = _extract_braced_blocks(cleaned, r'resource\s+"(vault_pki_[^"]+|vault_policy)"\s+"([^"]+)"\s*\{')
    for m, body, line_no in resources:
        rtype = m.group(1)
        rname = m.group(2)
        res_id = f"{rtype}.{rname}"

        if rtype == "vault_policy":
            pname = _hcl_scalar(body, "name") or rname
            heredoc = re.search(r"policy\s*=\s*<<-?([A-Za-z0-9_]+)\s*\n(.*?)\n\s*\1", body, re.DOTALL)
            if heredoc:
                offset = body[: heredoc.start(2)].count("\n")
                _audit_pki_policy_hcl(heredoc.group(2), pname, file_path, line_no + offset, findings)

        elif rtype == "vault_pki_secret_backend_role":
            role_dict: dict[str, Any] = {
                "backend": _hcl_scalar(body, "backend") or "",
                "allow_any_name": _hcl_bool(body, "allow_any_name"),
                "allowed_domains": _hcl_list(body, "allowed_domains"),
                "allow_glob_domains": _hcl_bool(body, "allow_glob_domains"),
                "allow_subdomains": _hcl_bool(body, "allow_subdomains"),
                "allow_bare_domains": _hcl_bool(body, "allow_bare_domains"),
                "allow_localhost": _hcl_bool(body, "allow_localhost"),
                "allow_ip_sans": _hcl_bool(body, "allow_ip_sans"),
                "enforce_hostnames": _hcl_bool(body, "enforce_hostnames"),
                "allow_wildcard_certificates": _hcl_bool(body, "allow_wildcard_certificates"),
                "ttl": _hcl_scalar(body, "ttl"),
                "max_ttl": _hcl_scalar(body, "max_ttl"),
                "no_store": _hcl_bool(body, "no_store"),
                "key_type": _hcl_scalar(body, "key_type"),
                "key_bits": _hcl_int(body, "key_bits"),
                "signature_bits": _hcl_int(body, "signature_bits"),
                "code_signing_flag": _hcl_bool(body, "code_signing_flag"),
                "email_protection_flag": _hcl_bool(body, "email_protection_flag"),
                "server_flag": _hcl_bool(body, "server_flag"),
                "client_flag": _hcl_bool(body, "client_flag"),
                "ext_key_usage": _hcl_list(body, "ext_key_usage"),
            }
            _evaluate_pki_role_dict(role_dict, res_id, file_path, line_no, findings)

        elif rtype in ("vault_pki_secret_backend_root_cert", "vault_pki_secret_backend_intermediate_cert_request"):
            ca_type = (_hcl_scalar(body, "type") or "").lower()
            if ca_type == "exported":
                findings.append(
                    _make_finding(
                        "VPKI-014",
                        file_path,
                        line_no,
                        res_id,
                        f"{rtype} uses type = 'exported' exposing CA private key material",
                    )
                )
            weak = _is_weak_key(_hcl_scalar(body, "key_type"), _hcl_int(body, "key_bits"))
            if weak:
                findings.append(_make_finding("VPKI-005", file_path, line_no, res_id, weak))
            ttl_s = parse_duration_seconds(_hcl_scalar(body, "ttl"))
            if rtype == "vault_pki_secret_backend_intermediate_cert_request" and ttl_s and ttl_s > MAX_INTERMEDIATE_TTL_SECONDS:
                findings.append(
                    _make_finding(
                        "VPKI-013",
                        file_path,
                        line_no,
                        res_id,
                        f"Intermediate CA TTL ({ttl_s}s) exceeds 5-year rotation ceiling",
                    )
                )

        elif rtype == "vault_pki_secret_backend_root_sign_intermediate":
            ttl_s = parse_duration_seconds(_hcl_scalar(body, "ttl"))
            if ttl_s and ttl_s > MAX_INTERMEDIATE_TTL_SECONDS:
                findings.append(
                    _make_finding(
                        "VPKI-013",
                        file_path,
                        line_no,
                        res_id,
                        f"Signed Intermediate CA TTL ({ttl_s}s) exceeds 5-year ceiling",
                    )
                )

        elif rtype == "vault_pki_secret_backend_config_urls":
            issuing = _hcl_list(body, "issuing_certificates") or []
            crl = _hcl_list(body, "crl_distribution_points") or []
            ocsp = _hcl_list(body, "ocsp_servers") or []
            all_urls = issuing + crl + ocsp
            issues: list[str] = []
            if not issuing:
                issues.append("missing issuing_certificates")
            if not crl:
                issues.append("missing crl_distribution_points")
            if not ocsp:
                issues.append("missing ocsp_servers")
            if any("localhost" in u or "127.0.0.1" in u for u in all_urls):
                issues.append("AIA/CRL/OCSP references unreachable localhost/127.0.0.1")
            if issues:
                findings.append(_make_finding("VPKI-009", file_path, line_no, res_id, "; ".join(issues)))

        elif rtype == "vault_pki_secret_backend_config_auto_tidy":
            enabled = _hcl_bool(body, "enabled")
            tidy_cert = _hcl_bool(body, "tidy_cert_store")
            tidy_rev = _hcl_bool(body, "tidy_revoked_certs")
            safety = parse_duration_seconds(_hcl_scalar(body, "safety_buffer"))
            issues = []
            if enabled is not True:
                issues.append("auto_tidy enabled != true")
            if tidy_cert is not True:
                issues.append("tidy_cert_store != true")
            if tidy_rev is not True:
                issues.append("tidy_revoked_certs != true")
            if safety is not None and safety > MAX_LEAF_TTL_SECONDS:
                issues.append(f"safety_buffer={safety}s exceeds 72h")
            if issues:
                findings.append(_make_finding("VPKI-010", file_path, line_no, res_id, "; ".join(issues)))

        elif rtype == "vault_pki_secret_backend_crl_config":
            expiry = parse_duration_seconds(_hcl_scalar(body, "expiry"))
            disable = _hcl_bool(body, "disable")
            enable_delta = _hcl_bool(body, "enable_delta")
            ocsp_disable = _hcl_bool(body, "ocsp_disable")
            issues = []
            if disable is True:
                issues.append("CRL generation disabled (disable = true)")
            if expiry is not None and expiry > MAX_CRL_EXPIRY_SECONDS:
                issues.append(f"CRL expiry={expiry}s exceeds 72h")
            if enable_delta is False:
                issues.append("delta CRL disabled (enable_delta = false)")
            if ocsp_disable is True:
                issues.append("OCSP disabled (ocsp_disable = true)")
            if issues:
                findings.append(_make_finding("VPKI-011", file_path, line_no, res_id, "; ".join(issues)))

        elif rtype == "vault_pki_secret_backend_config_acme":
            enabled = _hcl_bool(body, "enabled")
            allowed_roles = _hcl_list(body, "allowed_roles") or []
            default_dir = (_hcl_scalar(body, "default_directory_policy") or "").lower()
            eab = (_hcl_scalar(body, "eab_policy") or "").lower()
            if enabled is True:
                issues = []
                if not allowed_roles or "*" in allowed_roles:
                    issues.append("ACME allowed_roles missing or wildcard '*'")
                if default_dir == "sign-verbatim":
                    issues.append("default_directory_policy='sign-verbatim' bypasses role constraints")
                if eab != "always-required":
                    issues.append(f"eab_policy='{eab or 'not-required'}' (require 'always-required')")
                if issues:
                    findings.append(_make_finding("VPKI-012", file_path, line_no, res_id, "; ".join(issues)))


def audit_hcl_text(content: str, file_path: str) -> list[Finding]:
    findings: list[Finding] = []
    cleaned = _strip_hcl_comments(content)
    if re.search(r'^\s*path\s+"[^"]+"\s*\{', cleaned, re.MULTILINE):
        _audit_pki_policy_hcl(cleaned, Path(file_path).stem, file_path, 1, findings)
    if 'resource "vault_' in cleaned:
        _audit_terraform_pki_hcl(cleaned, file_path, findings)
    return findings


def audit_json_data(data: Any, file_path: str) -> list[Finding]:
    findings: list[Finding] = []
    if not isinstance(data, dict):
        return findings

    # 1. PKI Roles (VPKI-001..008)
    roles = data.get("pki_roles") or []
    if isinstance(roles, list):
        for idx, role in enumerate(roles, start=1):
            if isinstance(role, dict):
                rname = str(role.get("name", f"pki_role_{idx}"))
                _evaluate_pki_role_dict(role, f"pki_role:{rname}", file_path, idx, findings)

    # 2. PKI Issuers / CAs (VPKI-001, VPKI-005, VPKI-013, VPKI-014)
    issuers = data.get("pki_issuers") or data.get("pki_cas") or []
    if isinstance(issuers, list):
        for idx, ca in enumerate(issuers, start=1):
            if not isinstance(ca, dict):
                continue
            cname = str(ca.get("name", f"ca_{idx}"))
            tier = str(ca.get("tier", "intermediate")).lower()
            if tier == "root" and ca.get("online_leaf_issuance") is True:
                findings.append(
                    _make_finding("VPKI-001", file_path, idx, f"pki_ca:{cname}", "Online Root CA issues leaf certificates directly")
                )
            if str(ca.get("key_generation_type", ca.get("type", "internal"))).lower() == "exported":
                findings.append(
                    _make_finding("VPKI-014", file_path, idx, f"pki_ca:{cname}", "CA private key generated as 'exported'")
                )
            weak = _is_weak_key(ca.get("key_type"), ca.get("key_bits"), ca.get("signature_bits"), ca.get("signature_algorithm"))
            if weak:
                findings.append(_make_finding("VPKI-005", file_path, idx, f"pki_ca:{cname}", weak))
            days_left = ca.get("days_until_expiry")
            has_cross = ca.get("cross_signed_successor") is True
            ttl_s = parse_duration_seconds(ca.get("ttl"))
            if tier == "intermediate":
                if isinstance(days_left, (int, float)) and days_left <= 30 and not has_cross:
                    findings.append(
                        _make_finding(
                            "VPKI-013",
                            file_path,
                            idx,
                            f"pki_ca:{cname}",
                            f"Intermediate CA expires in {days_left} days with no cross-signed successor staged",
                        )
                    )
                elif ttl_s and ttl_s > MAX_INTERMEDIATE_TTL_SECONDS:
                    findings.append(
                        _make_finding(
                            "VPKI-013",
                            file_path,
                            idx,
                            f"pki_ca:{cname}",
                            f"Intermediate CA lifetime ({ttl_s}s) exceeds 5-year policy ceiling",
                        )
                    )

    # 3. PKI Mount Configs (VPKI-009, VPKI-010, VPKI-011, VPKI-012)
    mounts = data.get("pki_mounts") or []
    if isinstance(mounts, list):
        for idx, mnt in enumerate(mounts, start=1):
            if not isinstance(mnt, dict):
                continue
            mname = str(mnt.get("mount", f"pki_mount_{idx}"))
            # VPKI-009 URLs
            urls = mnt.get("urls")
            if isinstance(urls, dict):
                issuing = urls.get("issuing_certificates") or []
                crl = urls.get("crl_distribution_points") or []
                ocsp = urls.get("ocsp_servers") or []
                issues: list[str] = []
                if not issuing:
                    issues.append("missing issuing_certificates")
                if not crl:
                    issues.append("missing crl_distribution_points")
                if not ocsp:
                    issues.append("missing ocsp_servers")
                if any("localhost" in str(u) or "127.0.0.1" in str(u) for u in (issuing + crl + ocsp)):
                    issues.append("loopback URL configured")
                if issues:
                    findings.append(_make_finding("VPKI-009", file_path, idx, f"pki_mount:{mname}", "; ".join(issues)))

            # VPKI-010 Auto-Tidy
            tidy = mnt.get("auto_tidy")
            if isinstance(tidy, dict):
                issues = []
                if tidy.get("enabled") is not True:
                    issues.append("auto_tidy.enabled != true")
                if tidy.get("tidy_cert_store") is not True:
                    issues.append("tidy_cert_store != true")
                if tidy.get("tidy_revoked_certs") is not True:
                    issues.append("tidy_revoked_certs != true")
                sb = parse_duration_seconds(tidy.get("safety_buffer"))
                if sb is not None and sb > MAX_LEAF_TTL_SECONDS:
                    issues.append(f"safety_buffer={sb}s > 72h")
                if issues:
                    findings.append(_make_finding("VPKI-010", file_path, idx, f"pki_mount:{mname}", "; ".join(issues)))

            # VPKI-011 CRL / OCSP
            crl_cfg = mnt.get("crl_config")
            if isinstance(crl_cfg, dict):
                issues = []
                if crl_cfg.get("disable") is True:
                    issues.append("CRL disabled")
                exp = parse_duration_seconds(crl_cfg.get("expiry"))
                if exp is not None and exp > MAX_CRL_EXPIRY_SECONDS:
                    issues.append(f"crl_expiry={exp}s > 72h")
                if crl_cfg.get("enable_delta") is False:
                    issues.append("delta CRL disabled")
                if crl_cfg.get("ocsp_disable") is True:
                    issues.append("OCSP disabled")
                if issues:
                    findings.append(_make_finding("VPKI-011", file_path, idx, f"pki_mount:{mname}", "; ".join(issues)))

            # VPKI-012 ACME
            acme = mnt.get("acme")
            if isinstance(acme, dict) and acme.get("enabled") is True:
                issues = []
                aroles = acme.get("allowed_roles") or []
                if not aroles or "*" in aroles:
                    issues.append("ACME allowed_roles missing or wildcard")
                if str(acme.get("default_directory_policy", "")).lower() == "sign-verbatim":
                    issues.append("default_directory_policy='sign-verbatim'")
                if str(acme.get("eab_policy", "")).lower() != "always-required":
                    issues.append("ACME missing eab_policy='always-required'")
                if issues:
                    findings.append(_make_finding("VPKI-012", file_path, idx, f"pki_mount:{mname}", "; ".join(issues)))

    # 4. PKI Policies in JSON (VPKI-015)
    policies = data.get("pki_policies") or data.get("vault_policies") or []
    if isinstance(policies, list):
        for idx, pol in enumerate(policies, start=1):
            if isinstance(pol, dict) and isinstance(pol.get("hcl"), str):
                _audit_pki_policy_hcl(pol["hcl"], str(pol.get("name", f"pol_{idx}")), file_path, idx, findings)

    return findings


def audit_file(path: Path) -> list[Finding]:
    suffix = path.suffix.lower()
    text = path.read_text(encoding="utf-8", errors="replace")
    if suffix in (".hcl", ".tf"):
        return audit_hcl_text(text, str(path))
    if suffix == ".json":
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            return []
        return audit_json_data(data, str(path))
    return []


def audit_target(target: Path) -> list[Finding]:
    if not target.exists():
        raise FileNotFoundError(f"Target path does not exist: {target}")
    files = [target] if target.is_file() else sorted(
        p for p in target.rglob("*") if p.is_file() and p.suffix.lower() in (".hcl", ".tf", ".json")
    )
    findings: list[Finding] = []
    for f in files:
        findings.extend(audit_file(f))
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="HashiCorp Vault Dynamic PKI & Chain Lifecycle Auditor (VPKI-001..015)")
    parser.add_argument("--target", required=True, help="File or directory containing PKI .tf, .hcl, or .json files")
    parser.add_argument("--json", dest="json_out", help="Optional path to write JSON report")
    parser.add_argument("--fail-on", default="HIGH", choices=list(SEVERITY_ORDER.keys()), help="Fail-closed severity threshold")
    args = parser.parse_args(argv)

    target = Path(args.target)
    if not target.exists():
        print(f"[ERROR] Target path not found: {target}", file=sys.stderr)
        return 2

    findings = audit_target(target)
    report = {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "pillar": PILLAR,
        "product_alignment": "LS-122 ($129) / LS-115 ($799) / tool_262",
        "target": str(target),
        "finding_count": len(findings),
        "findings": [f.to_dict() for f in findings],
    }
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    else:
        print(json.dumps(report, indent=2))

    threshold = SEVERITY_ORDER[args.fail_on]
    if any(SEVERITY_ORDER.get(f.severity, 0) >= threshold for f in findings):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
