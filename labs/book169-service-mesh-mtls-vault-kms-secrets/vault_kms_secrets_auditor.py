#!/usr/bin/env python3
"""HashiCorp Vault, Multi-Cloud KMS, and Kubernetes Secrets Static Auditor.

Zero-dependency Python 3.11+ deterministic security auditor implementing
20 rules (VKMS-001 through VKMS-020) across HashiCorp Vault HCL policies,
Vault server/auth/transit configs, AWS/GCP/Azure KMS Terraform/JSON,
ExternalSecrets Operator manifests, and Kubernetes etcd EncryptionConfiguration.

Part of Book169_EN: Service Mesh mTLS & Vault/KMS Secrets Architecture.
Ecosystem alignment: LS-92 (VaultSecretsLifecycleGuard Pro) & tool_182.
"""

from __future__ import annotations

from pathlib import Path
import re
from typing import Iterable

from service_mesh_mtls_auditor import (
    AuditFinding,
    AuditRule,
    _extract_kind,
    _find_all_lines,
    _find_line,
    _parse_duration_to_hours,
    _split_yaml_documents,
    _strip_comment,
    sort_findings,
)

VAULT_KMS_RULES: dict[str, AuditRule] = {
    "VKMS-001": AuditRule(
        rule_id="VKMS-001",
        title="Vault HCL Policy Grants Wildcard Root or Secret Path Access",
        severity="CRITICAL",
        category="vault-policy",
        description=(
            "Vault HCL policy grants broad wildcard path access (e.g. path \"*\", "
            "path \"/*\", or path \"sys/*\"), violating least-privilege isolation."
        ),
        remediation="Scope Vault paths to exact application mount/environment prefixes.",
        references=("LS-92", "tool_182", "HashiCorp Vault Policy Hardening"),
    ),
    "VKMS-002": AuditRule(
        rule_id="VKMS-002",
        title="Vault HCL Policy Grants 'sudo' Capability",
        severity="CRITICAL",
        category="vault-policy",
        description=(
            "Vault policy grants the privileged 'sudo' capability, enabling root-equivalent "
            "mutations on protected sys/* and auth/* endpoints."
        ),
        remediation="Remove 'sudo' from application and operator policies; restrict to break-glass.",
        references=("LS-92", "tool_182"),
    ),
    "VKMS-003": AuditRule(
        rule_id="VKMS-003",
        title="Vault Root Token Exposure or Root Policy Assignment",
        severity="CRITICAL",
        category="vault-auth",
        description=(
            "Configuration assigns the 'root' policy to an auth role/entity or embeds "
            "a hardcoded Vault token (hvs.*, s.*, VAULT_TOKEN)."
        ),
        remediation="Revoke root tokens post-bootstrap and authenticate via workload OIDC/K8s auth.",
        references=("LS-92", "CWE-798"),
    ),
    "VKMS-004": AuditRule(
        rule_id="VKMS-004",
        title="Vault AppRole Weak SecretID Usage Limit or Missing CIDR Binding",
        severity="HIGH",
        category="vault-auth",
        description=(
            "AppRole permits unlimited SecretID uses (secret_id_num_uses = 0), disables "
            "bind_secret_id, or uses 0.0.0.0/0 CIDR binding."
        ),
        remediation="Set bind_secret_id = true, secret_id_num_uses = 1, and restrict secret_id_bound_cidrs.",
        references=("LS-92", "tool_182"),
    ),
    "VKMS-005": AuditRule(
        rule_id="VKMS-005",
        title="Vault Kubernetes Auth Role Wildcard ServiceAccount or Namespace",
        severity="CRITICAL",
        category="vault-auth",
        description=(
            "Vault Kubernetes Auth role binds wildcard '*' service accounts or namespaces, "
            "allowing any pod in the cluster to mint secrets."
        ),
        remediation="Pin explicit bound_service_account_names and bound_service_account_namespaces.",
        references=("LS-92", "tool_182"),
    ),
    "VKMS-006": AuditRule(
        rule_id="VKMS-006",
        title="Vault JWT/OIDC/SPIFFE Auth Role Missing Audience or Claim Pinning",
        severity="HIGH",
        category="vault-auth",
        description=(
            "Vault JWT/OIDC auth role omits bound_audiences or accepts wildcard bound_subject, "
            "exposing token exchange to confused-deputy attacks."
        ),
        remediation="Pin explicit bound_audiences, bound_subject, or strict bound_claims.",
        references=("LS-92",),
    ),
    "VKMS-007": AuditRule(
        rule_id="VKMS-007",
        title="Vault Token or Dynamic Secrets Lease TTL Exceeds 24 Hours",
        severity="HIGH",
        category="vault-lifecycle",
        description=(
            "Vault auth role or dynamic secrets backend sets token_ttl / token_max_ttl / "
            "max_ttl above 24 hours, widening credential theft blast radius."
        ),
        remediation="Constrain token_ttl <= 1h and token_max_ttl <= 24h with automatic renewal.",
        references=("LS-92",),
    ),
    "VKMS-008": AuditRule(
        rule_id="VKMS-008",
        title="Vault Transit Key Configured as Exportable or Plaintext Backup Enabled",
        severity="CRITICAL",
        category="vault-transit",
        description=(
            "Vault Transit encryption key sets exportable = true or allow_plaintext_backup = true, "
            "allowing raw key material exfiltration out of the cryptographic boundary."
        ),
        remediation="Set exportable = false and allow_plaintext_backup = false on all Transit keys.",
        references=("LS-92", "CWE-320"),
    ),
    "VKMS-009": AuditRule(
        rule_id="VKMS-009",
        title="Vault Transit Key Weak Cipher or Convergent Encryption Misconfiguration",
        severity="MEDIUM",
        category="vault-transit",
        description=(
            "Vault Transit key uses weak algorithm (aes128-gcm96 / rsa-2048 for root signing) "
            "or sets auto_rotate_period = 0 / convergent_encryption without derivation."
        ),
        remediation="Use aes256-gcm96 or chacha20-poly1305 and configure auto_rotate_period <= 90d.",
        references=("LS-92",),
    ),
    "VKMS-010": AuditRule(
        rule_id="VKMS-010",
        title="Vault Server TLS Disabled, Memory Lock Disabled, or Audit Device Missing",
        severity="CRITICAL",
        category="vault-server",
        description=(
            "Vault server config disables listener TLS (tls_disable = true/1) or disables "
            "audit logging, exposing plaintext tokens and eliminating forensic visibility."
        ),
        remediation="Enforce TLS 1.3 on all listeners, enable mlock where supported, and enable audit devices.",
        references=("LS-92", "tool_182"),
    ),
    "VKMS-011": AuditRule(
        rule_id="VKMS-011",
        title="AWS KMS Customer Managed Key Automatic Rotation Disabled",
        severity="HIGH",
        category="aws-kms",
        description=(
            "Terraform aws_kms_key sets enable_key_rotation = false or omits automatic "
            "cryptographic key rotation."
        ),
        remediation="Set enable_key_rotation = true (and rotation_period_in_days <= 365).",
        references=("LS-92", "CIS AWS Benchmark"),
    ),
    "VKMS-012": AuditRule(
        rule_id="VKMS-012",
        title="AWS KMS Key Policy Allows Wildcard Principal or Unscoped kms:*",
        severity="CRITICAL",
        category="aws-kms",
        description=(
            "KMS key policy grants Principal '*' or AWS '*' without restrictive Condition "
            "clauses, permitting cross-account decryption or key takeover."
        ),
        remediation="Pin explicit IAM role ARNs in Principal and scope kms actions with Condition keys.",
        references=("LS-92", "tool_182"),
    ),
    "VKMS-013": AuditRule(
        rule_id="VKMS-013",
        title="AWS KMS Key Deletion Window Too Short (< 14 Days)",
        severity="MEDIUM",
        category="aws-kms",
        description=(
            "aws_kms_key configures deletion_window_in_days below 14 days, increasing "
            "risk of irreversible crypto-shredding from accidental or malicious deletion."
        ),
        remediation="Set deletion_window_in_days = 30 (minimum 14 days for production keys).",
        references=("LS-92",),
    ),
    "VKMS-014": AuditRule(
        rule_id="VKMS-014",
        title="GCP Cloud KMS Missing Rotation, Software Protection, or Public IAM",
        severity="HIGH",
        category="gcp-kms",
        description=(
            "GCP Cloud KMS crypto key lacks <= 90d rotation_period, uses SOFTWARE "
            "protection_level on sensitive keys, or grants allUsers/allAuthenticatedUsers."
        ),
        remediation="Use protection_level = \"HSM\", rotation_period <= 7776000s, and scoped IAM members.",
        references=("LS-92",),
    ),
    "VKMS-015": AuditRule(
        rule_id="VKMS-015",
        title="Azure Key Vault Missing Purge Protection, Short Soft-Delete, or Public ACL",
        severity="HIGH",
        category="azure-kms",
        description=(
            "azurerm_key_vault disables purge_protection_enabled, sets soft_delete_retention_days "
            "< 30, disables RBAC authorization, or allows public network_acls default_action = Allow."
        ),
        remediation="Enable purge_protection_enabled = true, RBAC, soft_delete >= 90d, and network Deny.",
        references=("LS-92",),
    ),
    "VKMS-016": AuditRule(
        rule_id="VKMS-016",
        title="Vault KMS Auto-Unseal Uses Hardcoded Static Cloud Credentials",
        severity="HIGH",
        category="kms-unseal",
        description=(
            "Vault seal block embeds static AWS/GCP/Azure access keys or client secrets "
            "instead of using IAM instance profiles, IRSA, or Workload Identity."
        ),
        remediation="Remove static keys from seal stanzas and authenticate via cloud Workload Identity.",
        references=("LS-92",),
    ),
    "VKMS-017": AuditRule(
        rule_id="VKMS-017",
        title="ExternalSecrets SecretStore Uses Static Token or Insecure TLS",
        severity="HIGH",
        category="k8s-eso",
        description=(
            "SecretStore or ClusterSecretStore authenticates to Vault/KMS using a static "
            "tokenSecretRef or disables TLS certificate verification."
        ),
        remediation="Use kubernetes/jwt auth in SecretStore and pin caBundle/caProvider.",
        references=("LS-92", "tool_182"),
    ),
    "VKMS-018": AuditRule(
        rule_id="VKMS-018",
        title="ExternalSecret Plaintext Fallback, Disabled Refresh, or Unencrypted Secret Sync",
        severity="CRITICAL",
        category="k8s-eso",
        description=(
            "ExternalSecret disables rotation (refreshInterval: \"0\"), writes secret data "
            "to plaintext ConfigMap, or sets insecure fallback defaults."
        ),
        remediation="Configure refreshInterval <= 1h, use Secret targets with CSI tmpfs where possible.",
        references=("LS-92",),
    ),
    "VKMS-019": AuditRule(
        rule_id="VKMS-019",
        title="Hardcoded Static Credential or Private Key Embedded in IaC/Manifest",
        severity="CRITICAL",
        category="secrets-hygiene",
        description=(
            "Hardcoded AWS access key, PEM private key, or plaintext password literal "
            "detected in configuration files."
        ),
        remediation="Eliminate static secrets from Git; fetch ephemeral credentials from Vault/KMS.",
        references=("LS-92", "CWE-798"),
    ),
    "VKMS-020": AuditRule(
        rule_id="VKMS-020",
        title="Kubernetes etcd EncryptionConfiguration Plaintext Identity First or Legacy CBC",
        severity="HIGH",
        category="k8s-etcd-kms",
        description=(
            "Kubernetes EncryptionConfiguration lists identity: {} before KMS providers "
            "(storing secrets unencrypted in etcd) or relies on legacy aescbc instead of KMS v2."
        ),
        remediation="Place a kms (v2) provider first in EncryptionConfiguration providers list.",
        references=("LS-92", "CIS Kubernetes Benchmark"),
    ),
}


def _emit(
    findings: list[AuditFinding],
    rule_id: str,
    file_path: str,
    line: int,
    message: str,
    evidence: str,
) -> None:
    rule = VAULT_KMS_RULES[rule_id]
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


def _find_hcl_blocks(text: str, header_regex: str) -> list[tuple[int, str]]:
    """Extract top-level HCL/Terraform blocks matching header_regex with start line."""
    lines = text.splitlines()
    blocks: list[tuple[int, str]] = []
    idx = 0
    while idx < len(lines):
        clean = _strip_comment(lines[idx])
        if re.search(header_regex, clean):
            start_line = idx + 1
            depth = clean.count("{") - clean.count("}")
            buf = [lines[idx]]
            idx += 1
            while idx < len(lines) and depth > 0:
                c = _strip_comment(lines[idx])
                depth += c.count("{") - c.count("}")
                buf.append(lines[idx])
                idx += 1
            blocks.append((start_line, "\n".join(buf)))
        else:
            idx += 1
    return blocks


def audit_vault_kms_content(content: str, file_path: str = "<memory>") -> list[AuditFinding]:
    """Audit raw HCL/Terraform/YAML/JSON content against VKMS-001..VKMS-020."""
    if not content or not content.strip():
        return []

    findings: list[AuditFinding] = []
    docs = _split_yaml_documents(content)

    for start_line, doc in docs:
        if not doc.strip():
            continue
        kind = _extract_kind(doc)
        doc_lower = doc.lower()

        # VKMS-001: Vault HCL wildcard path
        for ln, ev in _find_all_lines(
            doc,
            start_line,
            r'\bpath\s+"(\*|/\*|sys/\*|auth/\*|secret/\*|secret/data/\*)"',
        ):
            _emit(
                findings,
                "VKMS-001",
                file_path,
                ln,
                "Vault HCL policy grants overly broad wildcard path access.",
                ev,
            )

        # VKMS-002: Vault HCL sudo capability
        for ln, ev in _find_all_lines(
            doc,
            start_line,
            r'\bcapabilities\s*=\s*\[[^\]]*"sudo"[^\]]*\]',
            re.IGNORECASE,
        ):
            _emit(
                findings,
                "VKMS-002",
                file_path,
                ln,
                "Vault HCL policy grants privileged 'sudo' capability.",
                ev,
            )

        # VKMS-003: Root token or root policy assignment
        for ln, ev in _find_all_lines(
            doc,
            start_line,
            r'((?:hvs|hvb|hvr)\.[A-Za-z0-9_-]{12,}|\bVAULT_TOKEN\s*[:=]\s*["\']?(?:s\.|hvs\.|root)[A-Za-z0-9_.-]*|\b(?:token_policies|policies)\s*[:=]\s*\[[^\]]*["\']root["\'][^\]]*\])',
        ):
            _emit(
                findings,
                "VKMS-003",
                file_path,
                ln,
                "Hardcoded Vault token or 'root' policy assignment detected.",
                ev,
            )

        # VKMS-004: AppRole weak SecretID limits or missing CIDR binding
        for ln, ev in _find_all_lines(
            doc,
            start_line,
            r'(\bsecret_id_num_uses\s*[:=]\s*0\b|\bbind_secret_id\s*[:=]\s*false\b|\b(?:secret_id_bound_cidrs|token_bound_cidrs)\s*[:=]\s*\[[^\]]*["\']0\.0\.0\.0/0["\'][^\]]*\])',
            re.IGNORECASE,
        ):
            _emit(
                findings,
                "VKMS-004",
                file_path,
                ln,
                "Vault AppRole permits unlimited SecretID reuse, unbound secret_id, or 0.0.0.0/0 CIDR.",
                ev,
            )

        # VKMS-005: Vault Kubernetes Auth wildcard service account or namespace
        for ln, ev in _find_all_lines(
            doc,
            start_line,
            r'\b(bound_service_account_names|bound_service_account_namespaces)\s*[:=]\s*\[[^\]]*["\']\*["\'][^\]]*\]',
        ):
            _emit(
                findings,
                "VKMS-005",
                file_path,
                ln,
                "Vault Kubernetes Auth role binds wildcard '*' ServiceAccount or Namespace.",
                ev,
            )

        # VKMS-006: Vault JWT/OIDC/SPIFFE auth role missing bound_audiences or wildcard bound_subject
        for blk_line, blk in _find_hcl_blocks(doc, r'resource\s+"vault_jwt_auth_backend_role"'):
            actual_line = start_line + blk_line - 1
            if not re.search(r"\bbound_audiences\s*=", blk) or re.search(
                r'\bbound_subject\s*=\s*"\*"', blk
            ):
                _emit(
                    findings,
                    "VKMS-006",
                    file_path,
                    actual_line,
                    "Vault JWT/OIDC auth role omits bound_audiences or uses wildcard bound_subject.",
                    blk.splitlines()[0].strip(),
                )
        hit_jwt_wild = _find_line(
            doc, start_line, r'\bbound_audiences\s*[:=]\s*\[\s*\]|\bbound_subject\s*[:=]\s*["\']\*["\']'
        )
        if hit_jwt_wild:
            _emit(
                findings,
                "VKMS-006",
                file_path,
                hit_jwt_wild[0],
                "Vault JWT/OIDC role has empty bound_audiences or wildcard bound_subject.",
                hit_jwt_wild[1],
            )

        # VKMS-007: Excessive Vault token / dynamic lease TTL (> 24h)
        for ln, ev in _find_all_lines(
            doc,
            start_line,
            r'\b(token_ttl|token_max_ttl|default_lease_ttl|max_lease_ttl|secret_id_ttl)\s*[:=]\s*["\']?([0-9]+[dhms]?)["\']?',
            re.IGNORECASE,
        ):
            m_ttl = re.search(
                r'\b(?:token_ttl|token_max_ttl|default_lease_ttl|max_lease_ttl|secret_id_ttl)\s*[:=]\s*["\']?([0-9]+[dhms]?)["\']?',
                ev,
                re.IGNORECASE,
            )
            if m_ttl:
                hours = _parse_duration_to_hours(m_ttl.group(1))
                if hours is not None and hours > 24.0:
                    _emit(
                        findings,
                        "VKMS-007",
                        file_path,
                        ln,
                        f"Vault token/lease TTL ({m_ttl.group(1)} = {hours:.1f}h) exceeds 24h policy limit.",
                        ev,
                    )

        # VKMS-008: Vault Transit exportable or plaintext backup
        for ln, ev in _find_all_lines(
            doc,
            start_line,
            r"\b(exportable|allow_plaintext_backup)\s*[:=]\s*['\"]?true['\"]?",
            re.IGNORECASE,
        ):
            _emit(
                findings,
                "VKMS-008",
                file_path,
                ln,
                "Vault Transit key enables exportable=true or allow_plaintext_backup=true.",
                ev,
            )

        # VKMS-009: Vault Transit weak cipher or disabled auto-rotation
        for ln, ev in _find_all_lines(
            doc,
            start_line,
            r'(\btype\s*[:=]\s*["\']aes128-gcm96["\']|\bauto_rotate_period\s*[:=]\s*["\']?0s?["\']?)',
            re.IGNORECASE,
        ):
            _emit(
                findings,
                "VKMS-009",
                file_path,
                ln,
                "Vault Transit key uses aes128-gcm96 or disables auto_rotate_period.",
                ev,
            )

        # VKMS-010: Vault server TLS disabled or audit disabled
        for ln, ev in _find_all_lines(
            doc,
            start_line,
            r'(\btls_disable\s*[:=]\s*["\']?(?:1|true)["\']?|\baudit_enabled\s*[:=]\s*["\']?false["\']?|\bdisable_audit\s*[:=]\s*["\']?true["\']?)',
            re.IGNORECASE,
        ):
            _emit(
                findings,
                "VKMS-010",
                file_path,
                ln,
                "Vault server listener disables TLS or disables audit device logging.",
                ev,
            )

        # VKMS-011: AWS KMS automatic key rotation disabled or omitted
        aws_kms_blocks = _find_hcl_blocks(doc, r'resource\s+"aws_kms_key"')
        for blk_line, blk in aws_kms_blocks:
            actual_line = start_line + blk_line - 1
            hit_rot_false = _find_line(
                blk, actual_line, r"\benable_key_rotation\s*=\s*false\b", re.IGNORECASE
            )
            if hit_rot_false:
                _emit(
                    findings,
                    "VKMS-011",
                    file_path,
                    hit_rot_false[0],
                    "AWS KMS key explicitly disables automatic key rotation.",
                    hit_rot_false[1],
                )
            elif not re.search(r"\benable_key_rotation\s*=\s*true\b", blk, re.IGNORECASE):
                _emit(
                    findings,
                    "VKMS-011",
                    file_path,
                    actual_line,
                    "AWS KMS key omits enable_key_rotation = true.",
                    blk.splitlines()[0].strip(),
                )
            # VKMS-013 inside aws_kms_key block
            hit_del = _find_line(blk, actual_line, r"\bdeletion_window_in_days\s*=\s*(\d+)")
            if hit_del:
                m_del = re.search(r"\bdeletion_window_in_days\s*=\s*(\d+)", hit_del[1])
                if m_del and int(m_del.group(1)) < 14:
                    _emit(
                        findings,
                        "VKMS-013",
                        file_path,
                        hit_del[0],
                        f"AWS KMS deletion_window_in_days ({m_del.group(1)}) is shorter than 14 days.",
                        hit_del[1],
                    )
        if not aws_kms_blocks:
            hit_rot_plain = _find_line(
                doc, start_line, r"\benable_key_rotation\s*[:=]\s*false\b", re.IGNORECASE
            )
            if hit_rot_plain:
                _emit(
                    findings,
                    "VKMS-011",
                    file_path,
                    hit_rot_plain[0],
                    "AWS KMS automatic key rotation is disabled.",
                    hit_rot_plain[1],
                )
            hit_del_plain = _find_line(doc, start_line, r"\bdeletion_window_in_days\s*[:=]\s*(\d+)")
            if hit_del_plain:
                m_del = re.search(r"\bdeletion_window_in_days\s*[:=]\s*(\d+)", hit_del_plain[1])
                if m_del and int(m_del.group(1)) < 14:
                    _emit(
                        findings,
                        "VKMS-013",
                        file_path,
                        hit_del_plain[0],
                        f"AWS KMS deletion_window_in_days ({m_del.group(1)}) is shorter than 14 days.",
                        hit_del_plain[1],
                    )

        # VKMS-012: AWS KMS Key Policy wildcard Principal
        if "kms:" in doc_lower or "aws_kms_key" in doc_lower or '"principal"' in doc_lower:
            hit_kms_princ = _find_line(
                doc,
                start_line,
                r'("Principal"\s*:\s*"\*"|"AWS"\s*:\s*"\*"|"AWS"\s*:\s*\[\s*"\*"\s*\])',
            )
            if hit_kms_princ and not re.search(r'"Condition"\s*:', doc):
                _emit(
                    findings,
                    "VKMS-012",
                    file_path,
                    hit_kms_princ[0],
                    "AWS KMS key policy allows wildcard Principal '*' without Condition restriction.",
                    hit_kms_princ[1],
                )

        # VKMS-014: GCP Cloud KMS missing rotation, >90d rotation, SOFTWARE protection, or public IAM
        for blk_line, blk in _find_hcl_blocks(doc, r'resource\s+"google_kms_crypto_key"'):
            actual_line = start_line + blk_line - 1
            hit_prot = _find_line(blk, actual_line, r'\bprotection_level\s*=\s*"SOFTWARE"', re.IGNORECASE)
            if hit_prot:
                _emit(
                    findings,
                    "VKMS-014",
                    file_path,
                    hit_prot[0],
                    "GCP Cloud KMS crypto key uses SOFTWARE protection_level instead of HSM.",
                    hit_prot[1],
                )
            hit_gcp_rot = _find_line(blk, actual_line, r'\brotation_period\s*=\s*"(\d+)s"')
            if not hit_gcp_rot:
                _emit(
                    findings,
                    "VKMS-014",
                    file_path,
                    actual_line,
                    "GCP Cloud KMS crypto key omits rotation_period.",
                    blk.splitlines()[0].strip(),
                )
            else:
                m_sec = re.search(r'"(\d+)s"', hit_gcp_rot[1])
                if m_sec and int(m_sec.group(1)) > 7776000:
                    _emit(
                        findings,
                        "VKMS-014",
                        file_path,
                        hit_gcp_rot[0],
                        f"GCP Cloud KMS rotation_period ({m_sec.group(1)}s) exceeds 90 days (7776000s).",
                        hit_gcp_rot[1],
                    )
        hit_gcp_pub = _find_line(
            doc, start_line, r'["\'](allUsers|allAuthenticatedUsers)["\']'
        )
        if hit_gcp_pub and "kms" in doc_lower:
            _emit(
                findings,
                "VKMS-014",
                file_path,
                hit_gcp_pub[0],
                "GCP Cloud KMS IAM binding grants public allUsers or allAuthenticatedUsers access.",
                hit_gcp_pub[1],
            )

        # VKMS-015: Azure Key Vault hardening
        for blk_line, blk in _find_hcl_blocks(doc, r'resource\s+"azurerm_key_vault"'):
            actual_line = start_line + blk_line - 1
            hit_az = _find_line(
                blk,
                actual_line,
                r'(\bpurge_protection_enabled\s*=\s*false\b|\benable_rbac_authorization\s*=\s*false\b|\bdefault_action\s*=\s*"Allow")',
                re.IGNORECASE,
            )
            if hit_az:
                _emit(
                    findings,
                    "VKMS-015",
                    file_path,
                    hit_az[0],
                    "Azure Key Vault disables purge protection/RBAC or allows public network ACLs.",
                    hit_az[1],
                )
            else:
                hit_sd = _find_line(blk, actual_line, r"\bsoft_delete_retention_days\s*=\s*(\d+)")
                if hit_sd:
                    m_sd = re.search(r"\bsoft_delete_retention_days\s*=\s*(\d+)", hit_sd[1])
                    if m_sd and int(m_sd.group(1)) < 30:
                        _emit(
                            findings,
                            "VKMS-015",
                            file_path,
                            hit_sd[0],
                            f"Azure Key Vault soft_delete_retention_days ({m_sd.group(1)}) is below 30 days.",
                            hit_sd[1],
                        )

        # VKMS-016: Vault auto-unseal static cloud credentials
        for blk_line, blk in _find_hcl_blocks(doc, r'\bseal\s+"(awskms|gcpckms|azurekeyvault)"'):
            actual_line = start_line + blk_line - 1
            hit_static_seal = _find_line(
                blk,
                actual_line,
                r'\b(access_key|secret_key|client_secret|credentials)\s*=\s*"[^"$]{4,}"',
                re.IGNORECASE,
            )
            if hit_static_seal:
                _emit(
                    findings,
                    "VKMS-016",
                    file_path,
                    hit_static_seal[0],
                    "Vault KMS auto-unseal embeds static cloud credentials instead of Workload Identity.",
                    hit_static_seal[1],
                )

        # VKMS-017: ExternalSecrets SecretStore static token or insecure TLS
        if kind in {"SecretStore", "ClusterSecretStore"}:
            hit_eso_auth = _find_line(
                doc,
                start_line,
                r"(\btokenSecretRef\s*:|\binsecure\s*:\s*['\"]?true['\"]?|\bskipTLSVerify\s*:\s*['\"]?true['\"]?)",
                re.IGNORECASE,
            )
            if hit_eso_auth:
                _emit(
                    findings,
                    "VKMS-017",
                    file_path,
                    hit_eso_auth[0],
                    "SecretStore relies on static Vault tokenSecretRef or disables TLS verification.",
                    hit_eso_auth[1],
                )

        # VKMS-018: ExternalSecret disabled refresh, plaintext fallback, or ConfigMap secret sync
        if kind in {"ExternalSecret", "SecretProviderClass"}:
            hit_eso_bad = _find_line(
                doc,
                start_line,
                r'(\brefreshInterval\s*:\s*["\']?0[hms]?["\']?|\bfallbackPlaintext\s*:\s*["\']?true["\']?|\bcreationPolicy\s*:\s*["\']?None["\']?|\btargetKind\s*:\s*["\']?ConfigMap["\']?)',
                re.IGNORECASE,
            )
            if hit_eso_bad:
                _emit(
                    findings,
                    "VKMS-018",
                    file_path,
                    hit_eso_bad[0],
                    "ExternalSecret disables secret refresh or allows plaintext/ConfigMap fallback.",
                    hit_eso_bad[1],
                )

        # VKMS-019: Hardcoded static credentials / private keys
        for ln, ev in _find_all_lines(
            doc,
            start_line,
            r'(AKIA[0-9A-Z]{16}|-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----|\b(?:db_password|admin_password|api_secret|client_secret|aws_secret_access_key)\s*[:=]\s*["\'][^"\'${}<>]{8,}["\'])',
        ):
            if "ref+vault://" in ev or "vault:" in ev.lower() or "placeholder" in ev.lower():
                continue
            _emit(
                findings,
                "VKMS-019",
                file_path,
                ln,
                "Hardcoded cloud key, private key material, or static secret literal detected.",
                ev,
            )

        # VKMS-020: Kubernetes EncryptionConfiguration identity first or aescbc
        if kind == "EncryptionConfiguration":
            lines = doc.splitlines()
            in_providers = False
            first_provider: tuple[int, str] | None = None
            for idx, raw in enumerate(lines):
                clean = _strip_comment(raw)
                if re.search(r"\bproviders\s*:\s*$", clean):
                    in_providers = True
                    continue
                if in_providers:
                    m_prov = re.search(r"^\s*-\s*(identity|kms|aescbc|aesgcm|secretbox)\s*:", clean)
                    if m_prov:
                        if first_provider is None:
                            first_provider = (start_line + idx, m_prov.group(1))
                        if m_prov.group(1) == "aescbc":
                            _emit(
                                findings,
                                "VKMS-020",
                                file_path,
                                start_line + idx,
                                "EncryptionConfiguration uses legacy aescbc instead of KMS v2 envelope encryption.",
                                raw.strip(),
                            )
            if first_provider and first_provider[1] == "identity":
                _emit(
                    findings,
                    "VKMS-020",
                    file_path,
                    first_provider[0],
                    "EncryptionConfiguration lists plaintext 'identity: {}' as the first write provider.",
                    lines[first_provider[0] - start_line].strip(),
                )

    return sort_findings(findings)


def audit_vault_kms_file(path: Path) -> list[AuditFinding]:
    """Read and audit a single file from disk."""
    text = path.read_text(encoding="utf-8", errors="replace")
    return audit_vault_kms_content(text, file_path=str(path))


def audit_vault_kms_paths(paths: Iterable[Path]) -> list[AuditFinding]:
    """Audit multiple files deterministically."""
    all_findings: list[AuditFinding] = []
    for p in paths:
        if p.is_file():
            all_findings.extend(audit_vault_kms_file(p))
    return sort_findings(all_findings)


if __name__ == "__main__":
    import json
    import sys

    if len(sys.argv) < 2:
        print("Usage: python3 -B vault_kms_secrets_auditor.py <file> [<file>...]", file=sys.stderr)
        sys.exit(2)
    targets = [Path(arg) for arg in sys.argv[1:]]
    results = audit_vault_kms_paths(targets)
    print(json.dumps([f.to_dict() for f in results], indent=2))
    sys.exit(1 if any(f.severity in {"CRITICAL", "HIGH"} for f in results) else 0)
