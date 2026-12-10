"""Unified Sovereign DevSecOps & Seven-Framework SARIF 2.1.0 Audit Hub.

Orchestrates all 48 deterministic rules across 4 security domains:
  - Domain 1: Cloudflare Workers, D1, R2, WAF, mTLS & Zero-Trust (CF-EDGE-001..012)
  - Domain 2: GitHub Actions OIDC & SLSA Build Level 3 Supply Chain (SLSA-L3-001..012)
  - Domain 3: Post-Quantum Cryptography (FIPS 203/204/205) & CycloneDX 1.6 CBOM (PQ-CBOM-001..012)
  - Domain 4: Seven-Framework Converged Continuous Compliance (SOV-7FW-001..012)

Correlates 10 compound Cross-Domain Sovereign Kill Chains (SOV-KC-001..010) and emits
deterministic JSON & OASIS SARIF 2.1.0 artifacts for fail-closed CI/CD release gates.

Zero third-party dependencies. Compatible with Python 3.11+.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

from cloudflare_edge_auditor import audit_cloudflare_edge
from core_engine import (
    ALL_SEVEN_FRAMEWORKS,
    AuditReport,
    Finding,
    KillChainMatch,
    Severity,
    build_seven_framework_matrix,
    compute_bundle_digest,
    compute_risk_score,
    evaluate_gate,
    sort_findings,
)
from github_oidc_slsa_auditor import audit_github_oidc_slsa
from pqc_cbom_auditor import audit_pqc_cbom
from seven_framework_compliance_auditor import audit_seven_frameworks

TOTAL_RULE_COUNT = 48


# Ten Cross-Domain Sovereign Kill-Chain Definitions:
# Each entry specifies: (chain_id, name, severity, anchor_rule, companion_rules_any, domains, blast_radius, priority)
KILL_CHAIN_DEFINITIONS: tuple[dict[str, Any], ...] = (
    {
        "chain_id": "SOV-KC-001",
        "name": "Edge-to-D1 Multi-Tenant SQL Injection & Exfiltration Path",
        "severity": Severity.CRITICAL,
        "anchor": "CF-EDGE-004",
        "companions_any": ("CF-EDGE-005", "CF-EDGE-010", "CF-EDGE-012"),
        "domains": ("CLOUDFLARE_EDGE_SERVERLESS",),
        "blast_radius": "Unfiltered edge traffic exploits unparameterized D1 SQL queries across shared tenant tables.",
        "priority": "P0 IMMEDIATE: Enforce D1 prepared statements, tenant isolation, and WAF block mode.",
    },
    {
        "chain_id": "SOV-KC-002",
        "name": "Direct Origin IP Bypass to Public R2 Sovereign Vault Leak",
        "severity": Severity.CRITICAL,
        "anchor": "CF-EDGE-011",
        "companions_any": ("CF-EDGE-007", "CF-EDGE-008"),
        "domains": ("CLOUDFLARE_EDGE_SERVERLESS",),
        "blast_radius": "Attacker bypasses edge WAF directly to origin and exfiltrates R2 sovereign objects via public URLs or permissive CORS.",
        "priority": "P0 IMMEDIATE: Enable mTLS Authenticated Origin Pulls / Cloudflare Tunnel and disable public r2.dev.",
    },
    {
        "chain_id": "SOV-KC-003",
        "name": "GitHub PR Script Injection to Static Cloud Secret Takeover",
        "severity": Severity.CRITICAL,
        "anchor": "SLSA-L3-005",
        "companions_any": ("SLSA-L3-001", "SLSA-L3-003", "SLSA-L3-006"),
        "domains": ("GITHUB_OIDC_SLSA_L3",),
        "blast_radius": "Malicious pull request executes arbitrary shell commands on CI runner and harvests long-lived cloud keys or broad GITHUB_TOKEN.",
        "priority": "P0 IMMEDIATE: Sanitize workflow expressions via env vars, delete static secrets, and isolate runners.",
    },
    {
        "chain_id": "SOV-KC-004",
        "name": "Mutable Action Tag & Forged Release Provenance Supply-Chain Poisoning",
        "severity": Severity.CRITICAL,
        "anchor": "SLSA-L3-004",
        "companions_any": ("SLSA-L3-007", "SLSA-L3-008", "SLSA-L3-011"),
        "domains": ("GITHUB_OIDC_SLSA_L3",),
        "blast_radius": "Compromised upstream Action tag injects backdoor into release binary promoted via mutable tags without SLSA L3 isolated provenance.",
        "priority": "P0 IMMEDIATE: Pin all Actions to 40-hex commit SHAs, enforce SLSA Level 3 builder and @sha256 admission.",
    },
    {
        "chain_id": "SOV-KC-005",
        "name": "OIDC Wildcard Federation Hijack to Sovereign Edge Worker Redeployment",
        "severity": Severity.CRITICAL,
        "anchor": "SLSA-L3-002",
        "companions_any": ("CF-EDGE-002", "CF-EDGE-003", "CF-EDGE-012"),
        "domains": ("GITHUB_OIDC_SLSA_L3", "CLOUDFLARE_EDGE_SERVERLESS"),
        "blast_radius": "Overbroad OIDC trust allows unauthorized branch/repo to assume deploy role and overwrite production Cloudflare Workers or harvest vars.",
        "priority": "P0 IMMEDIATE: Pin OIDC sub claims to exact repo/environment and eliminate plaintext Worker vars.",
    },
    {
        "chain_id": "SOV-KC-006",
        "name": "Harvest-Now-Decrypt-Later (HNDL) Sovereign Data Decryption Exposure",
        "severity": Severity.CRITICAL,
        "anchor": "PQ-CBOM-003",
        "companions_any": ("PQ-CBOM-001", "PQ-CBOM-002", "PQ-CBOM-006"),
        "domains": ("POST_QUANTUM_CBOM_TLS13",),
        "blast_radius": "Adversaries record classical TLS/weak-cipher traffic today to retroactively decrypt long-retention regulated data via CRQC.",
        "priority": "P0 IMMEDIATE: Mandate TLS 1.3 + X25519MLKEM768 hybrid KEM and 256-bit PQC-enveloped storage.",
    },
    {
        "chain_id": "SOV-KC-007",
        "name": "Forged Artifact Signature Under Quantum & Non-Transparent PKI",
        "severity": Severity.HIGH,
        "anchor": "PQ-CBOM-004",
        "companions_any": ("SLSA-L3-009", "SLSA-L3-010", "PQ-CBOM-009"),
        "domains": ("POST_QUANTUM_CBOM_TLS13", "GITHUB_OIDC_SLSA_L3"),
        "blast_radius": "Software-stored classical signing keys without Rekor transparency logs or ML-DSA migration roadmap enable undetectable artifact forgery.",
        "priority": "P1 HIGH: Enable Cosign keyless + Rekor verification, FIPS 140-3 L3 HSM roots, and ML-DSA dual-signing.",
    },
    {
        "chain_id": "SOV-KC-008",
        "name": "Crypto-Agility Deadlock & Stale HSM Rotation Causing DORA Resilience Outage",
        "severity": Severity.HIGH,
        "anchor": "PQ-CBOM-010",
        "companions_any": ("PQ-CBOM-011", "SOV-7FW-001", "SOV-7FW-002"),
        "domains": ("POST_QUANTUM_CBOM_TLS13", "SEVEN_FRAMEWORK_COMPLIANCE"),
        "blast_radius": "Hardcoded cryptographic OIDs combined with overdue key rotation and untested DORA exit plans cause prolonged outage during emergency revocation.",
        "priority": "P1 HIGH: Abstract crypto policy layers, automate <=90d rotation, and test DORA RTO/TPP cutover.",
    },
    {
        "chain_id": "SOV-KC-009",
        "name": "Silent Sovereign Breach - Mutable Logs & Broken 24h NIS2/DORA Notification",
        "severity": Severity.CRITICAL,
        "anchor": "SOV-7FW-006",
        "companions_any": ("SOV-7FW-003", "SOV-7FW-004", "CF-EDGE-009"),
        "domains": ("SEVEN_FRAMEWORK_COMPLIANCE", "CLOUDFLARE_EDGE_SERVERLESS"),
        "blast_radius": "Attacker erases mutable edge/platform logs while automated 4h DORA / 24h NIS2 alerting fails, triggering severe regulatory penalties.",
        "priority": "P0 IMMEDIATE: Activate WORM hash-chained audit vaults, R2 Logpush, and automated DORA/NIS2 escalation.",
    },
    {
        "chain_id": "SOV-KC-010",
        "name": "Ungoverned High-Risk AI Model Deployment Without SLSA Provenance or Regulated Guardrails",
        "severity": Severity.CRITICAL,
        "anchor": "SOV-7FW-010",
        "companions_any": ("SOV-7FW-011", "SLSA-L3-008", "SOV-7FW-009"),
        "domains": ("SEVEN_FRAMEWORK_COMPLIANCE", "GITHUB_OIDC_SLSA_L3"),
        "blast_radius": "Undocumented high-risk AI model enters production without SLSA provenance, human oversight kill-switch, or HIPAA/PCI data controls.",
        "priority": "P0 IMMEDIATE: Gate AI releases on EU AI Act Annex IV docs, Art. 14 oversight, and signed SLSA provenance.",
    },
)


def evaluate_kill_chains(findings: tuple[Finding, ...]) -> tuple[KillChainMatch, ...]:
    """Deterministically correlate findings into the 10 cross-domain sovereign kill chains."""
    findings_by_rule: dict[str, list[Finding]] = {}
    for finding in findings:
        findings_by_rule.setdefault(finding.rule_id, []).append(finding)

    matched_chains: list[KillChainMatch] = []
    for kc in KILL_CHAIN_DEFINITIONS:
        anchor = kc["anchor"]
        if anchor not in findings_by_rule:
            continue
        present_companions = [r for r in kc["companions_any"] if r in findings_by_rule]
        if not present_companions:
            continue

        matched_rules = tuple([anchor, *sorted(present_companions)])
        impacted_fws = sorted(
            {
                fw
                for r in matched_rules
                for f in findings_by_rule[r]
                for fw in f.framework_names()
            }
        )
        matched_chains.append(
            KillChainMatch(
                chain_id=kc["chain_id"],
                name=kc["name"],
                severity=kc["severity"],
                matched_rules=matched_rules,
                domains_involved=kc["domains"],
                blast_radius=kc["blast_radius"],
                remediation_priority=kc["priority"],
                impacted_frameworks=tuple(impacted_fws),
            )
        )

    return tuple(
        sorted(matched_chains, key=lambda c: (-c.severity.rank, c.chain_id))
    )


def run_unified_sovereign_audit(
    config: dict[str, Any],
    fail_on: str = "HIGH",
) -> AuditReport:
    """Execute all 4 domain auditors (48 rules), 10 kill chains, and 7-framework SARIF hub."""
    organization = str(config.get("organization", "Global Sovereign Enterprise"))
    seat_tier = str(config.get("seat_tier", "500-Seat Sovereign Master Vault (LS-130)"))

    raw_findings: list[Finding] = []
    raw_findings.extend(audit_cloudflare_edge(config))
    raw_findings.extend(audit_github_oidc_slsa(config))
    raw_findings.extend(audit_pqc_cbom(config))
    raw_findings.extend(audit_seven_frameworks(config))

    sorted_findings = sort_findings(raw_findings)
    kill_chains = evaluate_kill_chains(sorted_findings)
    framework_matrix = build_seven_framework_matrix(sorted_findings)
    risk_score, risk_tier = compute_risk_score(sorted_findings, kill_chains)
    gate_passed = evaluate_gate(sorted_findings, kill_chains, fail_on=fail_on)
    digest = compute_bundle_digest(organization, sorted_findings, kill_chains)

    return AuditReport(
        organization=organization,
        seat_tier=seat_tier,
        rules_evaluated=TOTAL_RULE_COUNT,
        findings=sorted_findings,
        kill_chains=kill_chains,
        framework_matrix=framework_matrix,
        risk_score=risk_score,
        risk_tier=risk_tier,
        gate_passed=gate_passed,
        fail_on_threshold=fail_on.upper(),
        bundle_digest=digest,
    )


def build_hardened_baseline_config() -> dict[str, Any]:
    """Return a 100% compliant 500-seat sovereign enterprise configuration (0 findings)."""
    return {
        "organization": "Quantong Sovereign Financial & Edge Corp",
        "seat_tier": "500-Seat Enterprise Sovereign Vault (LS-130 $999)",
        "cloudflare_edge": {
            "source_file": "edge/wrangler.toml",
            "workers": [
                {
                    "name": "sovereign-api-gateway",
                    "environment": "production",
                    "compatibility_date": "2026-06-01",
                    "compatibility_flags": ["nodejs_compat_v2"],
                    "vars": {"APP_REGION": "eu-sovereign", "LOG_FORMAT": "json"},
                    "limits": {"cpu_ms": 10000},
                    "bindings": [
                        {"type": "d1", "name": "LEDGER_DB", "target": "prod-eu-ledger-d1"},
                        {"type": "r2", "name": "VAULT_BUCKET", "target": "prod-eu-vault-r2"},
                    ],
                }
            ],
            "d1_databases": [
                {
                    "database_name": "prod-eu-ledger-d1",
                    "parameterized_queries_enforced": True,
                    "sample_queries": [
                        "SELECT id, balance FROM accounts WHERE tenant_id = ? AND account_id = ?"
                    ],
                    "multi_tenant": True,
                    "tenant_isolation_mode": "database_per_tenant",
                    "tenant_id_guard_enforced": True,
                    "time_travel_enabled": True,
                    "sovereign_residency_required": True,
                    "jurisdiction": "eu",
                }
            ],
            "r2_buckets": [
                {
                    "bucket_name": "prod-eu-vault-r2",
                    "r2_dev_subdomain_enabled": False,
                    "public_anonymous_read": False,
                    "presigned_url_max_ttl_seconds": 300,
                    "cors_rules": [
                        {
                            "allowed_origins": ["https://vault.sovereign-enterprise.eu"],
                            "allowed_methods": ["GET", "PUT"],
                            "allow_credentials": False,
                        }
                    ],
                    "event_audit_logpush_enabled": True,
                    "object_lock_retention_enabled": True,
                    "jurisdiction": "eu",
                }
            ],
            "waf": {
                "zone": "sovereign-enterprise.eu",
                "owasp_ruleset_enabled": True,
                "action_mode": "block",
                "rate_limiting_enabled": True,
            },
            "origin_security": {
                "origin_host": "core-origin.internal.sovereign-enterprise.eu",
                "authenticated_origin_pulls_mtls": True,
                "cloudflare_tunnel_cloaking": True,
                "direct_origin_ip_exposed": False,
            },
            "zero_trust_access": [
                {
                    "application": "admin-control-plane",
                    "zero_trust_access_enforced": True,
                    "service_binding_jwt_verified": True,
                    "allow_everyone_bypass": False,
                }
            ],
        },
        "github_oidc_slsa": {
            "source_file": ".github/workflows/sovereign-release.yml",
            "workflows": [
                {
                    "name": "sovereign-slsa-release",
                    "path": ".github/workflows/sovereign-release.yml",
                    "deploys_to_cloud": True,
                    "uses_oidc_federation": True,
                    "secrets_referenced": [],
                    "top_level_permissions": False,
                    "permissions": {"contents": "read", "id-token": "write"},
                    "uses": [
                        "actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11",
                        "sigstore/cosign-installer@59acb6260d9c0ba8f4a2f9d9b48431a222b68e20",
                    ],
                    "run_scripts": [
                        "cosign verify --certificate-oidc-issuer=https://token.actions.githubusercontent.com \"$IMAGE_DIGEST\""
                    ],
                    "triggers": ["push"],
                    "runner_type": "github-hosted",
                    "runner_ephemeral": True,
                    "checks_out_untrusted_pr_head": False,
                }
            ],
            "oidc_trust_policies": [
                {
                    "role_name": "sovereign-prod-deployer",
                    "audience": "sts.amazonaws.com",
                    "allowed_sub_claims": [
                        "repo:quantong-sovereign/edge-core:environment:production"
                    ],
                }
            ],
            "slsa_release": {
                "pipeline_name": "sovereign-core-builder",
                "isolated_reusable_builder": True,
                "slsa_build_level": 3,
                "in_toto_provenance_v1_signed": True,
                "sigstore_cosign_keyless": True,
                "static_cosign_private_key_in_secret": False,
                "rekor_transparency_log_verified": True,
                "cosign_certificate_oidc_issuer_pinned": True,
            },
            "registry_admission": {
                "registry": "ghcr.io/quantong-sovereign",
                "enforce_sha256_digest": True,
                "deployed_images": [
                    "ghcr.io/quantong-sovereign/edge-core@sha256:" + "a" * 64
                ],
                "sbom_attestation_required": True,
                "branch_protection_signed_commits": True,
                "dual_reviewer_environment_gate": True,
            },
        },
        "pqc_cbom": {
            "source_file": "security/cyclonedx-1.6-cbom.json",
            "tls_endpoints": [
                {
                    "hostname": "api.sovereign-enterprise.eu",
                    "min_tls_version": "1.3",
                    "allow_legacy_tls_fallback": False,
                    "key_exchange_groups": ["X25519MLKEM768", "SecP256r1MLKEM768"],
                }
            ],
            "hndl_data_assets": [
                {
                    "asset_name": "sovereign-patient-and-ledger-archive",
                    "retention_years": 15,
                    "pqc_kem_or_hybrid_envelope": True,
                    "symmetric_key_bits": 256,
                }
            ],
            "pqc_signing": {
                "pki_domain": "sovereign-root-pki",
                "code_and_pki_algorithms": ["ECDSA-P384+ML-DSA-65", "ML-DSA-87"],
                "backup_root_algorithms": ["SLH-DSA-SHA2-256s"],
                "dual_root_failover_tested": True,
            },
            "cyclonedx_cbom": {
                "serial_number": "urn:uuid:book222-sovereign-cbom-1-6",
                "specVersion": "1.6",
                "asset_discovery_coverage_pct": 98.5,
                "components": [
                    {
                        "name": "ML-KEM-768",
                        "cryptoProperties": {
                            "assetType": "algorithm",
                            "oid": "2.16.840.1.101.3.4.4.2",
                            "algorithmProperties": {
                                "primitive": "kem",
                                "primitive_name": "ML-KEM-768",
                                "nistQuantumSecurityLevel": 3,
                            },
                        },
                    },
                    {
                        "name": "AES-256-GCM",
                        "cryptoProperties": {
                            "assetType": "algorithm",
                            "oid": "2.16.840.1.101.3.4.1.46",
                            "algorithmProperties": {
                                "primitive": "ae",
                                "primitive_name": "AES-256-GCM",
                                "nistQuantumSecurityLevel": 1,
                            },
                        },
                    },
                ],
            },
            "hsm_agility": {
                "hsm_cluster": "eu-fips140-3-hsm-cluster",
                "fips_140_3_level3_attested": True,
                "software_only_root_keys": False,
                "policy_driven_crypto_agility": True,
                "hardcoded_algorithm_oids": False,
                "dek_rotation_days": 30,
                "signing_key_rotation_days": 90,
                "cert_validity_days": 45,
                "pqc_handshake_mtu_validated": True,
                "dual_stack_cutover_telemetry_enabled": True,
            },
        },
        "seven_framework_compliance": {
            "source_file": "compliance/sovereign_evidence.json",
            "eu_dora": {
                "ict_risk_framework_board_approved": True,
                "last_tlpt_days_ago": 120,
                "critical_service_rto_minutes": 60,
                "critical_service_rpo_minutes": 5,
                "tpp_register_of_information_complete": True,
                "critical_tpp_exit_plan_tested": True,
                "vendor_concentration_risk_assessed": True,
                "major_incident_classifier_automated": True,
                "initial_notification_sla_hours": 2,
            },
            "eu_nis2": {
                "early_warning_sla_hours": 12,
                "incident_notification_sla_hours": 48,
                "csirt_escalation_runbook_verified": True,
                "cvd_policy_published": True,
                "critical_cve_mttr_hours": 24,
                "supply_chain_security_assessment_current": True,
            },
            "immutable_audit_logs": {
                "retention_days": 730,
                "worm_immutability_lock": True,
                "sha256_hash_chain_verified": True,
                "sovereign_residency_enforced": True,
            },
            "soc2_type2": {
                "last_privileged_access_review_days_ago": 30,
                "ci_pr_approval_traceability_100pct": True,
                "continuous_control_monitoring_enabled": True,
            },
            "iso_27001_2022": {
                "statement_of_applicability_2022_complete": True,
                "annex_a8_controls_automated": True,
                "last_internal_audit_days_ago": 90,
            },
            "hipaa_pci_converged": {
                "processes_ephi": True,
                "hipaa_baa_executed_all_subprocessors": True,
                "processes_cardholder_data": True,
                "pci_4_0_req_6_4_3_11_6_1_enforced": True,
                "pci_4_0_req_12_3_1_targeted_risk_analysis": True,
            },
            "eu_ai_act": {
                "deploys_high_risk_ai_systems": True,
                "annex_iv_technical_documentation_complete": True,
                "art9_risk_management_system_active": True,
                "art12_automatic_event_logging_enabled": True,
                "art14_human_oversight_kill_switch_enabled": True,
                "art10_dataset_lineage_and_bias_audited": True,
            },
            "unified_evidence_bundle": {
                "cryptographically_signed": True,
                "sarif_2_1_0_export_enabled": True,
                "mapped_frameworks": list(ALL_SEVEN_FRAMEWORKS),
            },
        },
    }


def build_vulnerable_demo_config() -> dict[str, Any]:
    """Return a comprehensively vulnerable enterprise posture triggering all 48 rules & 10 kill chains."""
    return {
        "organization": "Legacy Unhardened Global Corp",
        "seat_tier": "500-Seat Pre-Migration Assessment",
        "cloudflare_edge": {
            "source_file": "legacy/wrangler.toml",
            "workers": [
                {
                    "name": "legacy-edge-api",
                    "environment": "production",
                    "compatibility_date": "2023-05-01",
                    "compatibility_flags": ["unsafe_eval"],
                    "vars": {"STRIPE_API_KEY": "sk_live_demo1234567890", "DB_PASSWORD": "changeme"},
                    "limits": {},
                    "bindings": [{"type": "d1", "name": "DB", "target": "staging-shared-d1"}],
                }
            ],
            "d1_databases": [
                {
                    "database_name": "shared-customer-d1",
                    "parameterized_queries_enforced": False,
                    "sample_queries": ["SELECT * FROM users WHERE email = '${req.email}'"],
                    "multi_tenant": True,
                    "tenant_isolation_mode": "shared_unscoped",
                    "tenant_id_guard_enforced": False,
                    "time_travel_enabled": False,
                    "sovereign_residency_required": True,
                    "jurisdiction": "global",
                }
            ],
            "r2_buckets": [
                {
                    "bucket_name": "public-customer-vault",
                    "r2_dev_subdomain_enabled": True,
                    "public_anonymous_read": True,
                    "presigned_url_max_ttl_seconds": 86400,
                    "cors_rules": [
                        {
                            "allowed_origins": ["*"],
                            "allowed_methods": ["GET", "PUT", "DELETE"],
                            "allow_credentials": True,
                        }
                    ],
                    "event_audit_logpush_enabled": False,
                    "object_lock_retention_enabled": False,
                    "jurisdiction": "global",
                }
            ],
            "waf": {
                "zone": "legacy-corp.com",
                "owasp_ruleset_enabled": False,
                "action_mode": "log",
                "rate_limiting_enabled": False,
            },
            "origin_security": {
                "origin_host": "origin.legacy-corp.com",
                "authenticated_origin_pulls_mtls": False,
                "cloudflare_tunnel_cloaking": False,
                "direct_origin_ip_exposed": True,
            },
            "zero_trust_access": [
                {
                    "application": "legacy-admin",
                    "zero_trust_access_enforced": False,
                    "service_binding_jwt_verified": False,
                    "allow_everyone_bypass": True,
                }
            ],
        },
        "github_oidc_slsa": {
            "source_file": ".github/workflows/legacy-deploy.yml",
            "workflows": [
                {
                    "name": "legacy-deploy",
                    "path": ".github/workflows/legacy-deploy.yml",
                    "deploys_to_cloud": True,
                    "uses_oidc_federation": False,
                    "secrets_referenced": ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"],
                    "top_level_permissions": True,
                    "permissions": "write-all",
                    "uses": ["actions/checkout@v4", "thirdparty/deploy@main"],
                    "run_scripts": ["echo \"PR title: ${{ github.event.pull_request.title }}\""],
                    "triggers": ["pull_request_target"],
                    "runner_type": "self-hosted",
                    "runner_ephemeral": False,
                    "checks_out_untrusted_pr_head": True,
                }
            ],
            "oidc_trust_policies": [
                {
                    "role_name": "wildcard-oidc-deployer",
                    "audience": "",
                    "allowed_sub_claims": ["repo:legacy-corp/*"],
                }
            ],
            "slsa_release": {
                "pipeline_name": "legacy-inline-build",
                "isolated_reusable_builder": False,
                "slsa_build_level": 1,
                "in_toto_provenance_v1_signed": False,
                "sigstore_cosign_keyless": False,
                "static_cosign_private_key_in_secret": True,
                "rekor_transparency_log_verified": False,
                "cosign_certificate_oidc_issuer_pinned": False,
            },
            "registry_admission": {
                "registry": "docker.io/legacycorp",
                "enforce_sha256_digest": False,
                "deployed_images": ["docker.io/legacycorp/api:latest"],
                "sbom_attestation_required": False,
                "branch_protection_signed_commits": False,
                "dual_reviewer_environment_gate": False,
            },
        },
        "pqc_cbom": {
            "source_file": "legacy/cbom.json",
            "tls_endpoints": [
                {
                    "hostname": "legacy-api.corp.example",
                    "min_tls_version": "1.2",
                    "allow_legacy_tls_fallback": True,
                    "key_exchange_groups": ["X25519", "secp256r1"],
                }
            ],
            "hndl_data_assets": [
                {
                    "asset_name": "10yr-medical-financial-archive",
                    "retention_years": 10,
                    "pqc_kem_or_hybrid_envelope": False,
                    "symmetric_key_bits": 128,
                }
            ],
            "pqc_signing": {
                "pki_domain": "legacy-rsa-ca",
                "code_and_pki_algorithms": ["RSA-2048", "ECDSA-P256"],
                "backup_root_algorithms": [],
                "dual_root_failover_tested": False,
            },
            "cyclonedx_cbom": {
                "serial_number": "urn:uuid:legacy-cbom-1-4",
                "specVersion": "1.4",
                "asset_discovery_coverage_pct": 62.0,
                "components": [
                    {
                        "name": "SHA-1",
                        "cryptoProperties": {"assetType": "algorithm"},
                    },
                    {
                        "name": "3DES-CBC",
                        "cryptoProperties": {},
                    },
                ],
            },
            "hsm_agility": {
                "hsm_cluster": "soft-kms-dev",
                "fips_140_3_level3_attested": False,
                "software_only_root_keys": True,
                "policy_driven_crypto_agility": False,
                "hardcoded_algorithm_oids": True,
                "dek_rotation_days": 400,
                "signing_key_rotation_days": 730,
                "cert_validity_days": 398,
                "pqc_handshake_mtu_validated": False,
                "dual_stack_cutover_telemetry_enabled": False,
            },
        },
        "seven_framework_compliance": {
            "source_file": "legacy/compliance_evidence.json",
            "eu_dora": {
                "ict_risk_framework_board_approved": False,
                "last_tlpt_days_ago": 600,
                "critical_service_rto_minutes": 720,
                "critical_service_rpo_minutes": 120,
                "tpp_register_of_information_complete": False,
                "critical_tpp_exit_plan_tested": False,
                "vendor_concentration_risk_assessed": False,
                "major_incident_classifier_automated": False,
                "initial_notification_sla_hours": 48,
            },
            "eu_nis2": {
                "early_warning_sla_hours": 72,
                "incident_notification_sla_hours": 168,
                "csirt_escalation_runbook_verified": False,
                "cvd_policy_published": False,
                "critical_cve_mttr_hours": 240,
                "supply_chain_security_assessment_current": False,
            },
            "immutable_audit_logs": {
                "retention_days": 30,
                "worm_immutability_lock": False,
                "sha256_hash_chain_verified": False,
                "sovereign_residency_enforced": False,
            },
            "soc2_type2": {
                "last_privileged_access_review_days_ago": 240,
                "ci_pr_approval_traceability_100pct": False,
                "continuous_control_monitoring_enabled": False,
            },
            "iso_27001_2022": {
                "statement_of_applicability_2022_complete": False,
                "annex_a8_controls_automated": False,
                "last_internal_audit_days_ago": 520,
            },
            "hipaa_pci_converged": {
                "processes_ephi": True,
                "hipaa_baa_executed_all_subprocessors": False,
                "processes_cardholder_data": True,
                "pci_4_0_req_6_4_3_11_6_1_enforced": False,
                "pci_4_0_req_12_3_1_targeted_risk_analysis": False,
            },
            "eu_ai_act": {
                "deploys_high_risk_ai_systems": True,
                "annex_iv_technical_documentation_complete": False,
                "art9_risk_management_system_active": False,
                "art12_automatic_event_logging_enabled": False,
                "art14_human_oversight_kill_switch_enabled": False,
                "art10_dataset_lineage_and_bias_audited": False,
            },
            "unified_evidence_bundle": {
                "cryptographically_signed": False,
                "sarif_2_1_0_export_enabled": False,
                "mapped_frameworks": ["SOC2_TYPE2"],
            },
        },
    }


def format_executive_summary(report: AuditReport) -> str:
    """Format an ASCII executive summary suitable for CI logs and board briefings."""
    counts = report.severity_counts()
    lines = [
        "=" * 78,
        "1000-SKU SOVEREIGN ENTERPRISE DEVSECOPS & SEVEN-FRAMEWORK SARIF AUDIT HUB",
        "=" * 78,
        f"Organization    : {report.organization}",
        f"Seat Tier       : {report.seat_tier}",
        f"Rules Evaluated : {report.rules_evaluated} | Findings: {len(report.findings)} | Kill Chains: {len(report.kill_chains)}",
        f"Severity Counts : CRITICAL={counts['CRITICAL']} HIGH={counts['HIGH']} MEDIUM={counts['MEDIUM']} LOW={counts['LOW']}",
        f"Risk Score      : {report.risk_score}/100 ({report.risk_tier})",
        f"Release Gate    : {'PASS' if report.gate_passed else 'FAIL (BLOCKED)'} (fail-on >= {report.fail_on_threshold})",
        f"Bundle Digest   : {report.bundle_digest}",
        "-" * 78,
        "SEVEN-FRAMEWORK COMPLIANCE READINESS MATRIX:",
    ]
    for fw_key in ALL_SEVEN_FRAMEWORKS:
        fw = report.framework_matrix[fw_key]
        lines.append(
            f"  - {fw_key:<14} | Score: {fw.compliance_score:6.2f}% | Findings: {fw.total_findings:2d} | Status: {fw.status}"
        )
    if report.kill_chains:
        lines.append("-" * 78)
        lines.append("TRIGGERED CROSS-DOMAIN KILL CHAINS:")
        for kc in report.kill_chains:
            lines.append(
                f"  - {kc.chain_id} [{kc.severity.value}] {kc.name} ({', '.join(kc.matched_rules)})"
            )
    lines.append("=" * 78)
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="1000-SKU Sovereign Enterprise DevSecOps, Edge, SLSA L3, PQC & 7-Framework SARIF 2.1.0 Audit Hub"
    )
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--input", type=str, help="Path to sovereign audit manifest JSON")
    source.add_argument(
        "--demo-vulnerable",
        action="store_true",
        help="Run built-in vulnerable 500-seat posture (triggers all 48 rules & 10 kill chains)",
    )
    source.add_argument(
        "--demo-hardened",
        action="store_true",
        help="Run built-in hardened 500-seat baseline (0 findings, 100% compliant)",
    )
    parser.add_argument(
        "--format",
        choices=("summary", "json", "sarif"),
        default="summary",
        help="Primary stdout output format",
    )
    parser.add_argument("--output", type=str, help="Write JSON report to path")
    parser.add_argument("--sarif-out", type=str, help="Write OASIS SARIF 2.1.0 report to path")
    parser.add_argument(
        "--fail-on",
        choices=("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"),
        default="HIGH",
        help="Fail-closed severity threshold returning exit code 2",
    )
    args = parser.parse_args(argv)

    if args.input:
        config = json.loads(Path(args.input).read_text(encoding="utf-8"))
    elif args.demo_vulnerable:
        config = build_vulnerable_demo_config()
    else:
        config = build_hardened_baseline_config()

    report = run_unified_sovereign_audit(config, fail_on=args.fail_on)

    if args.output:
        Path(args.output).write_text(report.to_json() + "\n", encoding="utf-8")
    if args.sarif_out:
        Path(args.sarif_out).write_text(report.to_sarif_json() + "\n", encoding="utf-8")

    if args.format == "json":
        print(report.to_json())
    elif args.format == "sarif":
        print(report.to_sarif_json())
    else:
        print(format_executive_summary(report))

    return 0 if report.gate_passed else 2


if __name__ == "__main__":
    sys.exit(main())
