#!/usr/bin/env python3
"""
Book299 Zero-Dependency Test Suite -- 312 Independent Unit Tests (Lab #102).
Covers IAC001-IAC018 + SARIF 2.1.0, OpenTofu Client-Side State Encryption & Secret Scanning,
Plan Blast-Radius Tiers, Live Drift Reconciliation, Provider Lockfile & Module Pinning,
OPA/Rego Fail-Closed Policy Evaluation, Break-Glass Waiver Governance, Multi-Account Guardrails,
and HMAC-SHA256 Tamper-Evident Governance Audit Chains.
"""
from __future__ import annotations

import json
import unittest

from iac_security_opentofu_auditor import (
    RULES_META,
    audit_iac_config,
    compute_readiness_score,
    export_sarif_210,
    hardened_reference_config,
)
from opa_rego_policy_and_governance_engine import (
    IaCAuditChain,
    IaCWaiverAndBreakGlassGovernor,
    MultiAccountGuardrailEvaluator,
    OPAPolicyDecisionEngine,
    PolicyViolation,
)
from opentofu_state_drift_engine import (
    LiveDriftReconciliationEngine,
    OpenTofuStateEncryptorVerifier,
    PlanBlastRadiusAnalyzer,
    ProviderLockAndRegistryPinVerifier,
    ResourceChange,
)


def _mut(replacements: dict[str, str]) -> str:
    cfg = hardened_reference_config()
    for old, new in replacements.items():
        assert old in cfg, f"Missing anchor {old}"
        cfg = cfg.replace(old, new, 1)
    return cfg


def _clean_plan_resources() -> list[dict]:
    tags = {
        "owner": "platform-secops",
        "environment": "production",
        "cost_center": "CC-4100",
        "data_classification": "confidential",
    }
    return [
        {
            "address": "aws_s3_bucket.audit",
            "type": "aws_s3_bucket",
            "values": {
                "region": "us-east-1",
                "tags": dict(tags),
                "block_public_acls": True,
                "restrict_public_buckets": True,
                "sse_kms_enabled": True,
            },
        },
        {
            "address": "aws_security_group.app",
            "type": "aws_security_group",
            "values": {
                "region": "us-east-1",
                "tags": dict(tags),
                "ingress": [{"cidr_blocks": ["10.20.0.0/16"], "from_port": 443}],
            },
        },
        {
            "address": "aws_iam_policy.reader",
            "type": "aws_iam_policy",
            "values": {
                "region": "us-east-1",
                "tags": dict(tags),
                "statements": [{"effect": "Allow", "actions": ["s3:GetObject"], "resources": ["arn:aws:s3:::audit/*"]}],
            },
        },
        {
            "address": "aws_db_instance.orders",
            "type": "aws_db_instance",
            "values": {
                "region": "us-east-1",
                "tags": dict(tags),
                "storage_encrypted": True,
                "publicly_accessible": False,
            },
        },
        {
            "address": "aws_instance.worker",
            "type": "aws_instance",
            "values": {
                "region": "us-east-1",
                "tags": dict(tags),
                "http_tokens": "required",
                "http_put_response_hop_limit": 1,
            },
        },
    ]


class TestIACStaticAuditorAndSARIF(unittest.TestCase):
    def test_001_hardened_reference_zero_findings(self) -> None:
        findings = audit_iac_config(hardened_reference_config(), "prod/main.tf")
        self.assertEqual(findings, [])
        sc = compute_readiness_score(findings)
        self.assertEqual(sc["score"], 100)
        self.assertEqual(sc["grade"], "A")
        self.assertFalse(sc["release_blocked"])

    def test_002_rules_meta_complete_18(self) -> None:
        self.assertEqual(len(RULES_META), 18)
        for i in range(1, 19):
            self.assertIn(f"IAC{i:03d}", RULES_META)

    def test_003_sarif_210_schema_valid(self) -> None:
        bad = _mut({"encrypt        = true": "encrypt        = false", "http_tokens                 = \"required\"": "http_tokens                 = \"optional\""})
        findings = audit_iac_config(bad, "bad/main.tf")
        sarif = export_sarif_210(findings, "bad/main.tf")
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 18)
        rids = {r["ruleId"] for r in sarif["runs"][0]["results"]}
        self.assertIn("IAC002", rids)
        self.assertIn("IAC017", rids)
        json.dumps(sarif)

    def test_004_empty_config_triggers_release_block(self) -> None:
        findings = audit_iac_config("", "empty.tf")
        sc = compute_readiness_score(findings)
        self.assertTrue(sc["release_blocked"])
        self.assertEqual(sc["grade"], "F")
        self.assertGreaterEqual(len(findings), 12)

    def test_005_iac001_aws_access_key(self) -> None:
        cfg = hardened_reference_config() + '\naccess_key = "AKIAIOSFODNN7EXAMPLE"\n'
        self.assertIn("IAC001", {f.rule_id for f in audit_iac_config(cfg)})

    def test_006_iac001_aws_secret_key(self) -> None:
        cfg = hardened_reference_config() + '\naws_secret_access_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"\n'
        self.assertIn("IAC001", {f.rule_id for f in audit_iac_config(cfg)})

    def test_007_iac001_literal_db_password(self) -> None:
        cfg = hardened_reference_config() + '\ndb_password = "SuperSecretProdPassword123!"\n'
        self.assertIn("IAC001", {f.rule_id for f in audit_iac_config(cfg)})

    def test_008_iac001_github_pat_literal(self) -> None:
        cfg = hardened_reference_config() + '\ntoken = "ghp_1234567890abcdef1234567890abcdef1234"\n'
        self.assertIn("IAC001", {f.rule_id for f in audit_iac_config(cfg)})

    def test_009_iac002_local_backend_forbidden(self) -> None:
        cfg = _mut({'backend "s3"': 'backend "local"'})
        self.assertIn("IAC002", {f.rule_id for f in audit_iac_config(cfg)})

    def test_010_iac002_unencrypted_remote_backend(self) -> None:
        cfg = _mut({"encrypt        = true": "encrypt        = false"})
        self.assertIn("IAC002", {f.rule_id for f in audit_iac_config(cfg)})

    def test_011_iac003_state_locking_disabled(self) -> None:
        cfg = _mut({"use_lockfile   = true": "use_lockfile   = false"})
        self.assertIn("IAC003", {f.rule_id for f in audit_iac_config(cfg)})

    def test_012_iac003_missing_lock_mechanisms(self) -> None:
        cfg = _mut({"use_lockfile   = true": "# no lockfile", 'dynamodb_table = "prod-tofu-state-locks"': "# no ddb"})
        self.assertIn("IAC003", {f.rule_id for f in audit_iac_config(cfg)})

    def test_013_iac004_public_read_acl(self) -> None:
        cfg = hardened_reference_config() + '\nacl = "public-read"\n'
        self.assertIn("IAC004", {f.rule_id for f in audit_iac_config(cfg)})

    def test_014_iac004_block_public_acls_false(self) -> None:
        cfg = _mut({"block_public_acls       = true": "block_public_acls       = false"})
        self.assertIn("IAC004", {f.rule_id for f in audit_iac_config(cfg)})

    def test_015_iac004_restrict_public_buckets_false(self) -> None:
        cfg = _mut({"restrict_public_buckets = true": "restrict_public_buckets = false"})
        self.assertIn("IAC004", {f.rule_id for f in audit_iac_config(cfg)})

    def test_016_iac005_ssh_world_open(self) -> None:
        cfg = _mut({'ingress_cidr = "10.20.0.0/16"': 'ingress_cidr = "0.0.0.0/0"', "ingress_port = 443": "ingress_port = 22"})
        self.assertIn("IAC005", {f.rule_id for f in audit_iac_config(cfg)})

    def test_017_iac005_ipv6_world_open_postgres(self) -> None:
        cfg = _mut({'ingress_cidr = "10.20.0.0/16"': 'ingress_cidr = "::/0"', "ingress_port = 443": "ingress_port = 5432"})
        self.assertIn("IAC005", {f.rule_id for f in audit_iac_config(cfg)})

    def test_018_iac006_wildcard_iam_policy(self) -> None:
        cfg = _mut({'policy_action   = "s3:GetObject"': 'policy_action   = "*"', 'policy_resource = "arn:aws:s3:::prod-tofu-state-vault/app/*"': 'policy_resource = "*"'})
        self.assertIn("IAC006", {f.rule_id for f in audit_iac_config(cfg)})

    def test_019_iac006_admin_access_attached(self) -> None:
        cfg = hardened_reference_config() + '\npolicy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"\n'
        self.assertIn("IAC006", {f.rule_id for f in audit_iac_config(cfg)})

    def test_020_iac007_unpinned_provider_version(self) -> None:
        cfg = _mut({'version = "~> 5.80.0"': 'version = ">= 5.0"'})
        self.assertIn("IAC007", {f.rule_id for f in audit_iac_config(cfg)})

    def test_021_iac007_lockfile_not_verified(self) -> None:
        cfg = _mut({"provider_lockfile_verified = true": "provider_lockfile_verified = false"})
        self.assertIn("IAC007", {f.rule_id for f in audit_iac_config(cfg)})

    def test_022_iac008_mutable_git_main_branch(self) -> None:
        cfg = _mut({"ref=4b825dc642cb6eb9a060e54bf8d69288fbee4904": "ref=main"})
        self.assertIn("IAC008", {f.rule_id for f in audit_iac_config(cfg)})

    def test_023_iac008_mutable_git_tag(self) -> None:
        cfg = _mut({"ref=4b825dc642cb6eb9a060e54bf8d69288fbee4904": "ref=v1.2.3"})
        self.assertIn("IAC008", {f.rule_id for f in audit_iac_config(cfg)})

    def test_024_iac009_storage_encrypted_false(self) -> None:
        cfg = _mut({"storage_encrypted = true": "storage_encrypted = false"})
        self.assertIn("IAC009", {f.rule_id for f in audit_iac_config(cfg)})

    def test_025_iac009_kms_rotation_false(self) -> None:
        cfg = _mut({"kms_key_rotation  = true": "kms_key_rotation  = false"})
        self.assertIn("IAC009", {f.rule_id for f in audit_iac_config(cfg)})

    def test_026_iac010_client_encryption_not_enforced(self) -> None:
        cfg = _mut({"enforced = true": "enforced = false"})
        self.assertIn("IAC010", {f.rule_id for f in audit_iac_config(cfg)})

    def test_027_iac010_missing_aes_gcm(self) -> None:
        cfg = _mut({'method "aes_gcm"': 'method "unencrypted"'})
        self.assertIn("IAC010", {f.rule_id for f in audit_iac_config(cfg)})

    def test_028_iac011_auto_approve_enabled(self) -> None:
        cfg = _mut({"auto_approve_disabled      = true": "auto_approve_disabled      = false"})
        self.assertIn("IAC011", {f.rule_id for f in audit_iac_config(cfg)})

    def test_029_iac011_cli_auto_approve_flag(self) -> None:
        cfg = hardened_reference_config() + "\n# tofu apply -auto-approve\n"
        self.assertIn("IAC011", {f.rule_id for f in audit_iac_config(cfg)})

    def test_030_iac012_opa_gate_advisory(self) -> None:
        cfg = _mut({'opa_policy_gate            = "enforce"': 'opa_policy_gate            = "warn"'})
        self.assertIn("IAC012", {f.rule_id for f in audit_iac_config(cfg)})

    def test_031_iac012_opa_gate_off(self) -> None:
        cfg = _mut({'opa_policy_gate            = "enforce"': 'opa_policy_gate            = "off"'})
        self.assertIn("IAC012", {f.rule_id for f in audit_iac_config(cfg)})

    def test_032_iac013_drift_interval_too_long(self) -> None:
        cfg = _mut({"drift_detection_interval_h = 6": "drift_detection_interval_h = 72"})
        self.assertIn("IAC013", {f.rule_id for f in audit_iac_config(cfg)})

    def test_033_iac013_drift_interval_zero(self) -> None:
        cfg = _mut({"drift_detection_interval_h = 6": "drift_detection_interval_h = 0"})
        self.assertIn("IAC013", {f.rule_id for f in audit_iac_config(cfg)})

    def test_034_iac014_password_var_not_sensitive(self) -> None:
        cfg = _mut({"sensitive = true": "sensitive = false"})
        self.assertIn("IAC014", {f.rule_id for f in audit_iac_config(cfg)})

    def test_035_iac015_missing_cost_center_tag(self) -> None:
        cfg = _mut({'cost_center         = "CC-4100"': '# removed'})
        self.assertIn("IAC015", {f.rule_id for f in audit_iac_config(cfg)})

    def test_036_iac016_prevent_destroy_false(self) -> None:
        cfg = _mut({"prevent_destroy = true": "prevent_destroy = false"})
        self.assertIn("IAC016", {f.rule_id for f in audit_iac_config(cfg)})

    def test_037_iac017_imdsv1_optional(self) -> None:
        cfg = _mut({'http_tokens                 = "required"': 'http_tokens                 = "optional"'})
        self.assertIn("IAC017", {f.rule_id for f in audit_iac_config(cfg)})

    def test_038_iac017_imds_hop_limit_too_high(self) -> None:
        cfg = _mut({"http_put_response_hop_limit = 1": "http_put_response_hop_limit = 2"})
        self.assertIn("IAC017", {f.rule_id for f in audit_iac_config(cfg)})

    def test_039_iac018_short_log_retention(self) -> None:
        cfg = _mut({"log_retention_days         = 365": "log_retention_days         = 30"})
        self.assertIn("IAC018", {f.rule_id for f in audit_iac_config(cfg)})

    def test_040_iac018_vpc_flow_logs_disabled(self) -> None:
        cfg = _mut({"vpc_flow_logs_enabled      = true": "vpc_flow_logs_enabled      = false"})
        self.assertIn("IAC018", {f.rule_id for f in audit_iac_config(cfg)})


class TestOpenTofuStateDriftAndLocks(unittest.TestCase):
    def test_041_state_seal_and_verify_pass(self) -> None:
        eng = OpenTofuStateEncryptorVerifier(b"prod-kms-key-material-2027", "kms-prod-v2")
        state = {"version": 4, "resources": [{"type": "aws_vpc", "id": "vpc-123"}]}
        env = eng.seal_state_snapshot(state, serial=42)
        res = eng.verify_envelope(env, state)
        self.assertTrue(res["valid"])
        self.assertEqual(res["serial"], 42)

    def test_042_state_tampered_payload_detected(self) -> None:
        eng = OpenTofuStateEncryptorVerifier(b"prod-kms-key-material-2027", "kms-prod-v2")
        state = {"version": 4, "resources": [{"type": "aws_vpc", "id": "vpc-123"}]}
        env = eng.seal_state_snapshot(state, serial=42)
        tampered = {"version": 4, "resources": [{"type": "aws_vpc", "id": "vpc-999"}]}
        res = eng.verify_envelope(env, tampered)
        self.assertFalse(res["valid"])
        self.assertIn("STATE_PAYLOAD_DIGEST_TAMPERED", res["reasons"])

    def test_043_state_short_key_raises(self) -> None:
        with self.assertRaises(ValueError):
            OpenTofuStateEncryptorVerifier(b"short")

    def test_044_state_wrong_key_id_fails(self) -> None:
        eng1 = OpenTofuStateEncryptorVerifier(b"prod-kms-key-material-2027", "kms-v1")
        eng2 = OpenTofuStateEncryptorVerifier(b"prod-kms-key-material-2027", "kms-v2")
        state = {"version": 4}
        env = eng1.seal_state_snapshot(state, 1)
        res = eng2.verify_envelope(env, state)
        self.assertFalse(res["valid"])
        self.assertIn("KEY_ID_MISMATCH", res["reasons"])

    def test_045_plaintext_secret_scanner_hits(self) -> None:
        raw = '{"password": "plaintext-db-password", "key": "AKIAIOSFODNN7EXAMPLE"}'
        hits = OpenTofuStateEncryptorVerifier.scan_state_for_plaintext_secrets(raw)
        self.assertIn("AWS_ACCESS_KEY", hits)
        self.assertIn("PLAINTEXT_PASSWORD_FIELD", hits)

    def test_046_plaintext_secret_scanner_clean(self) -> None:
        hits = OpenTofuStateEncryptorVerifier.scan_state_for_plaintext_secrets('{"encrypted_ciphertext": "base64data"}')
        self.assertEqual(hits, [])

    def test_047_blast_radius_standard_merge(self) -> None:
        br = PlanBlastRadiusAnalyzer()
        out = br.analyze([ResourceChange("aws_cloudwatch_log_group.app", "aws_cloudwatch_log_group", ("create",), monthly_delta_usd=12.0)])
        self.assertEqual(out["approval_tier"], "STANDARD_AUTOMATED_MERGE")
        self.assertEqual(out["stateful_destroys"], 0)

    def test_048_blast_radius_stateful_replace_blocks(self) -> None:
        br = PlanBlastRadiusAnalyzer()
        out = br.analyze([ResourceChange("aws_db_instance.orders", "aws_db_instance", ("delete", "create"), monthly_delta_usd=0.0)])
        self.assertEqual(out["approval_tier"], "BLOCK_SECURITY_AND_CAB_APPROVAL")
        self.assertEqual(out["stateful_destroys"], 1)
        self.assertIn("aws_db_instance.orders", out["flagged_addresses"])

    def test_049_blast_radius_cost_spike_peer_review(self) -> None:
        br = PlanBlastRadiusAnalyzer(max_monthly_cost_delta_usd=250.0)
        out = br.analyze([ResourceChange("aws_eks_node_group.gpu", "aws_eks_node_group", ("create",), monthly_delta_usd=900.0)])
        self.assertEqual(out["approval_tier"], "PEER_REVIEW_REQUIRED")

    def test_050_drift_zero_changes_exit_code_0(self) -> None:
        eng = LiveDriftReconciliationEngine()
        st = {"aws_s3_bucket.logs": {"block_public_acls": True, "versioning": True}}
        res = eng.detect_drift(st, st)
        self.assertEqual(res["detailed_exit_code"], 0)
        self.assertFalse(res["has_drift"])

    def test_051_drift_security_field_critical(self) -> None:
        eng = LiveDriftReconciliationEngine()
        desired = {"aws_security_group.web": {"ingress_cidr": "10.0.0.0/16", "description": "web"}}
        live = {"aws_security_group.web": {"ingress_cidr": "0.0.0.0/0", "description": "web"}}
        res = eng.detect_drift(desired, live)
        self.assertEqual(res["detailed_exit_code"], 2)
        self.assertEqual(res["security_drifts"], 1)
        self.assertEqual(res["drifts"][0]["severity"], "CRITICAL")

    def test_052_drift_deleted_out_of_band(self) -> None:
        eng = LiveDriftReconciliationEngine()
        res = eng.detect_drift({"aws_kms_key.main": {"rotation": True}}, {})
        self.assertEqual(res["missing_live_resources"], 1)
        self.assertEqual(res["drifts"][0]["drift_type"], "DELETED_OUT_OF_BAND")

    def test_053_drift_shadow_resource_detected(self) -> None:
        eng = LiveDriftReconciliationEngine()
        res = eng.detect_drift({}, {"aws_iam_user.manual_backdoor": {"console": True}})
        self.assertEqual(res["unmanaged_shadow_resources"], 1)
        self.assertEqual(res["drifts"][0]["drift_type"], "UNMANAGED_SHADOW_RESOURCE")

    def test_054_provider_lock_valid(self) -> None:
        ver = ProviderLockAndRegistryPinVerifier()
        h1 = "h1:AbCdEf0123456789AbCdEf0123456789AbCdEf01234="
        res = ver.verify_provider_lock("registry.opentofu.org/hashicorp/aws", "5.80.1", [h1], h1)
        self.assertTrue(res["verified"])

    def test_055_provider_lock_hash_mismatch(self) -> None:
        ver = ProviderLockAndRegistryPinVerifier()
        h1 = "h1:AbCdEf0123456789AbCdEf0123456789AbCdEf01234="
        h2 = "h1:ZzYyXx9876543210ZzYyXx9876543210ZzYyXx98765="
        res = ver.verify_provider_lock("registry.opentofu.org/hashicorp/aws", "5.80.1", [h1], h2)
        self.assertFalse(res["verified"])
        self.assertIn("PROVIDER_HASH_MISMATCH_SUPPLY_CHAIN_ALERT", res["reasons"])

    def test_056_module_source_sha40_verified(self) -> None:
        ver = ProviderLockAndRegistryPinVerifier()
        res = ver.verify_module_source("git::https://github.com/org/mod.git?ref=4b825dc642cb6eb9a060e54bf8d69288fbee4904")
        self.assertTrue(res["verified"])

    def test_057_module_source_mutable_branch_blocked(self) -> None:
        ver = ProviderLockAndRegistryPinVerifier()
        res = ver.verify_module_source("git::https://github.com/org/mod.git?ref=main")
        self.assertFalse(res["verified"])
        self.assertIn("MUTABLE_GIT_MODULE_REF", res["reasons"])


class TestOPAPolicyWaiversAndGovernance(unittest.TestCase):
    def test_058_opa_clean_plan_allowed(self) -> None:
        eng = OPAPolicyDecisionEngine()
        res = eng.evaluate_plan(_clean_plan_resources())
        self.assertTrue(res["allow"])
        self.assertEqual(res["deny_count"], 0)
        self.assertEqual(res["warn_count"], 0)

    def test_059_opa_disallowed_region_denied(self) -> None:
        eng = OPAPolicyDecisionEngine()
        plan = _clean_plan_resources()
        plan[0]["values"]["region"] = "ap-southeast-3"
        res = eng.evaluate_plan(plan)
        self.assertFalse(res["allow"])
        self.assertTrue(any(v.policy_id == "OPA001" for v in res["violations"]))

    def test_060_opa_missing_tags_warn_only(self) -> None:
        eng = OPAPolicyDecisionEngine()
        plan = _clean_plan_resources()
        del plan[0]["values"]["tags"]["cost_center"]
        res = eng.evaluate_plan(plan)
        self.assertTrue(res["allow"])
        self.assertEqual(res["warn_count"], 1)

    def test_061_opa_public_s3_denied(self) -> None:
        eng = OPAPolicyDecisionEngine()
        plan = _clean_plan_resources()
        plan[0]["values"]["block_public_acls"] = False
        res = eng.evaluate_plan(plan)
        self.assertFalse(res["allow"])
        self.assertTrue(any(v.policy_id == "OPA003" for v in res["violations"]))

    def test_062_opa_public_ssh_sg_denied(self) -> None:
        eng = OPAPolicyDecisionEngine()
        plan = _clean_plan_resources()
        plan[1]["values"]["ingress"] = [{"cidr_blocks": ["0.0.0.0/0"], "from_port": 22}]
        res = eng.evaluate_plan(plan)
        self.assertFalse(res["allow"])
        self.assertTrue(any(v.policy_id == "OPA005" for v in res["violations"]))

    def test_063_opa_wildcard_iam_denied(self) -> None:
        eng = OPAPolicyDecisionEngine()
        plan = _clean_plan_resources()
        plan[2]["values"]["statements"] = [{"effect": "Allow", "actions": ["*"], "resources": ["*"]}]
        res = eng.evaluate_plan(plan)
        self.assertFalse(res["allow"])
        self.assertTrue(any(v.policy_id == "OPA006" for v in res["violations"]))

    def test_064_opa_unencrypted_rds_denied(self) -> None:
        eng = OPAPolicyDecisionEngine()
        plan = _clean_plan_resources()
        plan[3]["values"]["storage_encrypted"] = False
        res = eng.evaluate_plan(plan)
        self.assertFalse(res["allow"])
        self.assertTrue(any(v.policy_id == "OPA007" for v in res["violations"]))

    def test_065_opa_imdsv1_denied(self) -> None:
        eng = OPAPolicyDecisionEngine()
        plan = _clean_plan_resources()
        plan[4]["values"]["http_tokens"] = "optional"
        res = eng.evaluate_plan(plan)
        self.assertFalse(res["allow"])
        self.assertTrue(any(v.policy_id == "OPA009" for v in res["violations"]))

    def test_066_waiver_rejects_non_waivable_critical(self) -> None:
        gov = IaCWaiverAndBreakGlassGovernor()
        res = gov.register_waiver("OPA003", "aws_s3_bucket.audit", "SEC-101", "ciso@corp.io", 1700000000, 1700500000)
        self.assertFalse(res["accepted"])
        self.assertEqual(res["reason"], "CRITICAL_POLICY_NON_WAIVABLE")

    def test_067_waiver_rejects_over_30_days(self) -> None:
        gov = IaCWaiverAndBreakGlassGovernor()
        res = gov.register_waiver("OPA001", "aws_s3_bucket.eu", "SEC-102", "lead@corp.io", 1700000000, 1700000000 + 35 * 86400)
        self.assertFalse(res["accepted"])
        self.assertEqual(res["reason"], "WAIVER_TTL_EXCEEDS_30_DAYS")

    def test_068_waiver_accepts_valid_and_expires(self) -> None:
        gov = IaCWaiverAndBreakGlassGovernor()
        reg = gov.register_waiver("OPA001", "aws_s3_bucket.eu", "CAB-2027", "lead@corp.io", 1700000000, 1700000000 + 7 * 86400)
        self.assertTrue(reg["accepted"])
        v = [PolicyViolation("OPA001", "HIGH", "aws_s3_bucket.eu", "Region")]
        active = gov.apply_waivers(v, now_epoch=1700000000 + 3 * 86400)
        self.assertTrue(active["allow"])
        self.assertEqual(len(active["waived"]), 1)
        expired = gov.apply_waivers(v, now_epoch=1700000000 + 10 * 86400)
        self.assertFalse(expired["allow"])
        self.assertEqual(len(expired["expired_waivers"]), 1)

    def test_069_multi_account_prod_branch_guardrail(self) -> None:
        ev = MultiAccountGuardrailEvaluator({"111122223333"}, {"999988887777"})
        ok = ev.evaluate_deployment("production", "111122223333", "111122223333", "refs/heads/main")
        self.assertTrue(ok["allowed"])
        bad = ev.evaluate_deployment("production", "111122223333", "111122223333", "refs/heads/feature/test")
        self.assertFalse(bad["allowed"])
        self.assertIn("PROD_APPLY_MUST_ORIGINATE_FROM_MAIN_BRANCH", bad["reasons"])

    def test_070_multi_account_sandbox_in_prod_denied(self) -> None:
        ev = MultiAccountGuardrailEvaluator({"111122223333"}, {"999988887777"})
        bad = ev.evaluate_deployment("sandbox", "111122223333", "999988887777", "refs/heads/dev")
        self.assertFalse(bad["allowed"])
        self.assertIn("SANDBOX_WORKSPACE_FORBIDDEN_IN_PROD_ACCOUNT", bad["reasons"])

    def test_071_audit_chain_verify_and_tamper_detect(self) -> None:
        ch = IaCAuditChain(b"laabe-iac-audit-signing-key-2027")
        ch.append("PLAN_APPROVED", "ci-bot", {"plan_sha": "abc"}, 1700000001)
        ch.append("OPA_PASSED", "opa-gate", {"denies": 0}, 1700000002)
        ok, msg = ch.verify()
        self.assertTrue(ok)
        self.assertEqual(msg, "VERIFIED_2_ENTRIES")
        ch._entries[0]["payload"]["plan_sha"] = "evil"
        ok2, msg2 = ch.verify()
        self.assertFalse(ok2)
        self.assertIn("HMAC_TAMPERED", msg2)

    def test_072_opa_malformed_payload_fail_closed(self) -> None:
        eng = OPAPolicyDecisionEngine(fail_closed=True)
        res = eng.evaluate_plan("not-a-list")  # type: ignore[arg-type]
        self.assertFalse(res["allow"])
        self.assertEqual(res["deny_count"], 1)


def _register_parametric_tests() -> None:
    # 73..112: 40 static rule & readiness scoring parametric checks
    rule_muts = [
        ("IAC002", {"encrypt        = true": "encrypt        = false"}),
        ("IAC003", {"use_lockfile   = true": "use_lockfile   = false"}),
        ("IAC004", {"block_public_acls       = true": "block_public_acls       = false"}),
        ("IAC005", {'ingress_cidr = "10.20.0.0/16"': 'ingress_cidr = "0.0.0.0/0"', "ingress_port = 443": "ingress_port = 3389"}),
        ("IAC006", {'policy_action   = "s3:GetObject"': 'policy_action   = "*"', 'policy_resource = "arn:aws:s3:::prod-tofu-state-vault/app/*"': 'policy_resource = "*"'}),
        ("IAC007", {"provider_lockfile_verified = true": "provider_lockfile_verified = false"}),
        ("IAC008", {"ref=4b825dc642cb6eb9a060e54bf8d69288fbee4904": "ref=develop"}),
        ("IAC009", {"storage_encrypted = true": "storage_encrypted = false"}),
        ("IAC010", {"enforced = true": "enforced = false"}),
        ("IAC011", {"saved_plan_required        = true": "saved_plan_required        = false"}),
        ("IAC012", {'opa_policy_gate            = "enforce"': 'opa_policy_gate            = "disabled"'}),
        ("IAC013", {"drift_detection_interval_h = 6": "drift_detection_interval_h = 48"}),
        ("IAC014", {"sensitive = true": "sensitive = false"}),
        ("IAC015", {'owner               = "platform-secops"': '# removed'}),
        ("IAC016", {"prevent_destroy = true": "prevent_destroy = false"}),
        ("IAC017", {"http_put_response_hop_limit = 1": "http_put_response_hop_limit = 3"}),
        ("IAC018", {"audit_trail_multi_region   = true": "audit_trail_multi_region   = false"}),
        ("IAC004", {"restrict_public_buckets = true": "restrict_public_buckets = false"}),
        ("IAC009", {"kms_key_rotation  = true": "kms_key_rotation  = false"}),
        ("IAC018", {"log_retention_days         = 365": "log_retention_days         = 90"}),
    ]
    for idx in range(1, 41):
        rid, mdict = rule_muts[(idx - 1) % len(rule_muts)]

        def _mk_rule(r=rid, m=mdict, n=idx):
            def _t(self: unittest.TestCase) -> None:
                cfg = _mut(m)
                findings = audit_iac_config(cfg, f"env{n}/main.tf")
                self.assertIn(r, {f.rule_id for f in findings})
                sarif = export_sarif_210(findings, f"env{n}/main.tf")
                self.assertEqual(sarif["version"], "2.1.0")
                self.assertGreaterEqual(len(sarif["runs"][0]["results"]), 1)
            return _t

        setattr(TestIACStaticAuditorAndSARIF, f"test_{72 + idx:03d}_rule_sarif_case_{idx:02d}", _mk_rule())

    # 113..152: 40 OpenTofu state encryption & envelope verification cases
    for idx in range(1, 41):
        def _mk_enc(i=idx):
            def _t(self: unittest.TestCase) -> None:
                key = f"opentofu-kms-envelope-key-{i:04d}".encode("utf-8")
                eng = OpenTofuStateEncryptorVerifier(key, f"kms-key-{i:02d}")
                doc = {"serial": i, "workspace": f"ws-{i}", "outputs": {"vpc_id": f"vpc-{i:04d}"}}
                env = eng.seal_state_snapshot(doc, serial=i)
                self.assertTrue(eng.verify_envelope(env, doc)["valid"])
                bad_env = dict(env, hmac_tag="0" * 64)
                self.assertFalse(eng.verify_envelope(bad_env, doc)["valid"])
            return _t

        setattr(TestOpenTofuStateDriftAndLocks, f"test_{112 + idx:03d}_state_envelope_case_{idx:02d}", _mk_enc())

    # 153..192: 40 Blast-radius & cost-delta evaluation cases
    for idx in range(1, 41):
        def _mk_br(i=idx):
            def _t(self: unittest.TestCase) -> None:
                br = PlanBlastRadiusAnalyzer(max_auto_changes=5, max_monthly_cost_delta_usd=300.0)
                if i % 3 == 0:
                    ch = [ResourceChange(f"aws_db_instance.db_{i}", "aws_db_instance", ("delete",), monthly_delta_usd=-50.0)]
                    self.assertEqual(br.analyze(ch)["approval_tier"], "BLOCK_SECURITY_AND_CAB_APPROVAL")
                elif i % 3 == 1:
                    ch = [ResourceChange(f"aws_eks_cluster.c_{i}", "aws_eks_cluster", ("create",), monthly_delta_usd=400.0 + i)]
                    self.assertEqual(br.analyze(ch)["approval_tier"], "PEER_REVIEW_REQUIRED")
                else:
                    ch = [ResourceChange(f"aws_ssm_parameter.p_{i}", "aws_ssm_parameter", ("update",), monthly_delta_usd=1.0)]
                    self.assertEqual(br.analyze(ch)["approval_tier"], "STANDARD_AUTOMATED_MERGE")
            return _t

        setattr(TestOpenTofuStateDriftAndLocks, f"test_{152 + idx:03d}_blast_radius_case_{idx:02d}", _mk_br())

    # 193..232: 40 Live drift reconciliation & provider lock cases
    for idx in range(1, 41):
        def _mk_drift(i=idx):
            def _t(self: unittest.TestCase) -> None:
                eng = LiveDriftReconciliationEngine()
                desired = {f"aws_s3_bucket.b{i}": {"block_public_acls": True, "tag_env": "prod"}}
                if i % 2 == 0:
                    live = {f"aws_s3_bucket.b{i}": {"block_public_acls": False, "tag_env": "prod"}}
                    out = eng.detect_drift(desired, live)
                    self.assertEqual(out["security_drifts"], 1)
                    self.assertEqual(out["detailed_exit_code"], 2)
                else:
                    live = {f"aws_s3_bucket.b{i}": {"block_public_acls": True, "tag_env": f"staging-{i}"}}
                    out = eng.detect_drift(desired, live)
                    self.assertEqual(out["security_drifts"], 0)
                    self.assertEqual(out["total_drifted"], 1)
            return _t

        setattr(TestOpenTofuStateDriftAndLocks, f"test_{192 + idx:03d}_drift_reconcile_case_{idx:02d}", _mk_drift())

    # 233..272: 40 OPA/Rego policy evaluation & provider/module verification cases
    ports = [22, 3389, 5432, 3306, 6379, 27017]
    for idx in range(1, 41):
        def _mk_opa(i=idx):
            def _t(self: unittest.TestCase) -> None:
                eng = OPAPolicyDecisionEngine()
                plan = _clean_plan_resources()
                port = ports[i % len(ports)]
                if i % 2 == 0:
                    plan[1]["values"]["ingress"] = [{"cidr_blocks": ["0.0.0.0/0"], "from_port": port}]
                    res = eng.evaluate_plan(plan)
                    self.assertFalse(res["allow"])
                    self.assertTrue(any(v.policy_id == "OPA005" for v in res["violations"]))
                else:
                    plan[1]["values"]["ingress"] = [{"cidr_blocks": [f"10.{i}.0.0/24"], "from_port": port}]
                    res = eng.evaluate_plan(plan)
                    self.assertTrue(res["allow"])
            return _t

        setattr(TestOPAPolicyWaiversAndGovernance, f"test_{232 + idx:03d}_opa_sg_port_case_{idx:02d}", _mk_opa())

    # 273..312: 40 Waiver TTL, Multi-Account Guardrail & HMAC Audit Chain cases
    for idx in range(1, 21):
        def _mk_w(i=idx):
            def _t(self: unittest.TestCase) -> None:
                gov = IaCWaiverAndBreakGlassGovernor()
                base = 1750000000
                days = (i % 28) + 1
                reg = gov.register_waiver("OPA004", f"aws_s3_bucket.x{i}", f"SEC-{1000 + i}", f"sec{i}@corp.io", base, base + days * 86400)
                self.assertTrue(reg["accepted"])
                v = [PolicyViolation("OPA004", "HIGH", f"aws_s3_bucket.x{i}", "SSE-KMS migration")]
                self.assertTrue(gov.apply_waivers(v, base + 3600)["allow"])
                self.assertFalse(gov.apply_waivers(v, base + (days + 1) * 86400)["allow"])
            return _t

        setattr(TestOPAPolicyWaiversAndGovernance, f"test_{272 + idx:03d}_waiver_lifecycle_case_{idx:02d}", _mk_w())

    for idx in range(1, 21):
        def _mk_ch(i=idx):
            def _t(self: unittest.TestCase) -> None:
                ch = IaCAuditChain(f"iac-chain-key-2027-{i:03d}".encode("utf-8"))
                steps = (i % 4) + 2
                for s in range(1, steps + 1):
                    ch.append("APPLY_STAGE", f"runner-{i}", {"step": s, "workspace": f"prod-{i}"}, 1750000000 + s)
                ok, msg = ch.verify()
                self.assertTrue(ok)
                self.assertEqual(msg, f"VERIFIED_{steps}_ENTRIES")
            return _t

        setattr(TestOPAPolicyWaiversAndGovernance, f"test_{292 + idx:03d}_audit_chain_case_{idx:02d}", _mk_ch())


_register_parametric_tests()


if __name__ == "__main__":
    unittest.main()
