#!/usr/bin/env python3
"""
Book296 Zero-Dependency Test Suite -- 310 Independent Unit Tests (101st Open-Source Book Lab).
Covers SLS001-SLS018 + SARIF 2.1.0, OIDC Workload Identity Verification, Fulcio/Cosign/Rekor Merkle Ledger,
SLSA Level 3 Provenance, SBOM/Lockfile Drift, CVE/KEV/OpenVEX Risk Gate, Admission Policy & HMAC Audit Chain.
"""
from __future__ import annotations

import json
import unittest

from oidc_cosign_slsa_verifier_engine import (
    KeylessCosignAndRekorLedger,
    OIDCWorkloadIdentityVerifier,
    SLSALevel3ProvenanceEngine,
    dsse_pae,
)
from sbom_vex_admission_policy_engine import (
    AdmissionControllerPolicyEngine,
    CVEVEXRiskGate,
    SBOMDependencyAndDriftEngine,
    SupplyChainAuditChain,
)
from supply_chain_slsa_auditor import (
    RULES_META,
    audit_supply_chain_manifest,
    compute_readiness_score,
    export_sarif_210,
    hardened_reference_manifest,
)

GOOD_DIGEST_HEX = "0123456789abcdef" * 4
GOOD_DIGEST = f"sha256:{GOOD_DIGEST_HEX}"
GOOD_COMMIT = "11bd71901bbe5b1630ceea73d27597364c9af683"
GOOD_IMAGE = f"ghcr.io/laabe-studio/payments-api@{GOOD_DIGEST}"
GOOD_ISS = "https://token.actions.githubusercontent.com"
GOOD_WF_REF = "https://github.com/laabe-studio/payments-api/.github/workflows/release.yml@refs/tags/v2.19.0"
GOOD_ID_RX = r"^https://github\.com/laabe-studio/payments-api/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+$"
TRUSTED_BUILDER = "https://github.com/slsa-framework/slsa-github-generator/.github/workflows/generator_container_slsa3.yml"


def _mut(replacements: dict[str, str]) -> str:
    cfg = hardened_reference_manifest()
    for old, new in replacements.items():
        assert old in cfg, f"Missing anchor {old}"
        cfg = cfg.replace(old, new, 1)
    return cfg


class TestSLSStaticAuditorAndSARIF(unittest.TestCase):
    def test_001_hardened_reference_zero_findings(self) -> None:
        findings = audit_supply_chain_manifest(hardened_reference_manifest(), ".github/workflows/release.yml")
        self.assertEqual(findings, [])
        sc = compute_readiness_score(findings)
        self.assertEqual(sc["score"], 100)
        self.assertEqual(sc["grade"], "A")
        self.assertFalse(sc["release_blocked"])

    def test_002_rules_meta_complete_18(self) -> None:
        self.assertEqual(len(RULES_META), 18)
        for i in range(1, 19):
            self.assertIn(f"SLS{i:03d}", RULES_META)

    def test_003_sarif_210_schema_valid(self) -> None:
        bad = _mut({"cosign_keyless_sign: true": "cosign_keyless_sign: false", "waiver_max_days: 14": "waiver_max_days: 90"})
        findings = audit_supply_chain_manifest(bad, "bad.yml")
        sarif = export_sarif_210(findings, "bad.yml")
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 18)
        rids = {r["ruleId"] for r in sarif["runs"][0]["results"]}
        self.assertIn("SLS007", rids)
        self.assertIn("SLS017", rids)
        json.dumps(sarif)

    def test_004_empty_manifest_blocked_grade_f(self) -> None:
        findings = audit_supply_chain_manifest("", "empty.yml")
        sc = compute_readiness_score(findings)
        self.assertTrue(sc["release_blocked"])
        self.assertEqual(sc["grade"], "F")
        self.assertGreaterEqual(len(findings), 12)

    def test_005_sls001_aws_secret(self) -> None:
        cfg = hardened_reference_manifest() + "\nAWS_SECRET_ACCESS_KEY: wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n"
        self.assertIn("SLS001", {f.rule_id for f in audit_supply_chain_manifest(cfg)})

    def test_006_sls001_npm_token(self) -> None:
        cfg = hardened_reference_manifest() + "\nNPM_TOKEN: npm_1234567890abcdef123456\n"
        self.assertIn("SLS001", {f.rule_id for f in audit_supply_chain_manifest(cfg)})

    def test_007_sls001_private_key(self) -> None:
        cfg = hardened_reference_manifest() + "\n-----BEGIN RSA PRIVATE KEY-----\n"
        self.assertIn("SLS001", {f.rule_id for f in audit_supply_chain_manifest(cfg)})

    def test_008_sls001_ghp_token(self) -> None:
        cfg = hardened_reference_manifest() + "\ntoken: ghp_1234567890abcdefghij1234\n"
        self.assertIn("SLS001", {f.rule_id for f in audit_supply_chain_manifest(cfg)})

    def test_009_sls002_mutable_v4_tag(self) -> None:
        cfg = _mut({"actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683": "actions/checkout@v4"})
        self.assertIn("SLS002", {f.rule_id for f in audit_supply_chain_manifest(cfg)})

    def test_010_sls002_mutable_main_branch(self) -> None:
        cfg = _mut({"sigstore/cosign-installer@3454372f431854a21c3e2f5650c746f598945790": "sigstore/cosign-installer@main"})
        self.assertIn("SLS002", {f.rule_id for f in audit_supply_chain_manifest(cfg)})

    def test_011_sls003_write_all(self) -> None:
        cfg = _mut({"top_level_permissions: contents:read": "permissions: write-all"})
        self.assertIn("SLS003", {f.rule_id for f in audit_supply_chain_manifest(cfg)})

    def test_012_sls004_global_id_token(self) -> None:
        cfg = _mut({"oidc_id_token_global: false": "oidc_id_token_global: true"})
        self.assertIn("SLS004", {f.rule_id for f in audit_supply_chain_manifest(cfg)})

    def test_013_sls004_missing_job_scoped_id_token(self) -> None:
        cfg = _mut({"oidc_id_token_job_scoped: true": "oidc_id_token_job_scoped: false"})
        self.assertIn("SLS004", {f.rule_id for f in audit_supply_chain_manifest(cfg)})

    def test_014_sls005_wildcard_oidc_sub(self) -> None:
        cfg = _mut({"oidc_trust_sub: repo:laabe-studio/payments-api:ref:refs/tags/v2.19.0": "oidc_trust_sub: repo:laabe-studio/*"})
        self.assertIn("SLS005", {f.rule_id for f in audit_supply_chain_manifest(cfg)})

    def test_015_sls005_missing_oidc_aud(self) -> None:
        cfg = _mut({"oidc_trust_aud: sigstore": "# removed"})
        self.assertIn("SLS005", {f.rule_id for f in audit_supply_chain_manifest(cfg)})

    def test_016_sls006_latest_image(self) -> None:
        cfg = _mut({f"container_image: {GOOD_IMAGE}": "container_image: ghcr.io/laabe-studio/payments-api:latest"})
        self.assertIn("SLS006", {f.rule_id for f in audit_supply_chain_manifest(cfg)})

    def test_017_sls006_short_digest(self) -> None:
        cfg = _mut({f"container_image: {GOOD_IMAGE}": "container_image: ghcr.io/laabe-studio/payments-api@sha256:abcd1234"})
        self.assertIn("SLS006", {f.rule_id for f in audit_supply_chain_manifest(cfg)})

    def test_018_sls007_cosign_disabled(self) -> None:
        cfg = _mut({"cosign_keyless_sign: true": "cosign_keyless_sign: false"})
        self.assertIn("SLS007", {f.rule_id for f in audit_supply_chain_manifest(cfg)})

    def test_019_sls007_rekor_disabled(self) -> None:
        cfg = _mut({"rekor_transparency_log: true": "rekor_transparency_log: false"})
        self.assertIn("SLS007", {f.rule_id for f in audit_supply_chain_manifest(cfg)})

    def test_020_sls008_missing_issuer(self) -> None:
        cfg = _mut({"certificate_oidc_issuer: https://token.actions.githubusercontent.com": "# no issuer"})
        self.assertIn("SLS008", {f.rule_id for f in audit_supply_chain_manifest(cfg)})

    def test_021_sls008_missing_identity_regexp(self) -> None:
        cfg = _mut({r"certificate_identity_regexp: ^https://github\.com/laabe-studio/payments-api/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+$": "# none"})
        self.assertIn("SLS008", {f.rule_id for f in audit_supply_chain_manifest(cfg)})

    def test_022_sls009_missing_slsa_predicate(self) -> None:
        cfg = _mut({"provenance_predicate_type: https://slsa.dev/provenance/v1": "provenance_predicate_type: custom"})
        self.assertIn("SLS009", {f.rule_id for f in audit_supply_chain_manifest(cfg)})

    def test_023_sls009_dsse_false(self) -> None:
        cfg = _mut({"dsse_envelope: true": "dsse_envelope: false"})
        self.assertIn("SLS009", {f.rule_id for f in audit_supply_chain_manifest(cfg)})

    def test_024_sls010_self_hosted_runner(self) -> None:
        cfg = hardened_reference_manifest() + "\nruns-on: self-hosted\n"
        self.assertIn("SLS010", {f.rule_id for f in audit_supply_chain_manifest(cfg)})

    def test_025_sls010_ephemeral_false(self) -> None:
        cfg = _mut({"ephemeral_runner: true": "ephemeral_runner: false"})
        self.assertIn("SLS010", {f.rule_id for f in audit_supply_chain_manifest(cfg)})

    def test_026_sls011_hermetic_false(self) -> None:
        cfg = _mut({"hermetic_build: true": "hermetic_build: false"})
        self.assertIn("SLS011", {f.rule_id for f in audit_supply_chain_manifest(cfg)})

    def test_027_sls011_network_not_isolated(self) -> None:
        cfg = _mut({"build_network_isolated: true": "build_network_isolated: false"})
        self.assertIn("SLS011", {f.rule_id for f in audit_supply_chain_manifest(cfg)})

    def test_028_sls012_sbom_unsigned(self) -> None:
        cfg = _mut({"sbom_signed_attestation: true": "sbom_signed_attestation: false"})
        self.assertIn("SLS012", {f.rule_id for f in audit_supply_chain_manifest(cfg)})

    def test_029_sls012_spdx_ok(self) -> None:
        cfg = _mut({"sbom_format: cyclonedx": "sbom_format: spdx"})
        self.assertNotIn("SLS012", {f.rule_id for f in audit_supply_chain_manifest(cfg)})

    def test_030_sls013_lockfile_false(self) -> None:
        cfg = _mut({"lockfile_integrity_verified: true": "lockfile_integrity_verified: false"})
        self.assertIn("SLS013", {f.rule_id for f in audit_supply_chain_manifest(cfg)})

    def test_031_sls014_pull_request_target_head_checkout(self) -> None:
        cfg = hardened_reference_manifest() + "\non: pull_request_target\nref: ${{ github.event.pull_request.head.sha }}\n"
        self.assertIn("SLS014", {f.rule_id for f in audit_supply_chain_manifest(cfg)})

    def test_032_sls015_script_injection_issue_title(self) -> None:
        cfg = hardened_reference_manifest() + "\nrun: echo ${{ github.event.issue.title }}\n"
        self.assertIn("SLS015", {f.rule_id for f in audit_supply_chain_manifest(cfg)})

    def test_033_sls015_script_injection_pr_title(self) -> None:
        cfg = hardened_reference_manifest() + "\nrun: echo ${{ github.event.pull_request.title }}\n"
        self.assertIn("SLS015", {f.rule_id for f in audit_supply_chain_manifest(cfg)})

    def test_034_sls016_critical_cve_unblocked(self) -> None:
        cfg = _mut({"block_critical_cve: true": "block_critical_cve: false"})
        self.assertIn("SLS016", {f.rule_id for f in audit_supply_chain_manifest(cfg)})

    def test_035_sls016_kev_unblocked(self) -> None:
        cfg = _mut({"block_cisa_kev: true": "block_cisa_kev: false"})
        self.assertIn("SLS016", {f.rule_id for f in audit_supply_chain_manifest(cfg)})

    def test_036_sls017_waiver_over_30_days(self) -> None:
        cfg = _mut({"waiver_max_days: 14": "waiver_max_days: 45"})
        self.assertIn("SLS017", {f.rule_id for f in audit_supply_chain_manifest(cfg)})

    def test_037_sls017_vex_false(self) -> None:
        cfg = _mut({"vex_justification_required: true": "vex_justification_required: false"})
        self.assertIn("SLS017", {f.rule_id for f in audit_supply_chain_manifest(cfg)})

    def test_038_sls018_admission_audit_only(self) -> None:
        cfg = _mut({"admission_policy_mode: enforce": "admission_policy_mode: audit"})
        self.assertIn("SLS018", {f.rule_id for f in audit_supply_chain_manifest(cfg)})

    def test_039_single_medium_finding_grade_a(self) -> None:
        cfg = _mut({"waiver_max_days: 14": "waiver_max_days: 60"})
        sc = compute_readiness_score(audit_supply_chain_manifest(cfg))
        self.assertEqual(sc["score"], 95)
        self.assertEqual(sc["grade"], "A")
        self.assertFalse(sc["release_blocked"])

    def test_040_critical_finding_blocks_release(self) -> None:
        cfg = _mut({"cosign_keyless_sign: true": "cosign_keyless_sign: false"})
        sc = compute_readiness_score(audit_supply_chain_manifest(cfg))
        self.assertTrue(sc["release_blocked"])


class TestOIDCCosignAndSLSA3(unittest.TestCase):
    def _valid_claims(self, jti: str = "jti-001", iat: int = 1700000000, ttl: int = 300) -> dict:
        return {
            "iss": GOOD_ISS,
            "aud": "sigstore",
            "sub": "repo:laabe-studio/payments-api:ref:refs/tags/v2.19.0",
            "job_workflow_ref": GOOD_WF_REF,
            "iat": iat,
            "nbf": iat,
            "exp": iat + ttl,
            "jti": jti,
        }

    def test_041_oidc_mint_and_verify_pass(self) -> None:
        v = OIDCWorkloadIdentityVerifier("oidc-signing-secret-2027")
        tok = v.mint_token(self._valid_claims())
        res = v.verify_token(tok, 1700000100, r"repo:laabe-studio/payments-api:ref:refs/tags/v.*", GOOD_ID_RX)
        self.assertTrue(res["valid"])

    def test_042_oidc_replay_jti_blocked(self) -> None:
        v = OIDCWorkloadIdentityVerifier("oidc-signing-secret-2027")
        tok = v.mint_token(self._valid_claims("jti-dup"))
        self.assertTrue(v.verify_token(tok, 1700000100, r"repo:laabe-studio/.*")["valid"])
        rep = v.verify_token(tok, 1700000105, r"repo:laabe-studio/.*")
        self.assertFalse(rep["valid"])
        self.assertEqual(rep["reason"], "JTI_REPLAY_DETECTED")

    def test_043_oidc_expired_token_rejected(self) -> None:
        v = OIDCWorkloadIdentityVerifier("oidc-signing-secret-2027")
        tok = v.mint_token(self._valid_claims("jti-exp", iat=1700000000, ttl=120))
        res = v.verify_token(tok, 1700000200, r"repo:.*")
        self.assertFalse(res["valid"])
        self.assertEqual(res["reason"], "TOKEN_EXPIRED")

    def test_044_oidc_long_ttl_rejected(self) -> None:
        v = OIDCWorkloadIdentityVerifier("oidc-signing-secret-2027", max_ttl_seconds=600)
        tok = v.mint_token(self._valid_claims("jti-long", iat=1700000000, ttl=3600))
        res = v.verify_token(tok, 1700000100, r"repo:.*")
        self.assertFalse(res["valid"])
        self.assertEqual(res["reason"], "TTL_EXCEEDS_SHORT_LIVED_BOUND")

    def test_045_oidc_untrusted_issuer_rejected(self) -> None:
        v = OIDCWorkloadIdentityVerifier("oidc-signing-secret-2027")
        c = self._valid_claims("jti-iss")
        c["iss"] = "https://evil.example.com"
        tok = v.mint_token(c)
        res = v.verify_token(tok, 1700000100, r"repo:.*")
        self.assertEqual(res["reason"], "UNTRUSTED_ISSUER")

    def test_046_oidc_wrong_audience_rejected(self) -> None:
        v = OIDCWorkloadIdentityVerifier("oidc-signing-secret-2027")
        c = self._valid_claims("jti-aud")
        c["aud"] = "wrong-aud"
        tok = v.mint_token(c)
        res = v.verify_token(tok, 1700000100, r"repo:.*")
        self.assertEqual(res["reason"], "AUDIENCE_MISMATCH")

    def test_047_oidc_subject_policy_denied(self) -> None:
        v = OIDCWorkloadIdentityVerifier("oidc-signing-secret-2027")
        tok = v.mint_token(self._valid_claims("jti-sub"))
        res = v.verify_token(tok, 1700000100, r"repo:other-org/.*")
        self.assertEqual(res["reason"], "SUBJECT_POLICY_DENIED")

    def test_048_oidc_tampered_signature_rejected(self) -> None:
        v = OIDCWorkloadIdentityVerifier("oidc-signing-secret-2027")
        tok = v.mint_token(self._valid_claims("jti-sig"))
        bad = tok[:-4] + "AAAA"
        res = v.verify_token(bad, 1700000100, r"repo:.*")
        self.assertEqual(res["reason"], "SIGNATURE_MISMATCH")

    def test_049_dsse_pae_format(self) -> None:
        pae = dsse_pae("application/vnd.in-toto+json", b'{"a":1}')
        self.assertTrue(pae.startswith(b"DSSEv1 28 application/vnd.in-toto+json 7 "))

    def test_050_cosign_rekor_sign_and_verify_pass(self) -> None:
        ledger = KeylessCosignAndRekorLedger("fulcio-ca-secret-2027", "rekor-log-secret-2027")
        cert = ledger.issue_fulcio_ephemeral_cert(self._valid_claims(), issued_at=1700000000, ttl_seconds=600)
        stmt = SLSALevel3ProvenanceEngine.build_statement(
            "payments-api", GOOD_DIGEST_HEX, TRUSTED_BUILDER, "https://github.com/laabe-studio/payments-api", GOOD_COMMIT, ".github/workflows/release.yml", "inv-1"
        )
        bundle = ledger.sign_artifact_keyless(GOOD_DIGEST, "application/vnd.in-toto+json", stmt, cert, signed_at=1700000050)
        res = ledger.verify_bundle(bundle, GOOD_DIGEST, GOOD_ID_RX, GOOD_ISS)
        self.assertTrue(res["verified"])
        self.assertEqual(res["log_index"], 0)

    def test_051_cosign_verify_digest_mismatch_fails(self) -> None:
        ledger = KeylessCosignAndRekorLedger("fulcio-ca-secret-2027", "rekor-log-secret-2027")
        cert = ledger.issue_fulcio_ephemeral_cert(self._valid_claims(), 1700000000, 600)
        bundle = ledger.sign_artifact_keyless(GOOD_DIGEST, "application/vnd.in-toto+json", {"ok": True}, cert, 1700000020)
        res = ledger.verify_bundle(bundle, "sha256:" + "f" * 64, GOOD_ID_RX, GOOD_ISS)
        self.assertFalse(res["verified"])
        self.assertEqual(res["reason"], "ARTIFACT_DIGEST_MISMATCH")

    def test_052_cosign_verify_tampered_rekor_set_fails(self) -> None:
        ledger = KeylessCosignAndRekorLedger("fulcio-ca-secret-2027", "rekor-log-secret-2027")
        cert = ledger.issue_fulcio_ephemeral_cert(self._valid_claims(), 1700000000, 600)
        bundle = ledger.sign_artifact_keyless(GOOD_DIGEST, "application/vnd.in-toto+json", {"ok": True}, cert, 1700000020)
        bundle["rekor_bundle"]["set_sig"] = "0" * 64
        res = ledger.verify_bundle(bundle, GOOD_DIGEST, GOOD_ID_RX, GOOD_ISS)
        self.assertFalse(res["verified"])
        self.assertEqual(res["reason"], "REKOR_SET_INVALID")

    def test_053_cosign_verify_identity_mismatch_fails(self) -> None:
        ledger = KeylessCosignAndRekorLedger("fulcio-ca-secret-2027", "rekor-log-secret-2027")
        cert = ledger.issue_fulcio_ephemeral_cert(self._valid_claims(), 1700000000, 600)
        bundle = ledger.sign_artifact_keyless(GOOD_DIGEST, "application/vnd.in-toto+json", {"ok": True}, cert, 1700000020)
        res = ledger.verify_bundle(bundle, GOOD_DIGEST, r"^https://github\.com/other-org/.*", GOOD_ISS)
        self.assertEqual(res["reason"], "CERT_IDENTITY_POLICY_DENIED")

    def test_054_cosign_verify_tampered_dsse_fails(self) -> None:
        ledger = KeylessCosignAndRekorLedger("fulcio-ca-secret-2027", "rekor-log-secret-2027")
        cert = ledger.issue_fulcio_ephemeral_cert(self._valid_claims(), 1700000000, 600)
        bundle = ledger.sign_artifact_keyless(GOOD_DIGEST, "application/vnd.in-toto+json", {"ok": True}, cert, 1700000020)
        bundle["dsse_envelope"]["signatures"][0]["sig"] = "deadbeef"
        res = ledger.verify_bundle(bundle, GOOD_DIGEST, GOOD_ID_RX, GOOD_ISS)
        self.assertEqual(res["reason"], "DSSE_SIGNATURE_INVALID")

    def test_055_slsa_level3_compliant(self) -> None:
        eng = SLSALevel3ProvenanceEngine()
        stmt = eng.build_statement(
            "payments-api", GOOD_DIGEST_HEX, TRUSTED_BUILDER, "https://github.com/laabe-studio/payments-api", GOOD_COMMIT, ".github/workflows/release.yml", "inv-99"
        )
        res = eng.evaluate_slsa_level(stmt, GOOD_DIGEST_HEX, "https://github.com/laabe-studio/payments-api", True)
        self.assertEqual(res["slsa_level"], 3)
        self.assertTrue(res["compliant_l3"])

    def test_056_slsa_non_ephemeral_drops_to_level2(self) -> None:
        eng = SLSALevel3ProvenanceEngine()
        stmt = eng.build_statement(
            "payments-api", GOOD_DIGEST_HEX, TRUSTED_BUILDER, "https://github.com/laabe-studio/payments-api", GOOD_COMMIT, ".github/workflows/release.yml", "inv-99", ephemeral=False
        )
        res = eng.evaluate_slsa_level(stmt, GOOD_DIGEST_HEX, "https://github.com/laabe-studio/payments-api", True)
        self.assertEqual(res["slsa_level"], 2)
        self.assertFalse(res["compliant_l3"])

    def test_057_slsa_untrusted_builder_drops_to_level1(self) -> None:
        eng = SLSALevel3ProvenanceEngine()
        stmt = eng.build_statement(
            "payments-api", GOOD_DIGEST_HEX, "https://my-laptop.local/builder", "https://github.com/laabe-studio/payments-api", GOOD_COMMIT, ".github/workflows/release.yml", "inv-99"
        )
        res = eng.evaluate_slsa_level(stmt, GOOD_DIGEST_HEX, "https://github.com/laabe-studio/payments-api", True)
        self.assertEqual(res["slsa_level"], 1)

    def test_058_slsa_digest_mismatch_level0(self) -> None:
        eng = SLSALevel3ProvenanceEngine()
        stmt = eng.build_statement(
            "payments-api", GOOD_DIGEST_HEX, TRUSTED_BUILDER, "https://github.com/laabe-studio/payments-api", GOOD_COMMIT, ".github/workflows/release.yml", "inv-99"
        )
        res = eng.evaluate_slsa_level(stmt, "a" * 64, "https://github.com/laabe-studio/payments-api", True)
        self.assertEqual(res["slsa_level"], 0)


class TestSBOMVEXAndAdmission(unittest.TestCase):
    def test_059_sbom_valid_cyclonedx_with_lockfile_match(self) -> None:
        eng = SBOMDependencyAndDriftEngine()
        doc = {
            "bomFormat": "CycloneDX",
            "components": [
                {"name": "httpx", "purl": "pkg:pypi/httpx@0.27.2", "license": "BSD-3-Clause", "sha256": "aaa111", "registry": "public"},
                {"name": "@laabe-internal/auth", "purl": "pkg:npm/%40laabe-internal/auth@1.4.0", "license": "MIT", "sha256": "bbb222", "registry": "private"},
            ],
        }
        res = eng.audit_sbom(doc, {"httpx": "aaa111", "@laabe-internal/auth": "bbb222"})
        self.assertTrue(res["valid"])

    def test_060_sbom_detects_copyleft_and_confusion_and_drift(self) -> None:
        eng = SBOMDependencyAndDriftEngine()
        doc = {
            "bomFormat": "CycloneDX",
            "components": [
                {"name": "gpl-lib", "purl": "pkg:pypi/gpl-lib@1.0.0", "license": "AGPL-3.0-only", "sha256": "badsha", "registry": "public"},
                {"name": "@laabe-internal/pay", "purl": "pkg:npm/%40laabe-internal/pay@1.0.0", "license": "MIT", "sha256": "ccc", "registry": "public"},
            ],
        }
        res = eng.audit_sbom(doc, {"gpl-lib": "goodsha"})
        self.assertFalse(res["valid"])
        self.assertTrue(any("DENIED_LICENSE" in v for v in res["violations"]))
        self.assertTrue(any("DEPENDENCY_CONFUSION_RISK" in v for v in res["violations"]))
        self.assertTrue(any("LOCKFILE_HASH_DRIFT" in v for v in res["violations"]))

    def test_061_cve_gate_blocks_critical_and_kev(self) -> None:
        gate = CVEVEXRiskGate(max_waiver_days=30)
        res = gate.evaluate([{"cve_id": "CVE-2027-0001", "severity": "CRITICAL", "cvss": 9.8, "cisa_kev": True, "epss": 0.92}])
        self.assertEqual(res["decision"], "DENY")
        self.assertEqual(res["blocked_count"], 1)

    def test_062_cve_gate_vex_not_affected_allows(self) -> None:
        gate = CVEVEXRiskGate(max_waiver_days=30)
        res = gate.evaluate(
            [{"cve_id": "CVE-2027-0002", "severity": "CRITICAL", "cvss": 9.1, "cisa_kev": False, "epss": 0.5}],
            vex_statements={"CVE-2027-0002": {"status": "not_affected", "justification": "vulnerable_code_not_in_execute_path"}},
        )
        self.assertEqual(res["decision"], "ALLOW")
        self.assertEqual(res["suppressed"], ["CVE-2027-0002:VEX_NOT_AFFECTED"])

    def test_063_cve_gate_waiver_blocks_cisa_kev_even_with_waiver(self) -> None:
        gate = CVEVEXRiskGate(max_waiver_days=30)
        res = gate.evaluate(
            [{"cve_id": "CVE-2027-0003", "severity": "HIGH", "cvss": 8.0, "cisa_kev": True, "epss": 0.9}],
            waivers={"CVE-2027-0003": {"issued_at": 1700000000, "expires_at": 1700000000 + 86400 * 7, "approver": "ciso"}},
            now_ts=1700000100,
        )
        self.assertEqual(res["decision"], "DENY")

    def test_064_cve_gate_timebound_waiver_valid_vs_expired(self) -> None:
        gate = CVEVEXRiskGate(max_waiver_days=14)
        vulns = [{"cve_id": "CVE-2027-0004", "severity": "CRITICAL", "cvss": 9.0, "cisa_kev": False, "epss": 0.2}]
        waivers = {"CVE-2027-0004": {"issued_at": 1700000000, "expires_at": 1700000000 + 86400 * 10, "approver": "sec-lead"}}
        self.assertEqual(gate.evaluate(vulns, waivers=waivers, now_ts=1700000100)["decision"], "ALLOW")
        self.assertEqual(gate.evaluate(vulns, waivers=waivers, now_ts=1700000000 + 86400 * 11)["decision"], "DENY")

    def test_065_admission_controller_end_to_end_allow_and_audit(self) -> None:
        ch = SupplyChainAuditChain("adm-secret-2027")
        adm = AdmissionControllerPolicyEngine(audit_chain=ch, enforce_mode=True)
        v = adm.admit_deployment(
            GOOD_IMAGE,
            {"verified": True},
            {"compliant_l3": True, "slsa_level": 3},
            {"valid": True},
            {"decision": "ALLOW"},
        )
        self.assertTrue(v["allowed"])
        self.assertEqual(v["reasons"], [])
        self.assertTrue(ch.verify()["valid"])

    def test_066_admission_controller_denies_mutable_tag_and_unsigned(self) -> None:
        adm = AdmissionControllerPolicyEngine(enforce_mode=True)
        v = adm.admit_deployment(
            "ghcr.io/laabe-studio/payments-api:latest",
            {"verified": False, "reason": "MISSING_SIG"},
            {"compliant_l3": False, "slsa_level": 1},
            {"valid": False},
            {"decision": "DENY"},
        )
        self.assertFalse(v["allowed"])
        self.assertEqual(len(v["reasons"]), 5)

    def test_067_audit_chain_tamper_detection(self) -> None:
        ch = SupplyChainAuditChain("chain-secret-2027")
        ch.append("SIGN", "cosign", {"digest": GOOD_DIGEST}, 1700000001)
        ch.append("ADMIT", "kyverno", {"allowed": True}, 1700000002)
        self.assertTrue(ch.verify()["valid"])
        ch.entries[1]["payload"]["allowed"] = False
        res = ch.verify()
        self.assertFalse(res["valid"])
        self.assertEqual(res["broken_seq"], 2)


def _register_parametric_tests() -> None:
    # 068..110: 43 static rule boundary tests
    for d in range(1, 31):
        def _mk_waiver(days=d):
            def _t(self: unittest.TestCase) -> None:
                cfg = _mut({"waiver_max_days: 14": f"waiver_max_days: {days}"})
                self.assertNotIn("SLS017", {f.rule_id for f in audit_supply_chain_manifest(cfg)})
            return _t
        setattr(TestSLSStaticAuditorAndSARIF, f"test_{67 + d:03d}_waiver_days_{d:02d}_ok", _mk_waiver())

    for d in range(31, 44):
        def _mk_wbad(days=d):
            def _t(self: unittest.TestCase) -> None:
                cfg = _mut({"waiver_max_days: 14": f"waiver_max_days: {days}"})
                self.assertIn("SLS017", {f.rule_id for f in audit_supply_chain_manifest(cfg)})
            return _t
        setattr(TestSLSStaticAuditorAndSARIF, f"test_{67 + d:03d}_waiver_days_{d:02d}_bad", _mk_wbad())

    # 111..160: 50 OIDC TTL & timestamp boundary tests
    for idx in range(1, 26):
        def _mk_oidc_ok(i=idx):
            def _t(self: unittest.TestCase) -> None:
                v = OIDCWorkloadIdentityVerifier(f"oidc-secret-2027-{i:02d}")
                ttl = 60 + i * 20
                c = {
                    "iss": GOOD_ISS,
                    "aud": "sigstore",
                    "sub": f"repo:laabe-studio/svc-{i}:ref:refs/tags/v1.{i}.0",
                    "job_workflow_ref": f"https://github.com/laabe-studio/svc-{i}/.github/workflows/rel.yml@refs/tags/v1.{i}.0",
                    "iat": 1700000000,
                    "nbf": 1700000000,
                    "exp": 1700000000 + ttl,
                    "jti": f"jti-ok-{i}",
                }
                tok = v.mint_token(c)
                res = v.verify_token(tok, 1700000000 + ttl - 1, rf"repo:laabe-studio/svc-{i}:ref:refs/tags/v1\.{i}\.0")
                self.assertTrue(res["valid"])
            return _t
        setattr(TestOIDCCosignAndSLSA3, f"test_{110 + idx:03d}_oidc_valid_ttl_{idx:02d}", _mk_oidc_ok())

    for idx in range(1, 26):
        def _mk_oidc_exp(i=idx):
            def _t(self: unittest.TestCase) -> None:
                v = OIDCWorkloadIdentityVerifier(f"oidc-secret-2027-{i:02d}")
                c = {
                    "iss": GOOD_ISS,
                    "aud": "sigstore",
                    "sub": f"repo:laabe-studio/svc-{i}:ref:refs/main",
                    "iat": 1700000000,
                    "nbf": 1700000000,
                    "exp": 1700000000 + 120,
                    "jti": f"jti-exp-{i}",
                }
                tok = v.mint_token(c)
                res = v.verify_token(tok, 1700000120 + i, r"repo:laabe-studio/.*")
                self.assertFalse(res["valid"])
                self.assertEqual(res["reason"], "TOKEN_EXPIRED")
            return _t
        setattr(TestOIDCCosignAndSLSA3, f"test_{135 + idx:03d}_oidc_expired_{idx:02d}", _mk_oidc_exp())

    # 161..210: 50 Cosign + Rekor multi-entry Merkle ledger tests
    for idx in range(1, 26):
        def _mk_rekor(i=idx):
            def _t(self: unittest.TestCase) -> None:
                ledger = KeylessCosignAndRekorLedger("fulcio-ca-secret-2027", "rekor-log-secret-2027")
                dig = f"sha256:{i:064x}"
                claims = {"iss": GOOD_ISS, "sub": f"repo:org/app-{i}", "job_workflow_ref": GOOD_WF_REF}
                cert = ledger.issue_fulcio_ephemeral_cert(claims, 1700000000 + i * 10, 300)
                b = ledger.sign_artifact_keyless(dig, "application/vnd.in-toto+json", {"build": i}, cert, 1700000000 + i * 10 + 5)
                res = ledger.verify_bundle(b, dig, GOOD_ID_RX, GOOD_ISS)
                self.assertTrue(res["verified"])
                self.assertEqual(res["payload"]["build"], i)
            return _t
        setattr(TestOIDCCosignAndSLSA3, f"test_{160 + idx:03d}_cosign_rekor_entry_{idx:02d}", _mk_rekor())

    for idx in range(1, 26):
        def _mk_slsa(i=idx):
            def _t(self: unittest.TestCase) -> None:
                eng = SLSALevel3ProvenanceEngine()
                h = f"{i:064x}"
                c = f"{i:040x}"
                stmt = eng.build_statement(f"svc-{i}", h, TRUSTED_BUILDER, f"https://github.com/laabe-studio/svc-{i}", c, ".github/workflows/rel.yml", f"inv-{i}")
                res = eng.evaluate_slsa_level(stmt, h, f"https://github.com/laabe-studio/svc-{i}", True)
                self.assertEqual(res["slsa_level"], 3)
                self.assertTrue(res["compliant_l3"])
            return _t
        setattr(TestOIDCCosignAndSLSA3, f"test_{185 + idx:03d}_slsa3_builder_{idx:02d}", _mk_slsa())

    # 211..310: 100 SBOM, CVE/VEX, Admission & AuditChain parametric tests
    for idx in range(1, 31):
        def _mk_sbom(i=idx):
            def _t(self: unittest.TestCase) -> None:
                eng = SBOMDependencyAndDriftEngine()
                sha = f"{i:064x}"
                doc = {
                    "bomFormat": "CycloneDX" if i % 2 == 0 else "SPDX",
                    "components": [{"name": f"pkg-{i}", "purl": f"pkg:pypi/pkg-{i}@1.{i}.0", "license": "MIT", "sha256": sha, "registry": "public"}],
                }
                self.assertTrue(eng.audit_sbom(doc, {f"pkg-{i}": sha})["valid"])
            return _t
        setattr(TestSBOMVEXAndAdmission, f"test_{210 + idx:03d}_sbom_clean_{idx:02d}", _mk_sbom())

    for idx in range(1, 31):
        def _mk_cve(i=idx):
            def _t(self: unittest.TestCase) -> None:
                gate = CVEVEXRiskGate(max_waiver_days=30)
                cvss = 4.0 + (i % 6) * 1.1
                sev = "CRITICAL" if cvss >= 9.0 else ("HIGH" if cvss >= 7.0 else "MEDIUM")
                epss = 0.85 if i % 3 == 0 else 0.15
                res = gate.evaluate([{"cve_id": f"CVE-2027-{i:04d}", "severity": sev, "cvss": cvss, "cisa_kev": False, "epss": epss}])
                expect_deny = sev == "CRITICAL" or cvss >= 9.0 or (sev == "HIGH" and epss >= 0.70)
                self.assertEqual(res["decision"], "DENY" if expect_deny else "ALLOW")
            return _t
        setattr(TestSBOMVEXAndAdmission, f"test_{240 + idx:03d}_cve_matrix_{idx:02d}", _mk_cve())

    for idx in range(1, 21):
        def _mk_adm(i=idx):
            def _t(self: unittest.TestCase) -> None:
                ch = SupplyChainAuditChain(f"adm-key-2027-{i:02d}")
                adm = AdmissionControllerPolicyEngine(audit_chain=ch, enforce_mode=True)
                img = f"ghcr.io/laabe-studio/app-{i}@sha256:{i:064x}"
                v = adm.admit_deployment(img, {"verified": True}, {"compliant_l3": True, "slsa_level": 3}, {"valid": True}, {"decision": "ALLOW"})
                self.assertTrue(v["allowed"])
                self.assertTrue(ch.verify()["valid"])
            return _t
        setattr(TestSBOMVEXAndAdmission, f"test_{270 + idx:03d}_admission_allow_{idx:02d}", _mk_adm())

    for idx in range(1, 21):
        def _mk_ch(i=idx):
            def _t(self: unittest.TestCase) -> None:
                ch = SupplyChainAuditChain(f"chain-key-2027-{i:02d}")
                for k in range(1, (i % 4) + 3):
                    ch.append("VERIFY", f"bot-{i}", {"step": k, "l3": True}, 1700000000 + k)
                self.assertTrue(ch.verify()["valid"])
                self.assertEqual(ch.verify()["length"], (i % 4) + 2)
            return _t
        setattr(TestSBOMVEXAndAdmission, f"test_{290 + idx:03d}_audit_chain_{idx:02d}", _mk_ch())


_register_parametric_tests()


if __name__ == "__main__":
    unittest.main()
