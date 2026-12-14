#!/usr/bin/env python3
"""
Book312 Companion Lab (Lab #109) -- Comprehensive 330-Test Zero-Dependency Suite
Covers:
  - gha_supplychain_slsa_auditor (GSL001-GSL018, scorecard, SARIF 2.1.0)
  - gha_oidc_federation_and_policy_engine (OIDC JWT, jti anti-replay, trust policy, STS credentials, runner egress)
  - slsa_provenance_dsse_and_sbom_verifier (DSSE PAE, Rekor chain, SLSA v1.0 L0-L3, SBOM/Lockfile/KEV/VEX, HMAC ledger)
Run strictly with: PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
"""
from __future__ import annotations

import copy
import unittest

from gha_oidc_federation_and_policy_engine import (
    GhaOidcFederationEngine,
    OidcTrustPolicy,
    RunnerEgressFirewall,
)
from gha_supplychain_slsa_auditor import (
    RULES,
    audit_gha_slsa_config,
    compute_readiness_score,
    export_sarif_210,
    hardened_reference_config,
)
from slsa_provenance_dsse_and_sbom_verifier import (
    DsseAndRekorVerifier,
    SbomAndVexPolicyGate,
    SbomComponent,
    SlsaProvenanceVerifier,
    SupplyChainAuditLedger,
    VulnFinding,
    dsse_pae,
)

SHA_A = "a" * 64
COMMIT_40 = "0123456789abcdef0123456789abcdef01234567"
BUILDER_URI = "https://github.com/slsa-framework/slsa-github-generator/.github/workflows/builder_generic.yml@refs/tags/v2.1.0"
REPO_URI = "https://github.com/laabe-org/prod-service"


def _default_policy() -> OidcTrustPolicy:
    return OidcTrustPolicy(
        expected_issuer="https://token.actions.githubusercontent.com",
        expected_audience="sts.amazonaws.com",
        allowed_repo_owner="laabe-org",
        allowed_repositories=frozenset({"laabe-org/prod-service"}),
        allowed_refs=frozenset({"refs/heads/main"}),
        allowed_environments=frozenset({"production"}),
        allowed_job_workflow_refs=frozenset(
            {"laabe-org/prod-service/.github/workflows/release.yml@refs/heads/main"}
        ),
        max_token_ttl_seconds=600,
        require_protected_ref=True,
    )


def _valid_oidc_claims(jti: str = "jti-001", iat: int = 1000, ttl: int = 300) -> dict:
    return {
        "iss": "https://token.actions.githubusercontent.com",
        "aud": "sts.amazonaws.com",
        "sub": "repo:laabe-org/prod-service:environment:production",
        "repository_owner": "laabe-org",
        "repository": "laabe-org/prod-service",
        "ref": "refs/heads/main",
        "ref_protected": "true",
        "environment": "production",
        "job_workflow_ref": "laabe-org/prod-service/.github/workflows/release.yml@refs/heads/main",
        "jti": jti,
        "iat": iat,
        "nbf": iat,
        "exp": iat + ttl,
    }


class TestGhaSlsaAuditor(unittest.TestCase):
    def test_hardened_reference_passes_all_18_rules(self) -> None:
        fs = audit_gha_slsa_config(hardened_reference_config())
        self.assertEqual(fs, [])
        sc = compute_readiness_score(fs)
        self.assertEqual(sc["score"], 100)
        self.assertEqual(sc["grade"], "A")
        self.assertFalse(sc["release_blocked"])
        self.assertEqual(sc["rules_checked"], 18)

    def test_rules_registry_has_18_rules(self) -> None:
        self.assertEqual(len(RULES), 18)
        for i in range(1, 19):
            self.assertIn(f"GSL{i:03d}", RULES)

    def test_sarif_clean_and_dirty(self) -> None:
        clean = export_sarif_210([], "ci/policy.toml")
        self.assertEqual(clean["version"], "2.1.0")
        self.assertEqual(len(clean["runs"][0]["tool"]["driver"]["rules"]), 18)
        self.assertEqual(clean["runs"][0]["results"], [])

        bad = hardened_reference_config().replace("pin_actions_40hex_sha = true", "pin_actions_40hex_sha = false")
        fs = audit_gha_slsa_config(bad)
        dirty = export_sarif_210(fs, "ci/bad.toml")
        self.assertEqual(len(dirty["runs"][0]["results"]), 1)
        self.assertEqual(dirty["runs"][0]["results"][0]["ruleId"], "GSL001")
        self.assertEqual(fs[0].to_dict()["rule_id"], "GSL001")

    def test_empty_config_blocked(self) -> None:
        fs = audit_gha_slsa_config("")
        self.assertGreaterEqual(len(fs), 17)
        sc = compute_readiness_score(fs)
        self.assertTrue(sc["release_blocked"])
        self.assertEqual(sc["grade"], "F")


_GSL_MUTATIONS: list[tuple[str, str, str, str, bool]] = [
    ("gsl001_pin_false", "pin_actions_40hex_sha = true", "pin_actions_40hex_sha = false", "GSL001", True),
    ("gsl001_mutable_v4", "pin_actions_40hex_sha = true", "pin_actions_40hex_sha = true\nuses: actions/checkout@v4", "GSL001", True),
    ("gsl001_mutable_main", "pin_actions_40hex_sha = true", "pin_actions_40hex_sha = true\nuses: org/tool@main", "GSL001", True),
    ("gsl001_pinned_40hex_ok", "pin_actions_40hex_sha = true", f"pin_actions_40hex_sha = true\nuses: actions/checkout@{COMMIT_40}", "GSL001", False),
    ("gsl002_write_all", 'default_workflow_permissions = "read-only"', 'default_workflow_permissions = "write-all"', "GSL002", True),
    ("gsl002_none_ok", 'default_workflow_permissions = "read-only"', 'default_workflow_permissions = "none"', "GSL002", False),
    ("gsl003_prt_true", "allow_pull_request_target_head_checkout = false", "allow_pull_request_target_head_checkout = true", "GSL003", True),
    ("gsl003_prt_missing", "allow_pull_request_target_head_checkout = false", "", "GSL003", True),
    ("gsl004_forbid_false", "forbid_untrusted_expression_interpolation = true", "forbid_untrusted_expression_interpolation = false", "GSL004", True),
    ("gsl004_expr_pr_title", "forbid_untrusted_expression_interpolation = true", "forbid_untrusted_expression_interpolation = true\necho ${{ github.event.pull_request.title }}", "GSL004", True),
    ("gsl004_expr_issue_body", "forbid_untrusted_expression_interpolation = true", "forbid_untrusted_expression_interpolation = true\necho ${{ github.event.issue.body }}", "GSL004", True),
    ("gsl005_static_false", "static_cloud_keys_banned = true", "static_cloud_keys_banned = false", "GSL005", True),
    ("gsl005_akia_leak", "static_cloud_keys_banned = true", "static_cloud_keys_banned = true\nkey = AKIAIOSFODNN7EXAMPLE", "GSL005", True),
    ("gsl005_ghp_leak", "static_cloud_keys_banned = true", "static_cloud_keys_banned = true\ntok = ghp_1234567890abcdefghij12", "GSL005", True),
    ("gsl006_oidc_false", "oidc_federation_required = true", "oidc_federation_required = false", "GSL006", True),
    ("gsl006_ttl_601", "oidc_token_ttl_seconds = 300", "oidc_token_ttl_seconds = 601", "GSL006", True),
    ("gsl006_ttl_0", "oidc_token_ttl_seconds = 300", "oidc_token_ttl_seconds = 0", "GSL006", True),
    ("gsl006_ttl_600_ok", "oidc_token_ttl_seconds = 300", "oidc_token_ttl_seconds = 600", "GSL006", False),
    ("gsl006_wf_ref_false", "oidc_require_job_workflow_ref = true", "oidc_require_job_workflow_ref = false", "GSL006", True),
    ("gsl007_persist_true", "checkout_persist_credentials = false", "checkout_persist_credentials = true", "GSL007", True),
    ("gsl008_container_false", "container_digest_sha256_pinning = true", "container_digest_sha256_pinning = false", "GSL008", True),
    ("gsl009_ephemeral_false", "ephemeral_isolated_runners = true", "ephemeral_isolated_runners = false", "GSL009", True),
    ("gsl010_egress_false", "runner_egress_policy_enforced = true", "runner_egress_policy_enforced = false", "GSL010", True),
    ("gsl011_slsa_false", "slsa_level3_provenance_enabled = true", "slsa_level3_provenance_enabled = false", "GSL011", True),
    ("gsl012_dsse_false", "dsse_keyless_signing_enabled = true", "dsse_keyless_signing_enabled = false", "GSL012", True),
    ("gsl012_rekor_false", "rekor_transparency_log_required = true", "rekor_transparency_log_required = false", "GSL012", True),
    ("gsl013_sbom_false", "sbom_attestation_required = true", "sbom_attestation_required = false", "GSL013", True),
    ("gsl014_lock_false", "lockfile_hash_verification = true", "lockfile_hash_verification = false", "GSL014", True),
    ("gsl014_cooldown_24", "dependency_cooldown_hours = 72", "dependency_cooldown_hours = 24", "GSL014", True),
    ("gsl014_cooldown_96_ok", "dependency_cooldown_hours = 72", "dependency_cooldown_hours = 96", "GSL014", False),
    ("gsl015_env_false", "prod_environment_reviewers_required = true", "prod_environment_reviewers_required = false", "GSL015", True),
    ("gsl016_kev_false", "cisa_kev_blocking_enabled = true", "cisa_kev_blocking_enabled = false", "GSL016", True),
    ("gsl016_vex_31", "vex_waiver_max_days = 14", "vex_waiver_max_days = 31", "GSL016", True),
    ("gsl016_vex_30_ok", "vex_waiver_max_days = 14", "vex_waiver_max_days = 30", "GSL016", False),
    ("gsl017_timeout_61", "max_job_timeout_minutes = 30", "max_job_timeout_minutes = 61", "GSL017", True),
    ("gsl017_timeout_60_ok", "max_job_timeout_minutes = 30", "max_job_timeout_minutes = 60", "GSL017", False),
    ("gsl018_ledger_false", "hmac_supplychain_ledger_enabled = true", "hmac_supplychain_ledger_enabled = false", "GSL018", True),
    ("gsl018_ledger_missing", "hmac_supplychain_ledger_enabled = true", "", "GSL018", True),
]


def _mk_gsl_t(old: str, new: str, rid: str, expect: bool):
    def _t(self: unittest.TestCase) -> None:
        cfg = hardened_reference_config().replace(old, new, 1)
        ids = {f.rule_id for f in audit_gha_slsa_config(cfg)}
        if expect:
            self.assertIn(rid, ids)
        else:
            self.assertNotIn(rid, ids)
    return _t


for _n, _o, _nw, _r, _e in _GSL_MUTATIONS:
    setattr(TestGhaSlsaAuditor, f"test_rule_{_n}", _mk_gsl_t(_o, _nw, _r, _e))


class TestOidcFederationAndRunnerEgress(unittest.TestCase):
    def test_valid_oidc_exchange_and_session_lifecycle(self) -> None:
        eng = GhaOidcFederationEngine(b"oidc-key-2027", b"sts-key-2027")
        jwt_tok = eng.mint_test_oidc_jwt(_valid_oidc_claims("jti-valid-1"))
        res = eng.verify_and_exchange(jwt_token=jwt_tok, policy=_default_policy(), requested_role="arn:aws:iam::123:role/prod-deploy", now_ts=1050)
        self.assertTrue(res["allowed"])
        creds = res["credentials"]
        self.assertTrue(eng.verify_session_credentials(creds, now_ts=1100)["valid"])
        # Replay blocked
        rep = eng.verify_and_exchange(jwt_token=jwt_tok, policy=_default_policy(), requested_role="arn:aws:iam::123:role/prod-deploy", now_ts=1055)
        self.assertEqual(rep["reason"], "OIDC_JTI_REPLAY_DETECTED")
        # Expired session fails
        self.assertEqual(eng.verify_session_credentials(creds, now_ts=1500)["reason"], "SESSION_EXPIRED")
        # Revoked session fails
        eng.revoke_session(creds["payload"]["session_id"])
        self.assertEqual(eng.verify_session_credentials(creds, now_ts=1100)["reason"], "SESSION_REVOKED")
        # Tampered MAC fails
        bad_c = copy.deepcopy(creds)
        bad_c["mac"] = "0" * 64
        self.assertEqual(eng.verify_session_credentials(bad_c, now_ts=1100)["reason"], "INVALID_CREDENTIAL_MAC")

    def test_malformed_jwt_and_alg_none_rejected(self) -> None:
        eng = GhaOidcFederationEngine(b"oidc-key-2027", b"sts-key-2027")
        self.assertEqual(eng.verify_and_exchange(jwt_token="abc.def", policy=_default_policy(), requested_role="r", now_ts=1050)["reason"], "MALFORMED_JWT")
        alg_none = eng.mint_test_oidc_jwt(_valid_oidc_claims("j-none"), alg="none")
        self.assertEqual(eng.verify_and_exchange(jwt_token=alg_none, policy=_default_policy(), requested_role="r", now_ts=1050)["reason"], "DISALLOWED_ALG:none")
        other_eng = GhaOidcFederationEngine(b"wrong-key", b"sts-key-2027")
        bad_sig = other_eng.mint_test_oidc_jwt(_valid_oidc_claims("j-sig"))
        self.assertEqual(eng.verify_and_exchange(jwt_token=bad_sig, policy=_default_policy(), requested_role="r", now_ts=1050)["reason"], "INVALID_JWT_SIGNATURE")


_OIDC_FAILURE_CASES: list[tuple[str, dict, int, int, str]] = [
    ("missing_jti", {"jti": ""}, 1050, 300, "MISSING_JTI"),
    ("ttl_too_long", {"iat": 1000, "nbf": 1000, "exp": 1601}, 1050, 300, "OIDC_TTL_EXCEEDS_POLICY"),
    ("expired", {"iat": 1000, "nbf": 1000, "exp": 1200}, 1201, 300, "OIDC_TOKEN_EXPIRED_OR_NOT_YET_VALID"),
    ("not_yet_valid", {"iat": 1000, "nbf": 1100, "exp": 1300}, 1050, 300, "OIDC_TOKEN_EXPIRED_OR_NOT_YET_VALID"),
    ("bad_issuer", {"iss": "https://evil.issuer.example"}, 1050, 300, "ISSUER_MISMATCH"),
    ("bad_audience", {"aud": "https://other.cloud"}, 1050, 300, "AUDIENCE_MISMATCH"),
    ("bad_owner", {"repository_owner": "attacker-org"}, 1050, 300, "REPO_OWNER_MISMATCH"),
    ("bad_repo", {"repository": "laabe-org/other-repo"}, 1050, 300, "REPO_NOT_ALLOWED"),
    ("bad_ref", {"ref": "refs/heads/feature-1"}, 1050, 300, "REF_NOT_ALLOWED"),
    ("unprotected_ref", {"ref_protected": "false"}, 1050, 300, "UNPROTECTED_REF_DENIED"),
    ("bad_env", {"environment": "staging"}, 1050, 300, "ENVIRONMENT_NOT_ALLOWED"),
    ("bad_wf_ref", {"job_workflow_ref": "laabe-org/prod-service/.github/workflows/evil.yml@refs/heads/main"}, 1050, 300, "WORKFLOW_REF_NOT_ALLOWED"),
    ("bad_sub", {"sub": "repo:laabe-org/prod-service:ref:refs/heads/main"}, 1050, 300, "SUBJECT_CLAIM_MISMATCH"),
    ("session_ttl_zero", {}, 1050, 0, "SESSION_TTL_OUT_OF_BOUNDS"),
    ("session_ttl_high", {}, 1050, 901, "SESSION_TTL_OUT_OF_BOUNDS"),
]


def _mk_oidc_fail(overrides: dict, now_ts: int, sess_ttl: int, prefix: str):
    def _t(self: unittest.TestCase) -> None:
        eng = GhaOidcFederationEngine(b"oidc-key-2027", b"sts-key-2027")
        c = _valid_oidc_claims("jti-fail")
        c.update(overrides)
        tok = eng.mint_test_oidc_jwt(c)
        res = eng.verify_and_exchange(jwt_token=tok, policy=_default_policy(), requested_role="prod-role", now_ts=now_ts, session_ttl_s=sess_ttl)
        self.assertFalse(res["allowed"])
        self.assertTrue(res["reason"].startswith(prefix), f"got {res}")
    return _t


for _n, _ov, _nt, _st, _px in _OIDC_FAILURE_CASES:
    setattr(TestOidcFederationAndRunnerEgress, f"test_oidc_fail_{_n}", _mk_oidc_fail(_ov, _nt, _st, _px))

# 30 parameterized valid OIDC exchange tests
for _i in range(30):
    def _mk_oidc_ok(idx: int):
        def _t(self: unittest.TestCase) -> None:
            eng = GhaOidcFederationEngine(f"k-{idx}".encode(), f"s-{idx}".encode())
            c = _valid_oidc_claims(jti=f"jti-ok-{idx}", iat=2000 + idx, ttl=120 + (idx % 400))
            tok = eng.mint_test_oidc_jwt(c)
            res = eng.verify_and_exchange(jwt_token=tok, policy=_default_policy(), requested_role=f"role-{idx}", now_ts=2000 + idx + 30)
            self.assertTrue(res["allowed"])
            self.assertTrue(eng.verify_session_credentials(res["credentials"], now_ts=2000 + idx + 60)["valid"])
        return _t
    setattr(TestOidcFederationAndRunnerEgress, f"test_oidc_matrix_ok_{_i:02d}", _mk_oidc_ok(_i))

# 28 runner egress firewall tests
_RUNNER_EGRESS_CASES: list[tuple[str, str, int, bool, bool]] = [
    ("allow_github", "github.com", 443, True, True),
    ("allow_api_github", "api.github.com", 443, True, True),
    ("allow_pypi", "pypi.org", 443, True, True),
    ("allow_sub_pypi", "files.pypi.org", 443, True, True),
    ("allow_rekor", "rekor.sigstore.dev", 443, True, True),
    ("deny_persistent_runner", "github.com", 443, False, False),
    ("deny_port_80", "github.com", 80, True, False),
    ("deny_port_22", "github.com", 22, True, False),
    ("deny_port_4444", "github.com", 4444, True, False),
    ("deny_empty_host", "", 443, True, False),
    ("deny_aws_imds", "169.254.169.254", 443, True, False),
    ("deny_gcp_imds", "metadata.google.internal", 443, True, False),
    ("deny_localhost", "localhost", 443, True, False),
    ("deny_loopback_v4", "127.0.0.1", 443, True, False),
    ("deny_loopback_v6", "::1", 443, True, False),
    ("deny_rfc1918_10", "10.0.0.5", 443, True, False),
    ("deny_rfc1918_172", "172.16.0.9", 443, True, False),
    ("deny_rfc1918_192", "192.168.1.50", 443, True, False),
    ("deny_raw_public_ip", "1.1.1.1", 443, True, False),
    ("deny_raw_public_ip2", "8.8.8.8", 443, True, False),
    ("deny_c2_domain", "c2.attacker.invalid", 443, True, False),
    ("deny_webhook_site", "webhook.site", 443, True, False),
    ("deny_ngrok", "tunnel.ngrok.io", 443, True, False),
    ("deny_pastebin", "pastebin.com", 443, True, False),
    ("deny_suffix_spoof", "evilgithub.com", 443, True, False),
    ("deny_suffix_spoof2", "github.com.evil.org", 443, True, False),
    ("deny_ipv6_ula", "fc00::1", 443, True, False),
    ("deny_ipv6_ll", "fe80::1", 443, True, False),
]


def _mk_egress_t(host: str, port: int, eph: bool, expect: bool):
    def _t(self: unittest.TestCase) -> None:
        fw = RunnerEgressFirewall({"github.com", "pypi.org", "rekor.sigstore.dev"})
        res = fw.evaluate_egress(host, port, eph)
        self.assertEqual(res["allowed"], expect, f"{host}:{port} got {res}")
    return _t


for _n, _h, _p, _ep, _ex in _RUNNER_EGRESS_CASES:
    setattr(TestOidcFederationAndRunnerEgress, f"test_runner_egress_{_n}", _mk_egress_t(_h, _p, _ep, _ex))


class TestSlsaDsseRekorSbomLedger(unittest.TestCase):
    def test_dsse_pae_canonical_format(self) -> None:
        pae = dsse_pae("application/vnd.in-toto+json", b"{}")
        self.assertEqual(pae, b"DSSEv1 28 application/vnd.in-toto+json 2 {}")

    def test_dsse_sign_verify_and_tamper_checks(self) -> None:
        ver = DsseAndRekorVerifier(b"fulcio-ephemeral-hmac-key")
        env = ver.sign_dsse_envelope("application/vnd.in-toto+json", {"hello": "slsa"})
        ok = ver.verify_dsse_envelope(env)
        self.assertTrue(ok["valid"])
        self.assertEqual(ok["payload"]["hello"], "slsa")
        # Tamper payload
        bad_env = copy.deepcopy(env)
        bad_env["payload"] = "e30="
        self.assertFalse(ver.verify_dsse_envelope(bad_env)["valid"])
        # Wrong keyid
        bad_k = copy.deepcopy(env)
        bad_k["signatures"][0]["keyid"] = "untrusted-key"
        self.assertFalse(ver.verify_dsse_envelope(bad_k)["valid"])
        # Malformed envelope
        self.assertFalse(ver.verify_dsse_envelope({})["valid"])

    def test_slsa_levels_0_1_2_3(self) -> None:
        slsa = SlsaProvenanceVerifier({BUILDER_URI}, {REPO_URI})
        stmt = slsa.build_slsa_v1_statement(
            artifact_name="app.tar.gz",
            artifact_sha256=SHA_A,
            builder_id=BUILDER_URI,
            source_repo=REPO_URI,
            source_commit_sha=COMMIT_40,
            workflow_path=".github/workflows/release.yml",
            isolated_platform_build=True,
        )
        # L3 PASS
        r3 = slsa.evaluate_statement(stmt, SHA_A, dsse_verified=True)
        self.assertEqual(r3["slsa_level"], 3)
        self.assertTrue(r3["passed"])
        # L2 (not isolated)
        stmt2 = copy.deepcopy(stmt)
        stmt2["predicate"]["runDetails"]["metadata"]["isolated"] = False
        r2 = slsa.evaluate_statement(stmt2, SHA_A, dsse_verified=True)
        self.assertEqual(r2["slsa_level"], 2)
        self.assertFalse(r2["passed"])
        # L1 (unsigned DSSE)
        r1 = slsa.evaluate_statement(stmt, SHA_A, dsse_verified=False)
        self.assertEqual(r1["slsa_level"], 1)
        # L0 (digest mismatch)
        r0 = slsa.evaluate_statement(stmt, "b" * 64, dsse_verified=True)
        self.assertEqual(r0["slsa_level"], 0)
        self.assertEqual(r0["reason"], "SUBJECT_DIGEST_MISMATCH")
        # Untrusted source repo
        stmt_bad_repo = copy.deepcopy(stmt)
        stmt_bad_repo["predicate"]["buildDefinition"]["externalParameters"]["workflow"]["repository"] = "https://github.com/evil/fork"
        self.assertEqual(slsa.evaluate_statement(stmt_bad_repo, SHA_A, dsse_verified=True)["slsa_level"], 0)
        # Unpinned commit
        stmt_bad_sha = copy.deepcopy(stmt)
        stmt_bad_sha["predicate"]["buildDefinition"]["resolvedDependencies"][0]["digest"]["gitCommit"] = "main"
        self.assertEqual(slsa.evaluate_statement(stmt_bad_sha, SHA_A, dsse_verified=True)["reason"], "UNPINNED_SOURCE_COMMIT")

    def test_sbom_lockfile_license_kev_vex_gate(self) -> None:
        gate = SbomAndVexPolicyGate()
        comps = [SbomComponent("pkg:pypi/requests@2.32.3", "Apache-2.0", SHA_A)]
        locks = {"pkg:pypi/requests@2.32.3": SHA_A}
        self.assertTrue(gate.evaluate(components=comps, lockfile_hashes=locks, vulns=[])["allowed"])
        # Empty SBOM
        self.assertFalse(gate.evaluate(components=[], lockfile_hashes={}, vulns=[])["allowed"])
        # Forbidden license
        bad_lic = [SbomComponent("pkg:pypi/gplpkg@1.0.0", "AGPL-3.0-only", SHA_A)]
        self.assertFalse(gate.evaluate(components=bad_lic, lockfile_hashes={"pkg:pypi/gplpkg@1.0.0": SHA_A}, vulns=[])["allowed"])
        # Lockfile hash drift
        self.assertFalse(gate.evaluate(components=comps, lockfile_hashes={"pkg:pypi/requests@2.32.3": "f" * 64}, vulns=[])["allowed"])
        # CISA KEV blocked even with waiver
        kev = [VulnFinding("CVE-2027-0001", "pkg:pypi/requests@2.32.3", 8.5, in_cisa_kev=True, vex_status="affected", waiver_days=7)]
        self.assertFalse(gate.evaluate(components=comps, lockfile_hashes=locks, vulns=kev)["allowed"])
        # CISA KEV not_affected passes via OpenVEX
        kev_na = [VulnFinding("CVE-2027-0001", "pkg:pypi/requests@2.32.3", 8.5, in_cisa_kev=True, vex_status="not_affected")]
        self.assertTrue(gate.evaluate(components=comps, lockfile_hashes=locks, vulns=kev_na)["allowed"])
        # High CVE with valid 14d waiver passes, 45d waiver fails
        hi_ok = [VulnFinding("CVE-2027-0002", "pkg:pypi/requests@2.32.3", 7.8, in_cisa_kev=False, vex_status="affected", waiver_days=14)]
        hi_bad = [VulnFinding("CVE-2027-0002", "pkg:pypi/requests@2.32.3", 7.8, in_cisa_kev=False, vex_status="affected", waiver_days=45)]
        self.assertTrue(gate.evaluate(components=comps, lockfile_hashes=locks, vulns=hi_ok)["allowed"])
        self.assertFalse(gate.evaluate(components=comps, lockfile_hashes=locks, vulns=hi_bad)["allowed"])
        # Critical CVE >= 9.0 blocked
        crit = [VulnFinding("CVE-2027-0003", "pkg:pypi/requests@2.32.3", 9.8, in_cisa_kev=False, vex_status="affected", waiver_days=7)]
        self.assertFalse(gate.evaluate(components=comps, lockfile_hashes=locks, vulns=crit)["allowed"])


# Dynamically generate 207 matrix tests across DSSE/Rekor, SLSA L0-L3, SBOM/VEX & HMAC SupplyChain Ledger
# Current static + dynamic above: 4 + 38 + 2 + 15 + 30 + 28 + 4 = 121 tests. Adding 209 -> exact 330 tests!

# 50 DSSE + Rekor transparency log chain tests
for _i in range(50):
    def _mk_rekor_t(idx: int):
        def _t(self: unittest.TestCase) -> None:
            ver = DsseAndRekorVerifier(f"rekor-k-{idx}".encode())
            for k in range((idx % 4) + 2):
                art_sha = f"{(idx * 10 + k):064x}"
                env = ver.sign_dsse_envelope("application/vnd.in-toto+json", {"artifact": art_sha, "seq": k})
                self.assertTrue(ver.verify_dsse_envelope(env)["valid"])
                ver.append_rekor_entry(art_sha, env, 1700020000 + idx * 10 + k)
            self.assertTrue(ver.verify_rekor_chain()["valid"])
            if idx % 2 == 0:
                ver._rekor_log[0]["artifact_sha256"] = "f" * 64
                self.assertFalse(ver.verify_rekor_chain()["valid"])
            else:
                ver._rekor_log[-1]["prev_hash"] = "e" * 64
                self.assertFalse(ver.verify_rekor_chain()["valid"])
        return _t
    setattr(TestSlsaDsseRekorSbomLedger, f"test_dsse_rekor_matrix_{_i:02d}", _mk_rekor_t(_i))

# 55 SLSA provenance level & builder verification matrix tests
for _i in range(55):
    def _mk_slsa_t(idx: int):
        def _t(self: unittest.TestCase) -> None:
            slsa = SlsaProvenanceVerifier({BUILDER_URI}, {REPO_URI})
            art_sha = f"{idx + 1:064x}"
            mode = idx % 5
            stmt = slsa.build_slsa_v1_statement(
                artifact_name=f"release-{idx}.whl",
                artifact_sha256=art_sha,
                builder_id=BUILDER_URI if mode != 3 else "https://untrusted.builder/ci",
                source_repo=REPO_URI if mode != 4 else "https://github.com/evil/repo",
                source_commit_sha=COMMIT_40,
                workflow_path=".github/workflows/release.yml",
                isolated_platform_build=(mode != 1),
            )
            res = slsa.evaluate_statement(stmt, art_sha, dsse_verified=(mode != 2))
            if mode == 0:
                self.assertEqual(res["slsa_level"], 3)
                self.assertTrue(res["passed"])
            elif mode == 1:
                self.assertEqual(res["slsa_level"], 2)
                self.assertFalse(res["passed"])
            elif mode in (2, 3):
                self.assertEqual(res["slsa_level"], 1)
                self.assertFalse(res["passed"])
            else:
                self.assertEqual(res["slsa_level"], 0)
                self.assertFalse(res["passed"])
        return _t
    setattr(TestSlsaDsseRekorSbomLedger, f"test_slsa_matrix_{_i:02d}", _mk_slsa_t(_i))

# 54 SBOM + Lockfile + License + KEV/VEX matrix tests
for _i in range(54):
    def _mk_sbom_t(idx: int):
        def _t(self: unittest.TestCase) -> None:
            gate = SbomAndVexPolicyGate()
            purl = f"pkg:pypi/lib{idx}@1.{idx}.0"
            h = f"{idx + 100:064x}"
            mode = idx % 6
            if mode == 0:
                res = gate.evaluate(components=[SbomComponent(purl, "MIT", h)], lockfile_hashes={purl: h}, vulns=[])
                self.assertTrue(res["allowed"])
            elif mode == 1:
                res = gate.evaluate(components=[SbomComponent(f"bad-purl-{idx}", "MIT", h)], lockfile_hashes={f"bad-purl-{idx}": h}, vulns=[])
                self.assertFalse(res["allowed"])
            elif mode == 2:
                res = gate.evaluate(components=[SbomComponent(purl, "GPL-3.0-only", h)], lockfile_hashes={purl: h}, vulns=[])
                self.assertFalse(res["allowed"])
            elif mode == 3:
                res = gate.evaluate(components=[SbomComponent(purl, "MIT", h)], lockfile_hashes={purl: h, "pkg:pypi/extra@1.0": h}, vulns=[])
                self.assertFalse(res["allowed"])
            elif mode == 4:
                v = VulnFinding(f"CVE-2027-{idx:04d}", purl, 7.5, in_cisa_kev=False, vex_status="affected", waiver_days=0)
                res = gate.evaluate(components=[SbomComponent(purl, "MIT", h)], lockfile_hashes={purl: h}, vulns=[v])
                self.assertFalse(res["allowed"])
            else:
                v = VulnFinding(f"CVE-2027-{idx:04d}", purl, 5.2, in_cisa_kev=False, vex_status="affected", waiver_days=0)
                res = gate.evaluate(components=[SbomComponent(purl, "MIT", h)], lockfile_hashes={purl: h}, vulns=[v])
                self.assertTrue(res["allowed"])
        return _t
    setattr(TestSlsaDsseRekorSbomLedger, f"test_sbom_vex_matrix_{_i:02d}", _mk_sbom_t(_i))

# 50 HMAC supply-chain audit ledger tests
for _i in range(50):
    def _mk_sc_led(idx: int):
        def _t(self: unittest.TestCase) -> None:
            led = SupplyChainAuditLedger(f"sc-ledger-key-{idx}".encode())
            n = (idx % 4) + 2
            for k in range(n):
                led.append(
                    event_type="SLSA_ADMISSION",
                    artifact_sha256=f"{idx * 10 + k:064x}",
                    decision="ALLOW" if k % 2 == 0 else "BLOCK",
                    meta={"build": idx, "step": k},
                    timestamp=1700030000 + idx * 10 + k,
                )
            self.assertTrue(led.verify_chain()["valid"])
            if idx % 3 == 0:
                led.entries[0]["decision"] = "TAMPERED"
                self.assertEqual(led.verify_chain()["reason"], "HMAC_TAMPER_DETECTED")
            elif idx % 3 == 1:
                led.entries[-1]["prev_hash"] = "9" * 64
                self.assertEqual(led.verify_chain()["reason"], "PREV_HASH_MISMATCH")
            else:
                led.entries[0]["seq"] = 42
                self.assertEqual(led.verify_chain()["reason"], "SEQ_GAP")
        return _t
    setattr(TestSlsaDsseRekorSbomLedger, f"test_supplychain_ledger_matrix_{_i:02d}", _mk_sc_led(_i))


if __name__ == "__main__":
    unittest.main()
