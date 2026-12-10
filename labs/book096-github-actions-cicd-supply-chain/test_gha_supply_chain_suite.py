"""Comprehensive unit test suite for `gha_yaml_parser.py` and `gha_supply_chain_auditor.py`.

Covers YAML subset parsing, line tracking, all 24 supply-chain security rules
(GHA-001 through GHA-024), time-boxed inline suppressions, deterministic scoring,
SARIF 2.1.0 / Markdown / JSON formatting, and CLI exit codes (0/1/2).
"""

from __future__ import annotations

from datetime import date
import io
import json
from pathlib import Path
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from gha_yaml_parser import YAMLParseError, parse_yaml
from gha_supply_chain_auditor import (
    RULE_CATALOG,
    WorkflowAuditor,
    evaluate_gate,
    format_markdown,
    format_sarif,
    format_text,
    main,
)


PINNED_CHECKOUT = "actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683"
PINNED_SCRIPT = "actions/github-script@60a0d83039c74a4aee543508d2ffcb1c3799cdea"
PINNED_UPLOAD = "actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02"
PINNED_DOWNLOAD = "actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093"
PINNED_AWS = "aws-actions/configure-aws-credentials@e3dd6a429d7300a6a4c196c26e071d42e0343502"
PINNED_DOCKER = "docker://alpine:3.20@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

HARDENED_BASELINE = f"""\
name: Hardened CI
on:
  push:
    branches: [main]
  pull_request:
    branches: [main]

permissions:
  contents: read

concurrency:
  group: ci-${{{{ github.workflow }}}}-${{{{ github.ref }}}}
  cancel-in-progress: true

jobs:
  verify:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - name: Checkout repository
        uses: {PINNED_CHECKOUT} # v4.2.2
        with:
          persist-credentials: false
      - name: Run unit tests
        run: |
          python3 -B -m unittest discover -s tests
"""


class TestGHAYamlParser(unittest.TestCase):
    """Tests for the zero-dependency indentation-sensitive YAML subset parser."""

    def test_01_preserves_on_key_as_string(self) -> None:
        doc = parse_yaml("name: CI\non: push\n")
        data = doc.unwrap()
        self.assertIn("on", data)
        self.assertEqual(data["on"], "push")

    def test_02_nested_mappings_and_scalars(self) -> None:
        doc = parse_yaml("""\
name: Test
enabled: true
disabled: false
retries: 3
ratio: 0.75
empty_val: null
""")
        data = doc.unwrap()
        self.assertIs(data["enabled"], True)
        self.assertIs(data["disabled"], False)
        self.assertEqual(data["retries"], 3)
        self.assertAlmostEqual(data["ratio"], 0.75)
        self.assertIsNone(data["empty_val"])

    def test_03_flush_sequence_under_mapping_key(self) -> None:
        doc = parse_yaml("""\
on:
  push:
    branches:
    - main
    - release/*
""")
        self.assertEqual(doc.unwrap()["on"]["push"]["branches"], ["main", "release/*"])

    def test_04_flow_sequence_and_flow_mapping(self) -> None:
        doc = parse_yaml("""\
permissions: {}
runs: [ubuntu-latest, self-hosted]
env: { FOO: 'bar:baz', COUNT: 2 }
""")
        data = doc.unwrap()
        self.assertEqual(data["permissions"], {})
        self.assertEqual(data["runs"], ["ubuntu-latest", "self-hosted"])
        self.assertEqual(data["env"], {"FOO": "bar:baz", "COUNT": 2})

    def test_05_literal_block_scalar_and_chomp_strip(self) -> None:
        doc = parse_yaml("""\
run: |
  line1
  line2
stripped: |-
  only_line
""")
        data = doc.unwrap()
        self.assertEqual(data["run"], "line1\nline2\n")
        self.assertEqual(data["stripped"], "only_line")

    def test_06_folded_block_scalar(self) -> None:
        doc = parse_yaml("""\
desc: >-
  hello
  world
  again
""")
        self.assertEqual(doc.unwrap()["desc"], "hello world again")

    def test_07_inline_comments_ignore_hash_inside_quotes(self) -> None:
        doc = parse_yaml("""\
msg: "keep # hash" # trailing comment
single: 'also # kept' # another comment
""")
        data = doc.unwrap()
        self.assertEqual(data["msg"], "keep # hash")
        self.assertEqual(data["single"], "also # kept")

    def test_08_github_expression_with_colons_preserved(self) -> None:
        doc = parse_yaml("""\
env:
  URL: https://example.invalid:8443/path
  EXPR: ${{ github.ref_name }}
""")
        data = doc.unwrap()
        self.assertEqual(data["env"]["URL"], "https://example.invalid:8443/path")
        self.assertEqual(data["env"]["EXPR"], "${{ github.ref_name }}")

    def test_09_line_number_tracking_for_nodes(self) -> None:
        doc = parse_yaml("""\
name: Demo
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
""")
        jobs = doc.root.get_node("jobs")
        assert jobs is not None
        build = jobs.get_node("build")
        assert build is not None
        runs_on = build.get_node("runs-on")
        assert runs_on is not None
        self.assertEqual(runs_on.line, 6)

    def test_10_block_scalar_content_start_line_tracking(self) -> None:
        doc = parse_yaml("""\
steps:
  - name: Run
    run: |
      echo ok
      echo two
""")
        steps = doc.root.get_node("steps")
        assert steps is not None
        run_node = steps.iter_sequence()[0].get_node("run")
        assert run_node is not None
        self.assertEqual(run_node.line, 3)
        self.assertEqual(run_node.content_start_line, 4)
        self.assertEqual(run_node.end_line, 5)

    def test_11_rejects_tab_indentation(self) -> None:
        with self.assertRaises(YAMLParseError) as ctx:
            parse_yaml("jobs:" + chr(10) + "\tbuild:" + chr(10) + "\t\truns-on: ubuntu-latest" + chr(10))
        self.assertEqual(ctx.exception.line, 2)

    def test_12_parses_inline_and_standalone_suppressions(self) -> None:
        doc = parse_yaml("""\
# actionshield:ignore GHA-002 reason="Vendor release pending" expires=2027-06-30
uses: org/action@v2
other: value # actionshield:ignore GHA-019,GHA-022 reason="Intentional" expires=2027-01-15
""")
        self.assertEqual(len(doc.suppressions), 2)
        s1, s2 = doc.suppressions
        self.assertEqual(s1.rule_ids, ("GHA-002",))
        self.assertTrue(s1.standalone)
        self.assertEqual(s1.expires, "2027-06-30")
        self.assertEqual(s1.reason, "Vendor release pending")
        self.assertEqual(s2.rule_ids, ("GHA-019", "GHA-022"))
        self.assertFalse(s2.standalone)

    def test_13_empty_document_returns_empty_mapping(self) -> None:
        doc = parse_yaml("# only comments\n\n")
        self.assertEqual(doc.unwrap(), {})

    def test_14_escaped_quotes_in_double_and_single_strings(self) -> None:
        doc = parse_yaml("""\
a: "hello \"world\""
b: 'it''s fine'
""")
        self.assertEqual(doc.unwrap()["a"], 'hello "world"')
        self.assertEqual(doc.unwrap()["b"], "it's fine")


class TestRuleCatalogAndBaseline(unittest.TestCase):
    """Tests baseline hardened workflow and rule catalog completeness."""

    def setUp(self) -> None:
        self.auditor = WorkflowAuditor(as_of=date(2026, 6, 1))

    def test_15_catalog_has_exact_24_rules(self) -> None:
        self.assertEqual(len(RULE_CATALOG), 24)
        expected = {f"GHA-{i:03d}" for i in range(1, 25)}
        self.assertEqual(set(RULE_CATALOG.keys()), expected)

    def test_16_hardened_baseline_scores_100_grade_a_plus(self) -> None:
        report = self.auditor.audit_text(HARDENED_BASELINE, source="ci.yml")
        self.assertEqual(report.findings, [])
        self.assertEqual(report.score, 100)
        self.assertEqual(report.grade, "A+")


class TestPinningRules(unittest.TestCase):
    """Tests GHA-001 through GHA-004 (Action, Docker, and Reusable Workflow pinning)."""

    def setUp(self) -> None:
        self.auditor = WorkflowAuditor(as_of=date(2026, 6, 1))

    def _rule_ids(self, yml: str) -> set[str]:
        return {f.rule_id for f in self.auditor.audit_text(yml, "w.yml").findings}

    def test_17_gha001_detects_floating_main_branch(self) -> None:
        yml = HARDENED_BASELINE.replace(PINNED_CHECKOUT, "thirdparty/linter@main")
        self.assertIn("GHA-001", self._rule_ids(yml))

    def test_18_gha001_detects_floating_latest_ref(self) -> None:
        yml = HARDENED_BASELINE.replace(PINNED_CHECKOUT, "thirdparty/tool@latest")
        self.assertIn("GHA-001", self._rule_ids(yml))

    def test_19_gha001_detects_missing_ref(self) -> None:
        yml = HARDENED_BASELINE.replace(PINNED_CHECKOUT, "thirdparty/tool")
        self.assertIn("GHA-001", self._rule_ids(yml))

    def test_20_gha002_detects_mutable_semver_tag(self) -> None:
        yml = HARDENED_BASELINE.replace(PINNED_CHECKOUT, "actions/checkout@v4")
        ids = self._rule_ids(yml)
        self.assertIn("GHA-002", ids)
        self.assertNotIn("GHA-001", ids)

    def test_21_gha002_accepts_40_hex_commit_sha(self) -> None:
        ids = self._rule_ids(HARDENED_BASELINE)
        self.assertNotIn("GHA-001", ids)
        self.assertNotIn("GHA-002", ids)

    def test_22_local_composite_action_is_exempt_from_sha_pinning(self) -> None:
        yml = HARDENED_BASELINE + "      - name: Local helper\n        uses: ./.github/actions/setup\n"
        ids = self._rule_ids(yml)
        self.assertNotIn("GHA-001", ids)
        self.assertNotIn("GHA-002", ids)

    def test_23_gha003_detects_unpinned_docker_action(self) -> None:
        yml = HARDENED_BASELINE + "      - name: Lint\n        uses: docker://alpine:3.20\n"
        self.assertIn("GHA-003", self._rule_ids(yml))

    def test_24_gha003_accepts_digest_pinned_docker_action(self) -> None:
        yml = HARDENED_BASELINE + f"      - name: Lint\n        uses: {PINNED_DOCKER}\n"
        self.assertNotIn("GHA-003", self._rule_ids(yml))

    def test_25_gha003_detects_unpinned_job_container_and_service(self) -> None:
        yml = """\
name: Container
on: [push]
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    container:
      image: python:3.12-slim
    services:
      cache:
        image: redis:7
    steps:
      - run: echo ok
"""
        findings = [f for f in self.auditor.audit_text(yml).findings if f.rule_id == "GHA-003"]
        self.assertEqual(len(findings), 2)

    def test_26_gha004_detects_unpinned_reusable_workflow(self) -> None:
        yml = """\
name: Call
on: [push]
permissions:
  contents: read
jobs:
  call:
    uses: org/shared/.github/workflows/build.yml@v2
"""
        self.assertIn("GHA-004", self._rule_ids(yml))

    def test_27_gha004_accepts_local_or_sha_pinned_reusable_workflow(self) -> None:
        yml = """\
name: Call
on: [push]
permissions:
  contents: read
jobs:
  local:
    uses: ./.github/workflows/build.yml
  remote:
    uses: org/shared/.github/workflows/build.yml@11bd71901bbe5b1630ceea73d27597364c9af683
"""
        self.assertNotIn("GHA-004", self._rule_ids(yml))


class TestTokenGovernanceRules(unittest.TestCase):
    """Tests GHA-005 through GHA-007 (GITHUB_TOKEN least-privilege governance)."""

    def setUp(self) -> None:
        self.auditor = WorkflowAuditor(as_of=date(2026, 6, 1))

    def _rule_ids(self, yml: str) -> set[str]:
        return {f.rule_id for f in self.auditor.audit_text(yml, "w.yml").findings}

    def test_28_gha005_detects_missing_top_level_permissions(self) -> None:
        yml = HARDENED_BASELINE.replace("""permissions:
  contents: read
""", "")
        self.assertIn("GHA-005", self._rule_ids(yml))

    def test_29_gha005_accepts_empty_top_level_permissions(self) -> None:
        yml = HARDENED_BASELINE.replace("""permissions:
  contents: read""", "permissions: {}")
        self.assertNotIn("GHA-005", self._rule_ids(yml))

    def test_30_gha006_detects_top_level_write_all(self) -> None:
        yml = HARDENED_BASELINE.replace("""permissions:
  contents: read""", "permissions: write-all")
        self.assertIn("GHA-006", self._rule_ids(yml))

    def test_31_gha006_detects_job_level_write_all(self) -> None:
        yml = HARDENED_BASELINE.replace(
            "    timeout-minutes: 15",
            "    timeout-minutes: 15\n    permissions: write-all",
        )
        self.assertIn("GHA-006", self._rule_ids(yml))

    def test_32_gha007_detects_top_level_contents_write(self) -> None:
        yml = HARDENED_BASELINE.replace("contents: read", "contents: write")
        self.assertIn("GHA-007", self._rule_ids(yml))

    def test_33_gha007_detects_top_level_packages_and_security_events_write(self) -> None:
        yml = HARDENED_BASELINE.replace(
            "  contents: read",
            "  packages: write\n  security-events: write",
        )
        self.assertIn("GHA-007", self._rule_ids(yml))

    def test_34_gha007_detects_pr_job_with_contents_write(self) -> None:
        yml = HARDENED_BASELINE.replace(
            "    timeout-minutes: 15",
            """    timeout-minutes: 15
    permissions:
      contents: write""",
        )
        self.assertIn("GHA-007", self._rule_ids(yml))

    def test_35_single_scoped_job_write_on_push_does_not_trigger_gha007(self) -> None:
        yml = f"""\
name: Release
on:
  push:
    tags: ['v*']
permissions:
  contents: read
concurrency:
  group: release
  cancel-in-progress: false
jobs:
  publish:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    permissions:
      packages: write
    steps:
      - uses: {PINNED_CHECKOUT}
        with:
          persist-credentials: false
      - run: echo publish
"""
        self.assertNotIn("GHA-007", self._rule_ids(yml))


class TestTriggerIsolationRules(unittest.TestCase):
    """Tests GHA-008 through GHA-010 (pull_request_target and workflow_run chains)."""

    def setUp(self) -> None:
        self.auditor = WorkflowAuditor(as_of=date(2026, 6, 1))

    def _rule_ids(self, yml: str) -> set[str]:
        return {f.rule_id for f in self.auditor.audit_text(yml, "w.yml").findings}

    def test_36_gha008_detects_pull_request_target_head_sha_checkout(self) -> None:
        yml = f"""\
name: Pwn Check
on:
  pull_request_target:
permissions:
  contents: read
jobs:
  inspect:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: {PINNED_CHECKOUT}
        with:
          ref: ${{{{ github.event.pull_request.head.sha }}}}
          persist-credentials: false
      - run: echo build
"""
        self.assertIn("GHA-008", self._rule_ids(yml))

    def test_37_gha008_detects_pull_request_target_head_ref_checkout(self) -> None:
        yml = f"""\
name: Pwn Ref
on: pull_request_target
permissions:
  contents: read
jobs:
  inspect:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: {PINNED_CHECKOUT}
        with:
          ref: ${{{{ github.event.pull_request.head.ref }}}}
          persist-credentials: false
"""
        self.assertIn("GHA-008", self._rule_ids(yml))

    def test_38_gha009_detects_workflow_run_head_sha_checkout(self) -> None:
        yml = f"""\
name: Downstream
on:
  workflow_run:
    workflows: [CI]
    types: [completed]
permissions:
  contents: read
jobs:
  follow:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: {PINNED_CHECKOUT}
        with:
          ref: ${{{{ github.event.workflow_run.head_sha }}}}
          persist-credentials: false
"""
        self.assertIn("GHA-009", self._rule_ids(yml))

    def test_39_gha009_detects_workflow_run_artifact_download_and_shell_exec(self) -> None:
        yml = f"""\
name: Downstream Artifact
on:
  workflow_run:
    workflows: [PR Build]
    types: [completed]
permissions:
  contents: read
jobs:
  consume:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: {PINNED_DOWNLOAD}
        with:
          name: metadata
      - run: cat metadata/result.txt
"""
        self.assertIn("GHA-009", self._rule_ids(yml))

    def test_40_gha010_detects_unguarded_pull_request_target_shell_job(self) -> None:
        yml = """\
name: Labeler
on: pull_request_target
permissions:
  contents: read
jobs:
  triage:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: echo triaging
"""
        self.assertIn("GHA-010", self._rule_ids(yml))

    def test_41_gha010_allows_pull_request_target_with_same_repo_guard(self) -> None:
        yml = """\
name: Guarded Triage
on: pull_request_target
permissions:
  contents: read
jobs:
  triage:
    if: github.event.pull_request.head.repo.full_name == github.repository
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: echo internal pr only
"""
        self.assertNotIn("GHA-010", self._rule_ids(yml))


class TestScriptInjectionRules(unittest.TestCase):
    """Tests GHA-011 through GHA-013 (Expression Injection vs safe env indirection)."""

    def setUp(self) -> None:
        self.auditor = WorkflowAuditor(as_of=date(2026, 6, 1))

    def _rule_ids(self, yml: str) -> set[str]:
        return {f.rule_id for f in self.auditor.audit_text(yml, "w.yml").findings}

    def test_42_gha011_detects_issue_title_in_run_block(self) -> None:
        yml = HARDENED_BASELINE + """\
      - name: Log issue
        run: echo "${{ github.event.issue.title }}"
"""
        self.assertIn("GHA-011", self._rule_ids(yml))

    def test_43_gha011_detects_pr_head_ref_and_commit_message(self) -> None:
        yml = HARDENED_BASELINE + """\
      - name: Log commit
        run: |
          echo "${{ github.event.pull_request.head.ref }}"
          echo "${{ github.event.head_commit.message }}"
"""
        hits = [f for f in self.auditor.audit_text(yml).findings if f.rule_id == "GHA-011"]
        self.assertEqual(len(hits), 2)

    def test_44_gha011_detects_comment_body_and_workflow_run_branch(self) -> None:
        yml = HARDENED_BASELINE + """\
      - name: Echo comment
        run: |
          echo "${{ github.event.comment.body }}"
          echo "${{ github.event.workflow_run.head_branch }}"
"""
        hits = [f for f in self.auditor.audit_text(yml).findings if f.rule_id == "GHA-011"]
        self.assertEqual(len(hits), 2)

    def test_45_gha011_allows_safe_env_indirection(self) -> None:
        yml = HARDENED_BASELINE + """\
      - name: Safe issue log
        env:
          ISSUE_TITLE: ${{ github.event.issue.title }}
          PR_BODY: ${{ github.event.pull_request.body }}
        run: |
          printf "%s\
" "$ISSUE_TITLE"
          printf "%s\
" "$PR_BODY"
"""
        self.assertNotIn("GHA-011", self._rule_ids(yml))

    def test_46_gha012_detects_untrusted_expr_in_github_script(self) -> None:
        yml = HARDENED_BASELINE + f"""\
      - name: Comment PR
        uses: {PINNED_SCRIPT}
        with:
          script: |
            const title = '${{{{ github.event.pull_request.title }}}}';
            console.log(title);
"""
        self.assertIn("GHA-012", self._rule_ids(yml))

    def test_47_gha012_allows_context_payload_in_github_script(self) -> None:
        yml = HARDENED_BASELINE + f"""\
      - name: Safe script
        uses: {PINNED_SCRIPT}
        with:
          script: |
            const title = context.payload.pull_request?.title || '';
            console.log(title);
"""
        self.assertNotIn("GHA-012", self._rule_ids(yml))

    def test_48_gha013_detects_untrusted_write_to_github_env_and_path(self) -> None:
        yml = HARDENED_BASELINE + """\
      - name: Export vars
        run: |
          echo "TITLE=${{ github.event.issue.title }}" >> "$GITHUB_ENV"
          echo "$CUSTOM_BIN" >> "$GITHUB_PATH"
"""
        hits = [f for f in self.auditor.audit_text(yml).findings if f.rule_id == "GHA-013"]
        self.assertEqual(len(hits), 2)


class TestOIDCAndSecretHygieneRules(unittest.TestCase):
    """Tests GHA-014 through GHA-017 (Static cloud keys, OIDC scoping, wholesale secrets)."""

    def setUp(self) -> None:
        self.auditor = WorkflowAuditor(as_of=date(2026, 6, 1))

    def _rule_ids(self, yml: str) -> set[str]:
        return {f.rule_id for f in self.auditor.audit_text(yml, "w.yml").findings}

    def test_49_gha014_detects_static_aws_and_gcp_secrets_in_env(self) -> None:
        yml = HARDENED_BASELINE + """\
      - name: Legacy deploy
        env:
          AWS_ACCESS_KEY_ID: ${{ secrets.AWS_ACCESS_KEY_ID }}
          GCP_SA_KEY: ${{ secrets.GCP_SA_KEY }}
        run: echo deploy
"""
        hits = [f for f in self.auditor.audit_text(yml).findings if f.rule_id == "GHA-014"]
        self.assertEqual(len(hits), 2)

    def test_50_gha014_detects_static_azure_credentials_in_with(self) -> None:
        yml = HARDENED_BASELINE + """\
      - name: Azure login
        uses: azure/login@a457da9ea143d694b1b9c7c869ebb04ebe844ef5
        with:
          creds: ${{ secrets.AZURE_CREDENTIALS }}
"""
        self.assertIn("GHA-014", self._rule_ids(yml))

    def test_51_gha015_detects_top_level_id_token_write(self) -> None:
        yml = HARDENED_BASELINE.replace(
            """permissions:
  contents: read""",
            """permissions:
  contents: read
  id-token: write""",
        )
        self.assertIn("GHA-015", self._rule_ids(yml))

    def test_52_gha016_detects_oidc_job_missing_environment(self) -> None:
        yml = f"""\
name: Deploy
on:
  push:
    branches: [main]
permissions:
  contents: read
concurrency:
  group: deploy-prod
  cancel-in-progress: false
jobs:
  deploy:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    permissions:
      contents: read
      id-token: write
    steps:
      - uses: {PINNED_AWS}
        with:
          role-to-assume: arn:aws:iam::123456789012:role/deploy
          aws-region: us-east-1
"""
        self.assertIn("GHA-016", self._rule_ids(yml))

    def test_53_clean_oidc_job_with_environment_and_concurrency_passes(self) -> None:
        yml = f"""\
name: Keyless OIDC Deploy
on:
  push:
    branches: [main]
permissions:
  contents: read
concurrency:
  group: deploy-prod
  cancel-in-progress: false
jobs:
  deploy:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    environment: production
    permissions:
      contents: read
      id-token: write
    steps:
      - uses: {PINNED_CHECKOUT}
        with:
          persist-credentials: false
      - uses: {PINNED_AWS}
        with:
          role-to-assume: arn:aws:iam::123456789012:role/deploy
          audience: sts.amazonaws.com
          aws-region: us-east-1
"""
        report = self.auditor.audit_text(yml, "deploy.yml")
        self.assertEqual(report.findings, [])
        self.assertEqual(report.score, 100)

    def test_54_gha017_detects_tojson_secrets_and_external_secrets_inherit(self) -> None:
        yml = """\
name: Leak
on: [push]
permissions:
  contents: read
jobs:
  ext:
    uses: org/shared/.github/workflows/ci.yml@11bd71901bbe5b1630ceea73d27597364c9af683
    secrets: inherit
  dump:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    env:
      ALL_SECRETS: ${{ toJSON(secrets) }}
    steps:
      - run: echo ok
"""
        hits = [f for f in self.auditor.audit_text(yml).findings if f.rule_id == "GHA-017"]
        self.assertEqual(len(hits), 2)


class TestRunnerAndIntegrityRules(unittest.TestCase):
    """Tests GHA-018 through GHA-024 (Runners, checkout creds, pipe-to-shell, artifacts, timeouts, concurrency, suppressions)."""

    def setUp(self) -> None:
        self.auditor = WorkflowAuditor(as_of=date(2026, 6, 1))

    def _rule_ids(self, yml: str) -> set[str]:
        return {f.rule_id for f in self.auditor.audit_text(yml, "w.yml").findings}

    def test_55_gha018_detects_self_hosted_on_pull_request(self) -> None:
        yml = HARDENED_BASELINE.replace("runs-on: ubuntu-latest", "runs-on: [self-hosted, linux, x64]")
        self.assertIn("GHA-018", self._rule_ids(yml))

    def test_56_gha018_allows_self_hosted_on_push_only(self) -> None:
        yml = """\
name: Internal Push
on:
  push:
    branches: [main]
permissions:
  contents: read
jobs:
  build:
    runs-on: [self-hosted, linux]
    timeout-minutes: 20
    steps:
      - run: echo internal
"""
        self.assertNotIn("GHA-018", self._rule_ids(yml))

    def test_57_gha019_detects_checkout_missing_persist_credentials_false(self) -> None:
        yml = HARDENED_BASELINE.replace("""        with:
          persist-credentials: false
""", "")
        self.assertIn("GHA-019", self._rule_ids(yml))

    def test_58_gha020_detects_curl_pipe_to_shell(self) -> None:
        yml = HARDENED_BASELINE + """\
      - name: Install tool
        run: curl -fsSL https://example.invalid/install.sh | sh
"""
        self.assertIn("GHA-020", self._rule_ids(yml))

    def test_59_gha021_detects_broad_or_hidden_artifact_upload(self) -> None:
        yml = HARDENED_BASELINE + f"""\
      - name: Upload workspace
        uses: {PINNED_UPLOAD}
        with:
          name: all-files
          path: .
      - name: Upload hidden
        uses: {PINNED_UPLOAD}
        with:
          name: hidden-files
          path: dist/
          include-hidden-files: true
"""
        hits = [f for f in self.auditor.audit_text(yml).findings if f.rule_id == "GHA-021"]
        self.assertEqual(len(hits), 2)

    def test_60_gha022_detects_missing_timeout_minutes(self) -> None:
        yml = HARDENED_BASELINE.replace("    timeout-minutes: 15\n", "")
        self.assertIn("GHA-022", self._rule_ids(yml))

    def test_61_gha023_detects_deploy_workflow_missing_concurrency(self) -> None:
        yml = """\
name: Deploy No Concurrency
on:
  push:
    branches: [main]
permissions:
  contents: read
jobs:
  deploy:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    environment: production
    permissions:
      contents: read
      id-token: write
    steps:
      - run: echo deploy
"""
        self.assertIn("GHA-023", self._rule_ids(yml))

    def test_62_valid_future_suppression_silences_finding(self) -> None:
        yml = HARDENED_BASELINE.replace(
            f"uses: {PINNED_CHECKOUT} # v4.2.2",
            'uses: actions/checkout@v4 # actionshield:ignore GHA-002 reason="Temporary migration" expires=2027-01-01',
        )
        report = self.auditor.audit_text(yml, "suppressed.yml")
        self.assertEqual(report.findings, [])
        self.assertEqual(len(report.suppressed_findings), 1)
        self.assertEqual(report.suppressed_findings[0].rule_id, "GHA-002")
        self.assertEqual(report.score, 100)

    def test_63_gha024_expired_suppression_fails_closed(self) -> None:
        yml = HARDENED_BASELINE.replace(
            f"uses: {PINNED_CHECKOUT} # v4.2.2",
            'uses: actions/checkout@v4 # actionshield:ignore GHA-002 reason="Old exception" expires=2025-12-31',
        )
        report = self.auditor.audit_text(yml, "expired.yml")
        ids = {f.rule_id for f in report.findings}
        self.assertIn("GHA-024", ids)
        self.assertIn("GHA-002", ids)
        self.assertEqual(report.suppressed_findings, [])

    def test_64_gha024_missing_reason_triggers_finding(self) -> None:
        yml = HARDENED_BASELINE.replace(
            f"uses: {PINNED_CHECKOUT} # v4.2.2",
            "uses: actions/checkout@v4 # actionshield:ignore GHA-002 expires=2027-01-01",
        )
        ids = self._rule_ids(yml)
        self.assertIn("GHA-024", ids)
        self.assertIn("GHA-002", ids)


class TestScoringOutputsAndCLI(unittest.TestCase):
    """Tests deterministic scoring, SARIF 2.1.0, Markdown PR tables, and CLI exit codes."""

    def setUp(self) -> None:
        self.auditor = WorkflowAuditor(as_of=date(2026, 6, 1))

    def test_65_critical_finding_caps_score_at_59_grade_f(self) -> None:
        yml = HARDENED_BASELINE.replace("""permissions:
  contents: read""", "permissions: write-all")
        report = self.auditor.audit_text(yml, "crit.yml")
        self.assertLessEqual(report.score, 59)
        self.assertEqual(report.grade, "F")

    def test_66_sarif_2_1_0_schema_and_results_structure(self) -> None:
        yml = HARDENED_BASELINE.replace(PINNED_CHECKOUT, "actions/checkout@v4")
        report = self.auditor.audit_text(yml, ".github/workflows/ci.yml")
        sarif_raw = format_sarif(report)
        sarif = json.loads(sarif_raw)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertIn("sarif-2.1.0.json", sarif["$schema"])
        run = sarif["runs"][0]
        self.assertEqual(len(run["tool"]["driver"]["rules"]), 24)
        self.assertEqual(len(run["results"]), 1)
        res = run["results"][0]
        self.assertEqual(res["ruleId"], "GHA-002")
        self.assertGreaterEqual(res["locations"][0]["physicalLocation"]["region"]["startLine"], 1)

    def test_67_markdown_and_text_formatters_render_findings(self) -> None:
        yml = HARDENED_BASELINE.replace(PINNED_CHECKOUT, "actions/checkout@v4")
        report = self.auditor.audit_text(yml, "ci.yml")
        md = format_markdown(report)
        txt = format_text(report)
        self.assertIn("| Severity | Rule | Location | Finding | Remediation |", md)
        self.assertIn("GHA-002", md)
        self.assertIn("GHA-002", txt)
        self.assertIn("Score:", txt)

    def test_68_cli_exit_code_0_for_hardened_workflow(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wf = Path(tmp) / "ci.yml"
            wf.write_text(HARDENED_BASELINE, encoding="utf-8")
            out = io.StringIO()
            with redirect_stdout(out):
                code = main([str(wf), "--format", "json", "--as-of", "2026-06-01"])
            self.assertEqual(code, 0)
            payload = json.loads(out.getvalue())
            self.assertEqual(payload["score"], 100)
            self.assertEqual(payload["grade"], "A+")

    def test_69_cli_exit_code_1_for_high_finding_and_min_score(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wf = Path(tmp) / "bad.yml"
            wf.write_text(HARDENED_BASELINE.replace(PINNED_CHECKOUT, "actions/checkout@v4"), encoding="utf-8")
            out = io.StringIO()
            with redirect_stdout(out):
                code = main([str(wf), "--format", "sarif", "--fail-on", "HIGH"])
            self.assertEqual(code, 1)
            sarif = json.loads(out.getvalue())
            self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "GHA-002")

            # Also verify --fail-on NONE with --min-score 95 triggers exit code 1 (score is 90).
            out2 = io.StringIO()
            with redirect_stdout(out2):
                code2 = main([str(wf), "--fail-on", "NONE", "--min-score", "95"])
            self.assertEqual(code2, 1)

    def test_70_cli_exit_code_2_for_missing_file_or_bad_date(self) -> None:
        err = io.StringIO()
        with redirect_stderr(err):
            code = main(["nonexistent_workflow_xyz.yml"])
        self.assertEqual(code, 2)

        with tempfile.TemporaryDirectory() as tmp:
            wf = Path(tmp) / "ci.yml"
            wf.write_text(HARDENED_BASELINE, encoding="utf-8")
            err2 = io.StringIO()
            with redirect_stderr(err2):
                code2 = main([str(wf), "--as-of", "not-a-date"])
            self.assertEqual(code2, 2)

    def test_71_evaluate_gate_severity_thresholds(self) -> None:
        yml = HARDENED_BASELINE.replace("    timeout-minutes: 15\n", "")
        report = self.auditor.audit_text(yml, "low.yml")
        self.assertEqual(evaluate_gate(report, fail_on="HIGH"), 0)
        self.assertEqual(evaluate_gate(report, fail_on="LOW"), 1)


if __name__ == "__main__":
    unittest.main()
