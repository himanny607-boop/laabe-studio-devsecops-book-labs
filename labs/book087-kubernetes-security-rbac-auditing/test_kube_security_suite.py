#!/usr/bin/env python3
"""Comprehensive Unit Test Suite for Book87 Zero-Dependency Kubernetes Security Tools.

Covers:
- Zero-dependency multi-document YAML parser (separators, comments, flow syntax,
  block scalars, anchors/aliases/merge keys, quoted strings, malformed YAML errors).
- All 22 Pod Security Standards & Supply-Chain rules (K8S-001 through K8S-022),
  baseline vs restricted profile filtering, CronJob/Deployment/List extraction,
  SARIF 2.1.0 schema verification, scoring, and CLI exit codes.
- All 12 RBAC privilege escalation & graph rules (RBAC-001 through RBAC-012)
  and all 8 NetworkPolicy & ValidatingAdmissionPolicy rules (NETPOL-001..008),
  patch generation, and CLI exit codes.
"""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import kube_rbac_netpol_analyzer as rbac_mod
import kube_yaml_security_auditor as yaml_mod


HARDENED_DEPLOYMENT_YAML = """\
apiVersion: apps/v1
kind: Deployment
metadata:
  name: payment-api
  namespace: payments
  labels:
    app: payment-api
spec:
  replicas: 2
  selector:
    matchLabels:
      app: payment-api
  template:
    metadata:
      labels:
        app: payment-api
    spec:
      serviceAccountName: payment-api-sa
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: api
          image: registry.internal.example/payments/api@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
          resources:
            requests:
              cpu: "100m"
              memory: "128Mi"
            limits:
              cpu: "500m"
              memory: "256Mi"
      volumes:
        - name: tmp-cache
          emptyDir: {}
"""


class TestZeroDepYAMLParser(unittest.TestCase):
    """Tests for the pure-Python multi-document YAML parser (15 tests)."""

    def test_01_multi_document_separators_and_line_tracking(self) -> None:
        raw = """\
# Leading header comment
---
apiVersion: v1
kind: Namespace
metadata:
  name: prod
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: app-cfg
data:
  mode: strict
...
"""
        docs = yaml_mod.parse_yaml_documents(raw, source="multi.yaml")
        self.assertEqual(len(docs), 2)
        self.assertEqual(docs[0].data["kind"], "Namespace")
        self.assertEqual(docs[1].data["kind"], "ConfigMap")
        self.assertGreater(docs[1].start_line, docs[0].start_line)

    def test_02_comments_preserved_inside_quotes(self) -> None:
        raw = """\
key1: "value # not a comment" # real trailing comment
key2: 'single # kept' # comment
key3: https://example.com/a#frag # anchor kept without preceding space
"""
        docs = yaml_mod.parse_yaml_documents(raw)
        data = docs[0].data
        self.assertEqual(data["key1"], "value # not a comment")
        self.assertEqual(data["key2"], "single # kept")
        self.assertEqual(data["key3"], "https://example.com/a#frag")

    def test_03_flow_mappings_and_sequences_nested(self) -> None:
        raw = """\
podSelector: {}
capabilities: {drop: [ALL], add: ["NET_BIND_SERVICE"]}
matrix: [[1, 2], {a: true, b: null, c: 3.14}]
"""
        docs = yaml_mod.parse_yaml_documents(raw)
        d = docs[0].data
        self.assertEqual(d["podSelector"], {})
        self.assertEqual(d["capabilities"]["drop"], ["ALL"])
        self.assertEqual(d["capabilities"]["add"], ["NET_BIND_SERVICE"])
        self.assertEqual(d["matrix"][0], [1, 2])
        self.assertIs(d["matrix"][1]["a"], True)
        self.assertIsNone(d["matrix"][1]["b"])
        self.assertAlmostEqual(d["matrix"][1]["c"], 3.14)

    def test_04_multiline_flow_collection(self) -> None:
        raw = """\
verbs: [
  "get",
  "list",
  "watch"
]
"""
        docs = yaml_mod.parse_yaml_documents(raw)
        self.assertEqual(docs[0].data["verbs"], ["get", "list", "watch"])

    def test_05_literal_block_scalar_and_chomping(self) -> None:
        raw = """\
script_clip: |
  #!/bin/sh
  echo "hello"
script_strip: |-
  line1
  line2
script_keep: |+
  only
"""
        docs = yaml_mod.parse_yaml_documents(raw)
        d = docs[0].data
        self.assertEqual(d["script_clip"], '#!/bin/sh\necho "hello"\n')
        self.assertEqual(d["script_strip"], "line1\nline2")
        self.assertTrue(d["script_keep"].startswith("only\n"))

    def test_06_folded_block_scalar(self) -> None:
        raw = """\
description: >-
  First line of
  a folded policy
  message.
"""
        docs = yaml_mod.parse_yaml_documents(raw)
        self.assertEqual(docs[0].data["description"], "First line of a folded policy message.")

    def test_07_block_scalar_containing_triple_dash_does_not_split_doc(self) -> None:
        raw = """\
apiVersion: v1
kind: ConfigMap
metadata:
  name: embedded-doc
data:
  policy.yaml: |
    ---
    kind: Inner
    name: stays-inside
"""
        docs = yaml_mod.parse_yaml_documents(raw)
        self.assertEqual(len(docs), 1)
        self.assertIn("---\nkind: Inner", docs[0].data["data"]["policy.yaml"])

    def test_08_anchors_aliases_and_merge_key(self) -> None:
        raw = """\
defaults: &base_sc
  allowPrivilegeEscalation: false
  readOnlyRootFilesystem: true
container_sc:
  <<: *base_sc
  runAsNonRoot: true
copied: *base_sc
"""
        docs = yaml_mod.parse_yaml_documents(raw)
        d = docs[0].data
        self.assertEqual(d["container_sc"]["allowPrivilegeEscalation"], False)
        self.assertEqual(d["container_sc"]["readOnlyRootFilesystem"], True)
        self.assertEqual(d["container_sc"]["runAsNonRoot"], True)
        self.assertEqual(d["copied"]["readOnlyRootFilesystem"], True)

    def test_09_merge_key_preserves_explicit_override(self) -> None:
        raw = """\
base: &b
  privileged: false
  runAsUser: 1000
override:
  runAsUser: 2000
  <<: *b
"""
        docs = yaml_mod.parse_yaml_documents(raw)
        self.assertEqual(docs[0].data["override"]["runAsUser"], 2000)
        self.assertIs(docs[0].data["override"]["privileged"], False)

    def test_10_numeric_and_boolean_scalars(self) -> None:
        raw = """\
dec: 10001
neg: -42
hex: 0x10
oct: 0o10
flt: 1.5e2
b1: true
b2: false
n1: null
n2: ~
str_num: "0123"
"""
        docs = yaml_mod.parse_yaml_documents(raw)
        d = docs[0].data
        self.assertEqual(d["dec"], 10001)
        self.assertEqual(d["neg"], -42)
        self.assertEqual(d["hex"], 16)
        self.assertEqual(d["oct"], 8)
        self.assertAlmostEqual(d["flt"], 150.0)
        self.assertIs(d["b1"], True)
        self.assertIs(d["b2"], False)
        self.assertIsNone(d["n1"])
        self.assertIsNone(d["n2"])
        self.assertEqual(d["str_num"], "0123")

    def test_11_tab_indentation_raises_parse_error(self) -> None:
        raw = "\n".join(["metadata:", "\tname: bad-tab"]) + "\n"
        with self.assertRaises(yaml_mod.YAMLParseError) as ctx:
            yaml_mod.parse_yaml_documents(raw, source="bad.yaml")
        self.assertEqual(ctx.exception.line, 2)

    def test_12_undefined_alias_raises_parse_error(self) -> None:
        raw = "\n".join(["spec:", "  sc: *does_not_exist"]) + "\n"
        with self.assertRaises(yaml_mod.YAMLParseError):
            yaml_mod.parse_yaml_documents(raw)

    def test_13_unclosed_flow_raises_parse_error(self) -> None:
        raw = "ports: [80, 443\n"
        with self.assertRaises(yaml_mod.YAMLParseError):
            yaml_mod.parse_yaml_documents(raw)

    def test_14_sequence_of_mappings_compact_indent(self) -> None:
        raw = """\
containers:
- name: c1
  image: busybox:1.36
- name: c2
  image: alpine:3.20
"""
        docs = yaml_mod.parse_yaml_documents(raw)
        self.assertEqual(len(docs[0].data["containers"]), 2)
        self.assertEqual(docs[0].data["containers"][1]["name"], "c2")

    def test_15_double_quoted_escapes_and_single_quote_escaping(self) -> None:
        raw = """\
dq: "line1\\nline2\\t\\"quoted\\""
sq: 'it''s hardened'
"""
        docs = yaml_mod.parse_yaml_documents(raw)
        self.assertEqual(docs[0].data["dq"], 'line1\nline2\t"quoted"')
        self.assertEqual(docs[0].data["sq"], "it's hardened")


class TestKubeYAMLSecurityAuditor(unittest.TestCase):
    """Tests for all 22 PSS & Supply-Chain rules, SARIF 2.1.0, and CLI (25 tests)."""

    def _rule_ids(self, yaml_text: str, profile: str = "restricted", **kwargs) -> set[str]:
        auditor = yaml_mod.KubeYAMLSecurityAuditor(profile=profile, **kwargs)
        report = auditor.audit_text(yaml_text, source="test.yaml")
        self.assertEqual(report.parse_errors, [])
        return {f.rule_id for f in report.findings}

    def test_16_hardened_deployment_scores_100(self) -> None:
        auditor = yaml_mod.KubeYAMLSecurityAuditor(
            profile="restricted",
            allow_registries=("registry.internal.example",),
        )
        report = auditor.audit_text(HARDENED_DEPLOYMENT_YAML, source="hardened.yaml")
        self.assertEqual(report.workloads_audited, 1)
        self.assertEqual(report.findings, [])
        self.assertEqual(report.score, 100)

    def test_17_k8s_001_privileged_container(self) -> None:
        manifest = HARDENED_DEPLOYMENT_YAML.replace(
            "allowPrivilegeEscalation: false",
            "privileged: true\n            allowPrivilegeEscalation: false",
        )
        self.assertIn("K8S-001", self._rule_ids(manifest))

    def test_18_k8s_002_host_namespaces(self) -> None:
        manifest = HARDENED_DEPLOYMENT_YAML.replace(
            "automountServiceAccountToken: false",
            "automountServiceAccountToken: false\n      hostNetwork: true\n      hostPID: true\n      hostIPC: true",
        )
        auditor = yaml_mod.KubeYAMLSecurityAuditor(profile="restricted")
        rep = auditor.audit_text(manifest)
        k002 = [f for f in rep.findings if f.rule_id == "K8S-002"]
        self.assertEqual(len(k002), 3)

    def test_19_k8s_003_host_port_binding(self) -> None:
        manifest = HARDENED_DEPLOYMENT_YAML.replace(
            "name: api",
            "\n".join(
                [
                    "name: api",
                    "          ports:",
                    "            - containerPort: 8080",
                    "              hostPort: 8080",
                ]
            ),
        )
        self.assertIn("K8S-003", self._rule_ids(manifest))

    def test_20_k8s_004_dangerous_capabilities_added(self) -> None:
        manifest = HARDENED_DEPLOYMENT_YAML.replace(
            'drop: ["ALL"]',
            'drop: ["ALL"]\n              add: ["SYS_ADMIN", "NET_RAW"]',
        )
        self.assertIn("K8S-004", self._rule_ids(manifest))

    def test_21_k8s_004_net_bind_service_allowed_in_restricted(self) -> None:
        manifest = HARDENED_DEPLOYMENT_YAML.replace(
            'drop: ["ALL"]',
            'drop: ["ALL"]\n              add: ["NET_BIND_SERVICE"]',
        )
        self.assertNotIn("K8S-004", self._rule_ids(manifest))

    def test_22_k8s_005_allow_privilege_escalation_missing(self) -> None:
        manifest = HARDENED_DEPLOYMENT_YAML.replace("            allowPrivilegeEscalation: false\n", "")
        self.assertIn("K8S-005", self._rule_ids(manifest, profile="restricted"))
        self.assertNotIn("K8S-005", self._rule_ids(manifest, profile="baseline"))

    def test_23_k8s_006_run_as_root_user_zero_and_missing_flag(self) -> None:
        manifest_zero = HARDENED_DEPLOYMENT_YAML.replace("runAsUser: 10001", "runAsUser: 0")
        self.assertIn("K8S-006", self._rule_ids(manifest_zero))
        manifest_no_flag = HARDENED_DEPLOYMENT_YAML.replace("        runAsNonRoot: true\n", "")
        self.assertIn("K8S-006", self._rule_ids(manifest_no_flag))

    def test_24_k8s_007_writable_root_filesystem(self) -> None:
        manifest = HARDENED_DEPLOYMENT_YAML.replace("readOnlyRootFilesystem: true", "readOnlyRootFilesystem: false")
        self.assertIn("K8S-007", self._rule_ids(manifest))

    def test_25_k8s_008_capabilities_not_dropping_all(self) -> None:
        manifest = HARDENED_DEPLOYMENT_YAML.replace('drop: ["ALL"]', 'drop: ["NET_RAW"]')
        self.assertIn("K8S-008", self._rule_ids(manifest))

    def test_26_k8s_009_seccomp_missing_or_unconfined(self) -> None:
        manifest = HARDENED_DEPLOYMENT_YAML.replace("type: RuntimeDefault", "type: Unconfined")
        self.assertIn("K8S-009", self._rule_ids(manifest))

    def test_27_k8s_010_and_011_latest_and_unpinned_images(self) -> None:
        manifest_latest = HARDENED_DEPLOYMENT_YAML.replace(
            "registry.internal.example/payments/api@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "nginx:latest",
        )
        rids = self._rule_ids(manifest_latest)
        self.assertIn("K8S-010", rids)
        self.assertIn("K8S-011", rids)

        manifest_semver = HARDENED_DEPLOYMENT_YAML.replace(
            "registry.internal.example/payments/api@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "nginx:1.27.2",
        )
        rids_semver = self._rule_ids(manifest_semver)
        self.assertNotIn("K8S-010", rids_semver)
        self.assertIn("K8S-011", rids_semver)

    def test_28_k8s_012_missing_resource_limits(self) -> None:
        manifest = HARDENED_DEPLOYMENT_YAML.replace('              memory: "256Mi"\n', "")
        self.assertIn("K8S-012", self._rule_ids(manifest))

    def test_29_k8s_013_and_014_hostpath_and_docker_socket(self) -> None:
        manifest = HARDENED_DEPLOYMENT_YAML.replace(
            "emptyDir: {}",
            "\n".join(["hostPath:", "            path: /var/run/docker.sock"]),
        )
        rids = self._rule_ids(manifest)
        self.assertIn("K8S-013", rids)
        self.assertIn("K8S-014", rids)

    def test_30_k8s_015_and_016_automount_and_default_sa(self) -> None:
        manifest = HARDENED_DEPLOYMENT_YAML.replace(
            "serviceAccountName: payment-api-sa\n      automountServiceAccountToken: false",
            "serviceAccountName: default",
        )
        rids = self._rule_ids(manifest)
        self.assertIn("K8S-015", rids)
        self.assertIn("K8S-016", rids)

    def test_31_k8s_017_privileged_init_container_and_unmasked_procmount(self) -> None:
        manifest = """\
apiVersion: v1
kind: Pod
metadata:
  name: bad-init
  namespace: dev
spec:
  serviceAccountName: custom-sa
  automountServiceAccountToken: false
  initContainers:
    - name: setup-root
      image: busybox@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
      securityContext:
        privileged: true
        procMount: Unmasked
  containers:
    - name: app
      image: app@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
"""
        rids = self._rule_ids(manifest)
        self.assertIn("K8S-001", rids)
        self.assertIn("K8S-017", rids)

    def test_32_k8s_018_unsafe_apparmor_and_selinux(self) -> None:
        manifest = HARDENED_DEPLOYMENT_YAML.replace(
            "type: RuntimeDefault",
            "\n".join(
                [
                    "type: RuntimeDefault",
                    "        appArmorProfile:",
                    "          type: Unconfined",
                    "        seLinuxOptions:",
                    "          type: spc_t",
                ]
            ),
        )
        auditor = yaml_mod.KubeYAMLSecurityAuditor(profile="restricted")
        rep = auditor.audit_text(manifest)
        k018 = [f for f in rep.findings if f.rule_id == "K8S-018"]
        self.assertEqual(len(k018), 2)

    def test_33_k8s_019_disallowed_volume_type_in_restricted(self) -> None:
        manifest = HARDENED_DEPLOYMENT_YAML.replace(
            "emptyDir: {}",
            "\n".join(["nfs:", "            server: 10.0.0.5", "            path: /exports"]),
        )
        self.assertIn("K8S-019", self._rule_ids(manifest, profile="restricted"))
        self.assertNotIn("K8S-019", self._rule_ids(manifest, profile="baseline"))

    def test_34_k8s_020_hardcoded_secret_in_env(self) -> None:
        manifest = HARDENED_DEPLOYMENT_YAML.replace(
            "name: api",
            "\n".join(
                [
                    "name: api",
                    "          env:",
                    "            - name: DB_PASSWORD",
                    '              value: "super-secret-123"',
                ]
            ),
        )
        self.assertIn("K8S-020", self._rule_ids(manifest))

    def test_35_k8s_021_unsafe_sysctl(self) -> None:
        manifest = HARDENED_DEPLOYMENT_YAML.replace(
            "runAsUser: 10001",
            "\n".join(
                [
                    "runAsUser: 10001",
                    "        sysctls:",
                    "          - name: kernel.msgmax",
                    '            value: "65536"',
                ]
            ),
        )
        self.assertIn("K8S-021", self._rule_ids(manifest))

    def test_36_k8s_022_share_process_namespace_and_registry_allowlist(self) -> None:
        manifest = HARDENED_DEPLOYMENT_YAML.replace(
            "automountServiceAccountToken: false",
            "automountServiceAccountToken: false\n      shareProcessNamespace: true",
        )
        rids = self._rule_ids(manifest, allow_registries=("ghcr.io/approved-org",))
        self.assertIn("K8S-022", rids)

    def test_37_cronjob_and_list_extraction(self) -> None:
        manifest = """\
apiVersion: v1
kind: List
items:
  - apiVersion: batch/v1
    kind: CronJob
    metadata:
      name: nightly-sync
      namespace: ops
    spec:
      schedule: "0 2 * * *"
      jobTemplate:
        spec:
          template:
            spec:
              containers:
                - name: sync
                  image: alpine:latest
                  securityContext:
                    privileged: true
"""
        auditor = yaml_mod.KubeYAMLSecurityAuditor(profile="restricted")
        rep = auditor.audit_text(manifest)
        self.assertEqual(rep.workloads_audited, 1)
        rids = {f.rule_id for f in rep.findings}
        self.assertIn("K8S-001", rids)
        self.assertIn("K8S-010", rids)

    def test_38_sarif_2_1_0_structure_validation(self) -> None:
        manifest = HARDENED_DEPLOYMENT_YAML.replace("readOnlyRootFilesystem: true", "readOnlyRootFilesystem: false")
        auditor = yaml_mod.KubeYAMLSecurityAuditor(profile="restricted")
        sarif = auditor.audit_text(manifest, source="deploy.yaml").to_sarif()
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertIn("sarif-2.1.0", sarif["$schema"])
        run = sarif["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "kube-yaml-security-auditor")
        self.assertEqual(len(run["results"]), 1)
        self.assertEqual(run["results"][0]["ruleId"], "K8S-007")
        self.assertEqual(
            run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "deploy.yaml",
        )

    def test_39_ignore_rules_and_score_floor(self) -> None:
        manifest = HARDENED_DEPLOYMENT_YAML.replace("readOnlyRootFilesystem: true", "readOnlyRootFilesystem: false")
        rids = self._rule_ids(manifest, ignore_rules={"K8S-007"})
        self.assertEqual(rids, set())

    def test_40_cli_exit_codes_for_pass_fail_and_parse_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            good_file = Path(tmpdir) / "good.yaml"
            bad_file = Path(tmpdir) / "bad.yaml"
            broken_file = Path(tmpdir) / "broken.yaml"
            good_file.write_text(HARDENED_DEPLOYMENT_YAML, encoding="utf-8")
            bad_file.write_text(
                HARDENED_DEPLOYMENT_YAML.replace("allowPrivilegeEscalation: false", "privileged: true"),
                encoding="utf-8",
            )
            broken_file.write_text("kind: Pod\n\tmetadata: bad\n", encoding="utf-8")

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc_good = yaml_mod.main([str(good_file), "--format", "json", "--fail-on", "high"])
            self.assertEqual(rc_good, 0)
            parsed = json.loads(buf.getvalue())
            self.assertEqual(parsed["summary"]["score"], 100)

            with contextlib.redirect_stdout(io.StringIO()):
                rc_bad = yaml_mod.main([str(bad_file), "--fail-on", "critical"])
            self.assertEqual(rc_bad, 1)

            with contextlib.redirect_stdout(io.StringIO()):
                rc_broken = yaml_mod.main([str(broken_file)])
            self.assertEqual(rc_broken, 2)


class TestKubeRBACAndNetPolAnalyzer(unittest.TestCase):
    """Tests for RBAC graph escalation detection, NetworkPolicy & Admission rules (20 tests)."""

    def _analyze(self, yaml_text: str) -> rbac_mod.ZeroTrustReport:
        analyzer = rbac_mod.KubeRBACNetPolAnalyzer()
        rep = analyzer.analyze_text(yaml_text, source="policy.yaml")
        self.assertEqual(rep.parse_errors, [])
        return rep

    def test_41_rbac_001_cluster_admin_binding_and_blast_radius(self) -> None:
        manifest = """\
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: dev-superuser
subjects:
  - kind: User
    name: alice@example.com
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: cluster-admin
"""
        rep = self._analyze(manifest)
        self.assertIn("RBAC-001", {f.rule_id for f in rep.findings})
        self.assertEqual(len(rep.subject_graph), 1)
        self.assertEqual(rep.subject_graph[0].blast_radius, "CLUSTER_ADMIN")

    def test_42_rbac_002_wildcard_verbs_resources_apigroups(self) -> None:
        manifest = """\
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: god-mode
rules:
  - apiGroups: ["*"]
    resources: ["*"]
    verbs: ["*"]
"""
        rep = self._analyze(manifest)
        self.assertIn("RBAC-002", {f.rule_id for f in rep.findings})

    def test_43_rbac_003_broad_secrets_read_vs_scoped_resource_names(self) -> None:
        broad = """\
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: read-all-secrets
  namespace: payments
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    verbs: ["get", "list"]
"""
        scoped = """\
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: read-one-secret
  namespace: payments
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    resourceNames: ["tls-cert"]
    verbs: ["get"]
"""
        self.assertIn("RBAC-003", {f.rule_id for f in self._analyze(broad).findings})
        self.assertNotIn("RBAC-003", {f.rule_id for f in self._analyze(scoped).findings})

    def test_44_rbac_004_pods_exec_and_attach(self) -> None:
        manifest = """\
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: debug-exec
  namespace: prod
rules:
  - apiGroups: [""]
    resources: ["pods/exec", "pods/attach"]
    verbs: ["create"]
"""
        rep = self._analyze(manifest)
        self.assertIn("RBAC-004", {f.rule_id for f in rep.findings})

    def test_45_rbac_005_escalate_bind_impersonate(self) -> None:
        manifest = """\
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: rbac-escalator
rules:
  - apiGroups: ["rbac.authorization.k8s.io"]
    resources: ["clusterroles"]
    verbs: ["escalate", "bind"]
  - apiGroups: [""]
    resources: ["users", "serviceaccounts"]
    verbs: ["impersonate"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: bind-escalator
subjects:
  - kind: ServiceAccount
    name: ci-bot
    namespace: ci
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: rbac-escalator
"""
        rep = self._analyze(manifest)
        self.assertIn("RBAC-005", {f.rule_id for f in rep.findings})
        self.assertEqual(rep.subject_graph[0].blast_radius, "CONTROL_PLANE_ESCALATION")

    def test_46_rbac_006_nodes_proxy_and_token_minting(self) -> None:
        manifest = """\
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: node-takeover
rules:
  - apiGroups: [""]
    resources: ["nodes/proxy", "serviceaccounts/token"]
    verbs: ["create", "get"]
"""
        rep = self._analyze(manifest)
        self.assertIn("RBAC-006", {f.rule_id for f in rep.findings})

    def test_47_rbac_007_webhook_tampering(self) -> None:
        manifest = """\
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: webhook-editor
rules:
  - apiGroups: ["admissionregistration.k8s.io"]
    resources: ["validatingwebhookconfigurations"]
    verbs: ["update", "delete"]
"""
        rep = self._analyze(manifest)
        self.assertIn("RBAC-007", {f.rule_id for f in rep.findings})

    def test_48_rbac_008_anonymous_and_unauthenticated_binding(self) -> None:
        manifest = """\
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: anon-view
subjects:
  - kind: Group
    name: system:unauthenticated
  - kind: User
    name: system:anonymous
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: view
"""
        rep = self._analyze(manifest)
        r008 = [f for f in rep.findings if f.rule_id == "RBAC-008"]
        self.assertEqual(len(r008), 2)

    def test_49_rbac_009_workload_creation_escalation(self) -> None:
        manifest = """\
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: pod-creator
  namespace: app
rules:
  - apiGroups: [""]
    resources: ["pods"]
    verbs: ["create"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: bind-creator
  namespace: app
subjects:
  - kind: ServiceAccount
    name: deployer
    namespace: app
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: pod-creator
"""
        rep = self._analyze(manifest)
        self.assertIn("RBAC-009", {f.rule_id for f in rep.findings})
        self.assertEqual(rep.subject_graph[0].blast_radius, "NAMESPACE_TAKEOVER")

    def test_50_rbac_010_default_service_account_bound(self) -> None:
        manifest = """\
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: default-sa-edit
subjects:
  - kind: ServiceAccount
    name: default
    namespace: payments
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: edit
"""
        rep = self._analyze(manifest)
        self.assertIn("RBAC-010", {f.rule_id for f in rep.findings})

    def test_51_rbac_011_crd_mutation(self) -> None:
        manifest = """\
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: crd-writer
rules:
  - apiGroups: ["apiextensions.k8s.io"]
    resources: ["customresourcedefinitions"]
    verbs: ["create", "patch"]
"""
        rep = self._analyze(manifest)
        self.assertIn("RBAC-011", {f.rule_id for f in rep.findings})

    def test_52_rbac_012_sa_automount_and_dangling_rolebinding(self) -> None:
        manifest = """\
apiVersion: v1
kind: ServiceAccount
metadata:
  name: legacy-sa
  namespace: app
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: orphan-binding
  namespace: app
subjects:
  - kind: ServiceAccount
    name: legacy-sa
    namespace: app
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: deleted-role
"""
        rep = self._analyze(manifest)
        r012 = [f for f in rep.findings if f.rule_id == "RBAC-012"]
        self.assertEqual(len(r012), 2)

    def test_53_netpol_001_002_005_unprotected_namespace_and_patch_generation(self) -> None:
        manifest = """\
apiVersion: v1
kind: Namespace
metadata:
  name: checkout
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: cart
  namespace: checkout
spec:
  template:
    metadata:
      labels:
        app: cart
    spec:
      containers:
        - name: web
          image: example/cart:1.0
"""
        rep = self._analyze(manifest)
        rids = {f.rule_id for f in rep.findings}
        self.assertIn("NETPOL-001", rids)
        self.assertIn("NETPOL-002", rids)
        self.assertIn("NETPOL-005", rids)
        self.assertIn("checkout", rep.recommended_patches)
        self.assertIn("default-deny-all", rep.recommended_patches["checkout"])
        self.assertIn("port: 53", rep.recommended_patches["checkout"])

    def test_54_netpol_zero_trust_compliant_namespace_passes_cleanly(self) -> None:
        manifest = """\
apiVersion: v1
kind: Namespace
metadata:
  name: secure-ns
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-all
  namespace: secure-ns
spec:
  podSelector: {}
  policyTypes:
    - Ingress
    - Egress
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-coredns
  namespace: secure-ns
spec:
  podSelector: {}
  policyTypes:
    - Egress
  egress:
    - to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: kube-system
          podSelector:
            matchLabels:
              k8s-app: kube-dns
      ports:
        - protocol: UDP
          port: 53
        - protocol: TCP
          port: 53
---
apiVersion: v1
kind: Pod
metadata:
  name: worker
  namespace: secure-ns
  labels:
    app: worker
spec:
  containers:
    - name: main
      image: example/worker:1.0
"""
        rep = self._analyze(manifest)
        self.assertEqual(rep.findings, [])
        self.assertEqual(rep.score, 100)
        self.assertEqual(rep.recommended_patches, {})
        self.assertTrue(rep.namespace_coverage["secure-ns"]["default_deny_ingress"])
        self.assertTrue(rep.namespace_coverage["secure-ns"]["default_deny_egress"])
        self.assertTrue(rep.namespace_coverage["secure-ns"]["explicit_dns_egress"])

    def test_55_netpol_003_overly_permissive_cidr_and_empty_rule(self) -> None:
        manifest = """\
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: wide-open
  namespace: web
spec:
  podSelector: {}
  policyTypes: [Ingress, Egress]
  ingress:
    - {}
  egress:
    - to:
        - ipBlock:
            cidr: 0.0.0.0/0
"""
        rep = self._analyze(manifest)
        n003 = [f for f in rep.findings if f.rule_id == "NETPOL-003"]
        self.assertEqual(len(n003), 2)

    def test_56_netpol_004_default_deny_egress_without_dns_policy(self) -> None:
        manifest = """\
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: deny-all
  namespace: isolated
spec:
  podSelector: {}
  policyTypes: [Ingress, Egress]
"""
        rep = self._analyze(manifest)
        self.assertIn("NETPOL-004", {f.rule_id for f in rep.findings})
        self.assertNotIn("NETPOL-001", {f.rule_id for f in rep.findings})
        self.assertNotIn("NETPOL-002", {f.rule_id for f in rep.findings})

    def test_57_netpol_006_empty_namespace_selector(self) -> None:
        manifest = """\
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-any-ns
  namespace: api
spec:
  podSelector:
    matchLabels:
      app: api
  policyTypes: [Ingress]
  ingress:
    - from:
        - namespaceSelector: {}
"""
        rep = self._analyze(manifest)
        self.assertIn("NETPOL-006", {f.rule_id for f in rep.findings})

    def test_58_netpol_007_and_008_validating_admission_policy_audit_only_and_fail_open(self) -> None:
        manifest = """\
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: require-nonroot
spec:
  failurePolicy: Ignore
  validations:
    - expression: "true"
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata:
  name: require-nonroot-binding
spec:
  policyName: require-nonroot
  validationActions: ["Audit", "Warn"]
"""
        rep = self._analyze(manifest)
        rids = {f.rule_id for f in rep.findings}
        self.assertIn("NETPOL-007", rids)
        self.assertIn("NETPOL-008", rids)

    def test_59_rbac_netpol_sarif_and_json_serialization(self) -> None:
        manifest = """\
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: risky-admin
subjects:
  - kind: User
    name: ops-admin
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: cluster-admin
"""
        rep = self._analyze(manifest)
        sarif = rep.to_sarif()
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "RBAC-001")
        as_dict = rep.to_dict()
        self.assertEqual(as_dict["summary"]["subjects_analyzed"], 1)

    def test_60_rbac_netpol_cli_patch_emission_and_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            manifest_path = Path(tmpdir) / "cluster.yaml"
            patch_dir = Path(tmpdir) / "patches"
            ns_yaml = "\n".join(["apiVersion: v1", "kind: Namespace", "metadata:", "  name: billing"]) + "\n"
            manifest_path.write_text(ns_yaml, encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()):
                rc = rbac_mod.main(
                    [
                        str(manifest_path),
                        "--format",
                        "json",
                        "--emit-patches-dir",
                        str(patch_dir),
                        "--fail-on",
                        "high",
                    ]
                )
            self.assertEqual(rc, 1)
            patch_file = patch_dir / "zero-trust-netpol-billing.yaml"
            self.assertTrue(patch_file.exists())
            patch_text = patch_file.read_text(encoding="utf-8")
            # Generated patch must itself parse cleanly and pass zero-trust NetworkPolicy checks!
            combined = ns_yaml + "---\n" + patch_text
            recheck = rbac_mod.KubeRBACNetPolAnalyzer().analyze_text(combined)
            self.assertEqual(recheck.findings, [])
            self.assertEqual(recheck.score, 100)


if __name__ == "__main__":
    unittest.main()
