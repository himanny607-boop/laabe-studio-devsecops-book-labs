#!/usr/bin/env python3
"""
Book166 Comprehensive Unit Test Suite (140+ tests, zero external dependencies).
Run with: PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_ebpf_graphql_iam_suite.py
"""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

import ebpf_graphql_iam_gate_cli as gate_cli
import ebpf_runtime_auditor as ebpf_mod
import graphql_api_auditor as gql_mod
import multicloud_iam_auditor as iam_mod


def _ids(findings: list) -> set[str]:
    return {f.rule_id for f in findings}


class TestEbpfRuntimeAuditor(unittest.TestCase):
    """40 tests: positive + negative coverage for EBPF-001 through EBPF-020."""

    def test_ebpf_001_positive_privileged_true(self) -> None:
        yaml = "kind: DaemonSet\nspec:\n  containers:\n    - name: agent\n      securityContext:\n        privileged: true\n"
        self.assertIn("EBPF-001", _ids(ebpf_mod.audit_content(yaml, "ds.yaml")))

    def test_ebpf_001_negative_privileged_false(self) -> None:
        yaml = "kind: DaemonSet\nspec:\n  containers:\n    - name: agent\n      securityContext:\n        privileged: false\n        seccompProfile:\n          type: RuntimeDefault\n"
        self.assertNotIn("EBPF-001", _ids(ebpf_mod.audit_content(yaml, "ds.yaml")))

    def test_ebpf_002_positive_cap_sys_admin(self) -> None:
        yaml = "kind: Pod\nspec:\n  containers:\n    - name: c\n      securityContext:\n        capabilities:\n          add:\n            - SYS_ADMIN\n"
        self.assertIn("EBPF-002", _ids(ebpf_mod.audit_content(yaml, "pod.yaml")))

    def test_ebpf_002_negative_cap_bpf_only(self) -> None:
        yaml = "kind: Pod\nspec:\n  containers:\n    - name: c\n      securityContext:\n        capabilities:\n          drop: [ALL]\n          add: [BPF, PERFMON]\n        seccompProfile:\n          type: RuntimeDefault\n"
        self.assertNotIn("EBPF-002", _ids(ebpf_mod.audit_content(yaml, "pod.yaml")))

    def test_ebpf_003_positive_host_pid(self) -> None:
        yaml = "kind: Pod\nspec:\n  hostPID: true\n  containers:\n    - name: app\n"
        self.assertIn("EBPF-003", _ids(ebpf_mod.audit_content(yaml, "pod.yaml")))

    def test_ebpf_003_negative_isolated_namespaces(self) -> None:
        yaml = "kind: Pod\nspec:\n  hostPID: false\n  hostIPC: false\n  hostNetwork: false\n  securityContext:\n    seccompProfile:\n      type: RuntimeDefault\n"
        self.assertNotIn("EBPF-003", _ids(ebpf_mod.audit_content(yaml, "pod.yaml")))

    def test_ebpf_004_positive_unprivileged_bpf_allowed(self) -> None:
        conf = "kernel.unprivileged_bpf_disabled = 0\n"
        self.assertIn("EBPF-004", _ids(ebpf_mod.audit_content(conf, "99-bpf.conf")))

    def test_ebpf_004_negative_unprivileged_bpf_disabled(self) -> None:
        conf = "kernel.unprivileged_bpf_disabled = 2\n"
        self.assertNotIn("EBPF-004", _ids(ebpf_mod.audit_content(conf, "99-bpf.conf")))

    def test_ebpf_005_positive_jit_harden_zero(self) -> None:
        conf = "net.core.bpf_jit_harden = 0\n"
        self.assertIn("EBPF-005", _ids(ebpf_mod.audit_content(conf, "99-bpf.conf")))

    def test_ebpf_005_negative_jit_harden_two(self) -> None:
        conf = "net.core.bpf_jit_harden = 2\n"
        self.assertNotIn("EBPF-005", _ids(ebpf_mod.audit_content(conf, "99-bpf.conf")))

    def test_ebpf_006_positive_tracing_policy_audit_only(self) -> None:
        yaml = (
            "apiVersion: cilium.io/v1alpha1\n"
            "kind: TracingPolicy\n"
            "spec:\n"
            "  kprobes:\n"
            "    - call: sys_execve\n"
            "      selectors:\n"
            "        - matchNamespaces:\n"
            "            - operator: In\n"
            "              values: [prod]\n"
        )
        self.assertIn("EBPF-006", _ids(ebpf_mod.audit_content(yaml, "tp.yaml")))

    def test_ebpf_006_negative_tracing_policy_sigkill(self) -> None:
        yaml = (
            "apiVersion: cilium.io/v1alpha1\n"
            "kind: TracingPolicy\n"
            "spec:\n"
            "  kprobes:\n"
            "    - call: sys_ptrace\n"
            "      selectors:\n"
            "        - matchNamespaces:\n"
            "            - operator: In\n"
            "              values: [prod]\n"
            "          matchActions:\n"
            "            - action: Sigkill\n"
        )
        self.assertNotIn("EBPF-006", _ids(ebpf_mod.audit_content(yaml, "tp.yaml")))

    def test_ebpf_007_positive_tracing_policy_unscoped(self) -> None:
        yaml = (
            "apiVersion: cilium.io/v1alpha1\n"
            "kind: TracingPolicy\n"
            "spec:\n"
            "  kprobes:\n"
            "    - call: sys_mount\n"
            "      selectors:\n"
            "        - matchActions:\n"
            "            - action: Sigkill\n"
        )
        self.assertIn("EBPF-007", _ids(ebpf_mod.audit_content(yaml, "tp.yaml")))

    def test_ebpf_007_negative_tracing_policy_scoped(self) -> None:
        yaml = (
            "apiVersion: cilium.io/v1alpha1\n"
            "kind: TracingPolicy\n"
            "spec:\n"
            "  kprobes:\n"
            "    - call: sys_mount\n"
            "      selectors:\n"
            "        - matchPodLabels:\n"
            "            - key: app\n"
            "              values: [api]\n"
            "          matchActions:\n"
            "            - action: Sigkill\n"
        )
        self.assertNotIn("EBPF-007", _ids(ebpf_mod.audit_content(yaml, "tp.yaml")))

    def test_ebpf_008_positive_missing_escape_syscalls(self) -> None:
        doc = json.dumps({"monitored_syscalls": ["sys_ptrace", "sys_mount"]})
        self.assertIn("EBPF-008", _ids(ebpf_mod.audit_content(doc, "profile.json")))

    def test_ebpf_008_negative_full_escape_syscalls(self) -> None:
        doc = json.dumps({"monitored_syscalls": ["sys_ptrace", "sys_mount", "sys_setns", "sys_unshare", "sys_bpf"]})
        self.assertNotIn("EBPF-008", _ids(ebpf_mod.audit_content(doc, "profile.json")))

    def test_ebpf_009_positive_writable_sys_fs_bpf(self) -> None:
        yaml = "volumeMounts:\n  - name: bpffs\n    mountPath: /sys/fs/bpf\n    readOnly: false\n"
        self.assertIn("EBPF-009", _ids(ebpf_mod.audit_content(yaml, "mnt.yaml")))

    def test_ebpf_009_negative_readonly_sys_fs_bpf(self) -> None:
        yaml = "volumeMounts:\n  - name: bpffs\n    mountPath: /sys/fs/bpf\n    readOnly: true\n"
        self.assertNotIn("EBPF-009", _ids(ebpf_mod.audit_content(yaml, "mnt.yaml")))

    def test_ebpf_010_positive_world_writable_bpf_map(self) -> None:
        doc = json.dumps({"bpf_maps": {"pin_mode": "0666", "readonly_prog": False}})
        self.assertIn("EBPF-010", _ids(ebpf_mod.audit_content(doc, "maps.json")))

    def test_ebpf_010_negative_restricted_bpf_map(self) -> None:
        doc = json.dumps({"bpf_maps": {"pin_mode": "0600", "readonly_prog": True}})
        self.assertNotIn("EBPF-010", _ids(ebpf_mod.audit_content(doc, "maps.json")))

    def test_ebpf_011_positive_legacy_perf_event_array(self) -> None:
        c_code = "struct { __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY); } events SEC(\".maps\");\n"
        self.assertIn("EBPF-011", _ids(ebpf_mod.audit_content(c_code, "prog.c")))

    def test_ebpf_011_negative_ringbuf_map(self) -> None:
        c_code = "struct { __uint(type, BPF_MAP_TYPE_RINGBUF); __uint(max_entries, 1 << 24); } rb SEC(\".maps\");\n"
        self.assertNotIn("EBPF-011", _ids(ebpf_mod.audit_content(c_code, "prog.c")))

    def test_ebpf_012_positive_unsafe_helper_probe_write(self) -> None:
        c_code = "int hook(void *ctx) { return bpf_probe_write_user(dst, src, 8); }\n"
        self.assertIn("EBPF-012", _ids(ebpf_mod.audit_content(c_code, "hook.c")))

    def test_ebpf_012_negative_safe_helper_only(self) -> None:
        c_code = "int hook(void *ctx) { return bpf_probe_read_user(dst, 8, src); }\n"
        self.assertNotIn("EBPF-012", _ids(ebpf_mod.audit_content(c_code, "hook.c")))

    def test_ebpf_013_positive_bpf_lsm_disabled(self) -> None:
        doc = json.dumps({"bpfLsmEnabled": False, "kernel_boot_params": "lsm=lockdown,yama,apparmor"})
        self.assertIn("EBPF-013", _ids(ebpf_mod.audit_content(doc, "boot.json")))

    def test_ebpf_013_negative_bpf_lsm_enabled(self) -> None:
        doc = json.dumps({"bpfLsmEnabled": True, "kernel_boot_params": "lsm=lockdown,yama,apparmor,bpf"})
        self.assertNotIn("EBPF-013", _ids(ebpf_mod.audit_content(doc, "boot.json")))

    def test_ebpf_014_positive_unconfined_seccomp(self) -> None:
        yaml = "kind: Deployment\nspec:\n  template:\n    spec:\n      securityContext:\n        seccompProfile:\n          type: Unconfined\n"
        self.assertIn("EBPF-014", _ids(ebpf_mod.audit_content(yaml, "deploy.yaml")))

    def test_ebpf_014_negative_runtime_default_seccomp(self) -> None:
        yaml = "kind: Deployment\nspec:\n  template:\n    spec:\n      securityContext:\n        seccompProfile:\n          type: RuntimeDefault\n"
        self.assertNotIn("EBPF-014", _ids(ebpf_mod.audit_content(yaml, "deploy.yaml")))

    def test_ebpf_015_positive_sys_ptrace_capability(self) -> None:
        yaml = "kind: Pod\nspec:\n  containers:\n    - name: debug\n      securityContext:\n        capabilities:\n          add: [SYS_PTRACE]\n"
        self.assertIn("EBPF-015", _ids(ebpf_mod.audit_content(yaml, "pod.yaml")))

    def test_ebpf_015_negative_drop_all_capabilities(self) -> None:
        yaml = "kind: Pod\nspec:\n  containers:\n    - name: app\n      securityContext:\n        capabilities:\n          drop: [ALL]\n        seccompProfile:\n          type: RuntimeDefault\n"
        self.assertNotIn("EBPF-015", _ids(ebpf_mod.audit_content(yaml, "pod.yaml")))

    def test_ebpf_016_positive_btf_disabled(self) -> None:
        doc = json.dumps({"enableBTF": False, "compileOnNode": True})
        self.assertIn("EBPF-016", _ids(ebpf_mod.audit_content(doc, "agent.json")))

    def test_ebpf_016_negative_btf_core_enabled(self) -> None:
        doc = json.dumps({"enableBTF": True, "compileOnNode": False})
        self.assertNotIn("EBPF-016", _ids(ebpf_mod.audit_content(doc, "agent.json")))

    def test_ebpf_017_positive_unsigned_ebpf_and_latest_tag(self) -> None:
        doc = json.dumps({"verifySignature": False, "image": "quay.io/cilium/tetragon:latest"})
        self.assertIn("EBPF-017", _ids(ebpf_mod.audit_content(doc, "agent.json")))

    def test_ebpf_017_negative_signed_ebpf_digest(self) -> None:
        doc = json.dumps({"verifySignature": True, "image": "quay.io/cilium/tetragon@sha256:abcdef0123456789"})
        self.assertNotIn("EBPF-017", _ids(ebpf_mod.audit_content(doc, "agent.json")))

    def test_ebpf_018_positive_missing_drop_alerts(self) -> None:
        doc = json.dumps({"telemetry": {"lostEventAlert": False, "dropMetricsEnabled": False}})
        self.assertIn("EBPF-018", _ids(ebpf_mod.audit_content(doc, "telemetry.json")))

    def test_ebpf_018_negative_drop_alerts_configured(self) -> None:
        doc = json.dumps({"telemetry": {"ringBufferSizeMB": 64, "lostEventAlert": True, "dropMetricsEnabled": True}})
        self.assertNotIn("EBPF-018", _ids(ebpf_mod.audit_content(doc, "telemetry.json")))

    def test_ebpf_019_positive_root_writable_fs(self) -> None:
        yaml = "securityContext:\n  readOnlyRootFilesystem: false\n  runAsUser: 0\n"
        self.assertIn("EBPF-019", _ids(ebpf_mod.audit_content(yaml, "sc.yaml")))

    def test_ebpf_019_negative_nonroot_readonly_fs(self) -> None:
        yaml = "securityContext:\n  readOnlyRootFilesystem: true\n  runAsNonRoot: true\n  runAsUser: 10001\n"
        self.assertNotIn("EBPF-019", _ids(ebpf_mod.audit_content(yaml, "sc.yaml")))

    def test_ebpf_020_positive_unbounded_loop_c(self) -> None:
        c_code = "int prog(void *ctx) { while (1) { } return 0; }\n"
        self.assertIn("EBPF-020", _ids(ebpf_mod.audit_content(c_code, "loop.c")))

    def test_ebpf_020_negative_bounded_bpf_loop(self) -> None:
        c_code = "int prog(void *ctx) { bpf_loop(64, cb, ctx, 0); return 0; }\n"
        self.assertNotIn("EBPF-020", _ids(ebpf_mod.audit_content(c_code, "loop.c")))


class TestGraphQLApiAuditor(unittest.TestCase):
    """40 tests: positive + negative coverage for GQL-001 through GQL-020."""

    @staticmethod
    def _hardened_gateway() -> dict:
        return {
            "environment": "production",
            "introspection": False,
            "limits": {
                "maxDepth": 8,
                "maxComplexity": 500,
                "maxAliases": 10,
                "maxDirectives": 25,
                "maxTokens": 1200,
                "maxBatchSize": 5,
            },
            "allowBatching": False,
            "persistedQueries": {"safelistOnly": True},
            "allowGetMutations": False,
            "csrfPrevention": True,
            "debug": False,
            "includeStacktraceInErrorResponses": False,
            "fieldSuggestions": False,
            "maskErrors": True,
            "federation": {
                "subgraphAuth": True,
                "requireSubgraphMtls": True,
                "subgraphs": [{"name": "users", "url": "https://users.internal.svc:8443/graphql"}],
            },
            "subscriptions": {"endpoint": "wss://api.example.com/graphql", "connectionInitAuth": True, "requireTls": True},
            "cors": {"origins": ["https://app.example.com"], "credentials": True},
            "uploads": {"enabled": False},
            "rateLimit": {"enabled": True, "costPerMinute": 5000},
            "playground": False,
            "graphiql": False,
            "landingPage": "disabled",
            "requestTimeoutMs": 10000,
        }

    def test_gql_001_positive_introspection_enabled(self) -> None:
        cfg = self._hardened_gateway()
        cfg["introspection"] = True
        self.assertIn("GQL-001", _ids(gql_mod.audit_content(json.dumps(cfg), "gw.json")))

    def test_gql_001_negative_introspection_disabled(self) -> None:
        self.assertNotIn("GQL-001", _ids(gql_mod.audit_content(json.dumps(self._hardened_gateway()), "gw.json")))

    def test_gql_002_positive_excessive_depth(self) -> None:
        cfg = self._hardened_gateway()
        cfg["limits"]["maxDepth"] = 25
        self.assertIn("GQL-002", _ids(gql_mod.audit_content(json.dumps(cfg), "gw.json")))

    def test_gql_002_negative_safe_depth(self) -> None:
        self.assertNotIn("GQL-002", _ids(gql_mod.audit_content(json.dumps(self._hardened_gateway()), "gw.json")))

    def test_gql_003_positive_excessive_complexity(self) -> None:
        cfg = self._hardened_gateway()
        cfg["limits"]["maxComplexity"] = 5000
        self.assertIn("GQL-003", _ids(gql_mod.audit_content(json.dumps(cfg), "gw.json")))

    def test_gql_003_negative_safe_complexity(self) -> None:
        self.assertNotIn("GQL-003", _ids(gql_mod.audit_content(json.dumps(self._hardened_gateway()), "gw.json")))

    def test_gql_004_positive_excessive_aliases(self) -> None:
        cfg = self._hardened_gateway()
        cfg["limits"]["maxAliases"] = 100
        self.assertIn("GQL-004", _ids(gql_mod.audit_content(json.dumps(cfg), "gw.json")))

    def test_gql_004_negative_safe_aliases(self) -> None:
        self.assertNotIn("GQL-004", _ids(gql_mod.audit_content(json.dumps(self._hardened_gateway()), "gw.json")))

    def test_gql_005_positive_unbounded_batching(self) -> None:
        cfg = self._hardened_gateway()
        cfg["allowBatching"] = True
        cfg["limits"]["maxBatchSize"] = 50
        self.assertIn("GQL-005", _ids(gql_mod.audit_content(json.dumps(cfg), "gw.json")))

    def test_gql_005_negative_safe_batching(self) -> None:
        cfg = self._hardened_gateway()
        cfg["allowBatching"] = True
        cfg["limits"]["maxBatchSize"] = 5
        self.assertNotIn("GQL-005", _ids(gql_mod.audit_content(json.dumps(cfg), "gw.json")))

    def test_gql_006_positive_unprotected_mutation_sdl(self) -> None:
        sdl = "type Mutation {\n  deleteUser(id: ID!): Boolean!\n}\n"
        self.assertIn("GQL-006", _ids(gql_mod.audit_content(sdl, "schema.graphql")))

    def test_gql_006_negative_protected_mutation_sdl(self) -> None:
        sdl = "type Mutation {\n  deleteUser(id: ID!): Boolean! @requiresScopes(scopes: [[\"admin:write\"]])\n}\n"
        self.assertNotIn("GQL-006", _ids(gql_mod.audit_content(sdl, "schema.graphql")))

    def test_gql_007_positive_idor_query_without_auth(self) -> None:
        sdl = "type Query {\n  invoice(id: ID!): Invoice\n}\n"
        self.assertIn("GQL-007", _ids(gql_mod.audit_content(sdl, "schema.graphql")))

    def test_gql_007_negative_idor_query_with_owner_guard(self) -> None:
        sdl = "type Query {\n  invoice(id: ID!): Invoice @auth(requires: OWNER)\n}\n"
        self.assertNotIn("GQL-007", _ids(gql_mod.audit_content(sdl, "schema.graphql")))

    def test_gql_008_positive_no_persisted_queries(self) -> None:
        cfg = self._hardened_gateway()
        cfg["persistedQueries"] = {"safelistOnly": False}
        self.assertIn("GQL-008", _ids(gql_mod.audit_content(json.dumps(cfg), "gw.json")))

    def test_gql_008_negative_persisted_queries_enforced(self) -> None:
        self.assertNotIn("GQL-008", _ids(gql_mod.audit_content(json.dumps(self._hardened_gateway()), "gw.json")))

    def test_gql_009_positive_get_mutations_no_csrf(self) -> None:
        cfg = self._hardened_gateway()
        cfg["allowGetMutations"] = True
        cfg["csrfPrevention"] = False
        self.assertIn("GQL-009", _ids(gql_mod.audit_content(json.dumps(cfg), "gw.json")))

    def test_gql_009_negative_csrf_enforced(self) -> None:
        self.assertNotIn("GQL-009", _ids(gql_mod.audit_content(json.dumps(self._hardened_gateway()), "gw.json")))

    def test_gql_010_positive_stacktraces_and_suggestions(self) -> None:
        cfg = self._hardened_gateway()
        cfg["includeStacktraceInErrorResponses"] = True
        cfg["fieldSuggestions"] = True
        self.assertIn("GQL-010", _ids(gql_mod.audit_content(json.dumps(cfg), "gw.json")))

    def test_gql_010_negative_masked_errors(self) -> None:
        self.assertNotIn("GQL-010", _ids(gql_mod.audit_content(json.dumps(self._hardened_gateway()), "gw.json")))

    def test_gql_011_positive_federation_cleartext_and_shareable(self) -> None:
        sdl = "type BillingSecret @shareable {\n  secretKey: String @override(from: \"legacy\")\n}\n"
        self.assertIn("GQL-011", _ids(gql_mod.audit_content(sdl, "fed.graphql")))

    def test_gql_011_negative_federation_mtls_and_guarded(self) -> None:
        self.assertNotIn("GQL-011", _ids(gql_mod.audit_content(json.dumps(self._hardened_gateway()), "gw.json")))

    def test_gql_012_positive_ws_cleartext_no_auth(self) -> None:
        cfg = self._hardened_gateway()
        cfg["subscriptions"] = {"endpoint": "ws://api.example.com/graphql", "connectionInitAuth": False}
        self.assertIn("GQL-012", _ids(gql_mod.audit_content(json.dumps(cfg), "gw.json")))

    def test_gql_012_negative_wss_with_auth(self) -> None:
        self.assertNotIn("GQL-012", _ids(gql_mod.audit_content(json.dumps(self._hardened_gateway()), "gw.json")))

    def test_gql_013_positive_unbounded_list_sdl(self) -> None:
        sdl = "type Query {\n  orders: [Order!]!\n}\n"
        self.assertIn("GQL-013", _ids(gql_mod.audit_content(sdl, "list.graphql")))

    def test_gql_013_negative_paginated_list_sdl(self) -> None:
        sdl = "type Query {\n  orders(first: Int = 20, after: String): [Order!]!\n}\n"
        self.assertNotIn("GQL-013", _ids(gql_mod.audit_content(sdl, "list.graphql")))

    def test_gql_014_positive_cyclic_schema_unguarded(self) -> None:
        sdl = "type User {\n  posts: [Post!]\n}\ntype Post {\n  author: User!\n}\n"
        self.assertIn("GQL-014", _ids(gql_mod.audit_content(sdl, "cycle.graphql")))

    def test_gql_014_negative_cyclic_schema_with_guard(self) -> None:
        sdl = "directive @maxDepth(limit: Int!) on OBJECT\ntype User @maxDepth(limit: 4) {\n  posts: [Post!]\n}\ntype Post {\n  author: User!\n}\n"
        self.assertNotIn("GQL-014", _ids(gql_mod.audit_content(sdl, "cycle.graphql")))

    def test_gql_015_positive_wildcard_cors(self) -> None:
        cfg = self._hardened_gateway()
        cfg["cors"] = {"origins": ["*"], "credentials": True}
        self.assertIn("GQL-015", _ids(gql_mod.audit_content(json.dumps(cfg), "gw.json")))

    def test_gql_015_negative_strict_cors(self) -> None:
        self.assertNotIn("GQL-015", _ids(gql_mod.audit_content(json.dumps(self._hardened_gateway()), "gw.json")))

    def test_gql_016_positive_excessive_directives_tokens(self) -> None:
        cfg = self._hardened_gateway()
        cfg["limits"]["maxDirectives"] = 500
        cfg["limits"]["maxTokens"] = 50000
        self.assertIn("GQL-016", _ids(gql_mod.audit_content(json.dumps(cfg), "gw.json")))

    def test_gql_016_negative_bounded_directives_tokens(self) -> None:
        self.assertNotIn("GQL-016", _ids(gql_mod.audit_content(json.dumps(self._hardened_gateway()), "gw.json")))

    def test_gql_017_positive_unrestricted_upload_scalar(self) -> None:
        sdl = "scalar Upload\nscalar JSON\n"
        self.assertIn("GQL-017", _ids(gql_mod.audit_content(sdl, "scalar.graphql")))

    def test_gql_017_negative_validated_scalar(self) -> None:
        sdl = "scalar JSON @specifiedBy(url: \"https://example.com/strict-json\")\n"
        self.assertNotIn("GQL-017", _ids(gql_mod.audit_content(sdl, "scalar.graphql")))

    def test_gql_018_positive_rate_limit_disabled(self) -> None:
        cfg = self._hardened_gateway()
        cfg["rateLimit"] = {"enabled": False}
        self.assertIn("GQL-018", _ids(gql_mod.audit_content(json.dumps(cfg), "gw.json")))

    def test_gql_018_negative_rate_limit_enabled(self) -> None:
        self.assertNotIn("GQL-018", _ids(gql_mod.audit_content(json.dumps(self._hardened_gateway()), "gw.json")))

    def test_gql_019_positive_playground_exposed(self) -> None:
        cfg = self._hardened_gateway()
        cfg["playground"] = True
        self.assertIn("GQL-019", _ids(gql_mod.audit_content(json.dumps(cfg), "gw.json")))

    def test_gql_019_negative_playground_disabled(self) -> None:
        self.assertNotIn("GQL-019", _ids(gql_mod.audit_content(json.dumps(self._hardened_gateway()), "gw.json")))

    def test_gql_020_positive_excessive_timeout(self) -> None:
        cfg = self._hardened_gateway()
        cfg["requestTimeoutMs"] = 120000
        self.assertIn("GQL-020", _ids(gql_mod.audit_content(json.dumps(cfg), "gw.json")))

    def test_gql_020_negative_bounded_timeout(self) -> None:
        self.assertNotIn("GQL-020", _ids(gql_mod.audit_content(json.dumps(self._hardened_gateway()), "gw.json")))


class TestMultiCloudIamAuditor(unittest.TestCase):
    """40 tests: positive + negative coverage for MCIAM-001 through MCIAM-020."""

    def test_mciam_001_positive_wildcard_admin(self) -> None:
        doc = json.dumps({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})
        self.assertIn("MCIAM-001", _ids(iam_mod.audit_content(doc, "aws.json")))

    def test_mciam_001_negative_scoped_policy(self) -> None:
        doc = json.dumps({"Statement": [{"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "arn:aws:s3:::prod-bucket/*"}]})
        self.assertNotIn("MCIAM-001", _ids(iam_mod.audit_content(doc, "aws.json")))

    def test_mciam_002_positive_unrestricted_passrole(self) -> None:
        doc = json.dumps({"Statement": [{"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"}]})
        self.assertIn("MCIAM-002", _ids(iam_mod.audit_content(doc, "passrole.json")))

    def test_mciam_002_negative_scoped_passrole(self) -> None:
        doc = json.dumps({
            "Statement": [{
                "Effect": "Allow",
                "Action": "iam:PassRole",
                "Resource": "arn:aws:iam::123456789012:role/ecs-task-role",
                "Condition": {"StringEquals": {"iam:PassedToService": "ecs-tasks.amazonaws.com"}},
            }]
        })
        self.assertNotIn("MCIAM-002", _ids(iam_mod.audit_content(doc, "passrole.json")))

    def test_mciam_003_positive_wildcard_principal_trust(self) -> None:
        doc = json.dumps({"Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}]})
        self.assertIn("MCIAM-003", _ids(iam_mod.audit_content(doc, "trust.json")))

    def test_mciam_003_negative_external_id_trust(self) -> None:
        doc = json.dumps({
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"AWS": "arn:aws:iam::999988887777:root"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"sts:ExternalId": "ext-94f2a1"}},
            }]
        })
        self.assertNotIn("MCIAM-003", _ids(iam_mod.audit_content(doc, "trust.json")))

    def test_mciam_004_positive_oidc_missing_sub_aud(self) -> None:
        doc = json.dumps({"Statement": [{"Effect": "Allow", "Principal": {"Federated": "arn:aws:iam::123:oidc-provider/token.actions.githubusercontent.com"}, "Action": "sts:AssumeRoleWithWebIdentity"}]})
        self.assertIn("MCIAM-004", _ids(iam_mod.audit_content(doc, "oidc.json")))

    def test_mciam_004_negative_oidc_pinned_sub_aud(self) -> None:
        doc = json.dumps({
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Federated": "arn:aws:iam::123:oidc-provider/token.actions.githubusercontent.com"},
                "Action": "sts:AssumeRoleWithWebIdentity",
                "Condition": {
                    "StringEquals": {
                        "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
                        "token.actions.githubusercontent.com:sub": "repo:acme/platform:ref:refs/heads/main",
                    }
                },
            }]
        })
        self.assertNotIn("MCIAM-004", _ids(iam_mod.audit_content(doc, "oidc.json")))

    def test_mciam_005_positive_static_sa_json_key_tf(self) -> None:
        tf = 'resource "google_service_account_key" "legacy" {\n  service_account_id = google_service_account.app.name\n}\n'
        self.assertIn("MCIAM-005", _ids(iam_mod.audit_content(tf, "gcp.tf")))

    def test_mciam_005_negative_no_static_keys(self) -> None:
        doc = json.dumps({"static_access_keys_enabled": False, "service_account_json_keys": False})
        self.assertNotIn("MCIAM-005", _ids(iam_mod.audit_content(doc, "iam.json")))

    def test_mciam_006_positive_admin_without_mfa(self) -> None:
        doc = json.dumps({"role_type": "human_admin", "require_mfa": False})
        self.assertIn("MCIAM-006", _ids(iam_mod.audit_content(doc, "admin.json")))

    def test_mciam_006_negative_admin_with_mfa(self) -> None:
        doc = json.dumps({"role_type": "human_admin", "require_mfa": True})
        self.assertNotIn("MCIAM-006", _ids(iam_mod.audit_content(doc, "admin.json")))

    def test_mciam_007_positive_missing_permissions_boundary(self) -> None:
        tf = 'resource "aws_iam_role" "dev_role" {\n  name = "dev-role"\n}\n'
        self.assertIn("MCIAM-007", _ids(iam_mod.audit_content(tf, "role.tf")))

    def test_mciam_007_negative_with_permissions_boundary(self) -> None:
        tf = 'resource "aws_iam_role" "dev_role" {\n  name = "dev-role"\n  permissions_boundary = "arn:aws:iam::123:policy/DevBoundary"\n}\n'
        self.assertNotIn("MCIAM-007", _ids(iam_mod.audit_content(tf, "role.tf")))

    def test_mciam_008_positive_scp_disabled(self) -> None:
        doc = json.dumps({"scp_enabled": False})
        self.assertIn("MCIAM-008", _ids(iam_mod.audit_content(doc, "org.json")))

    def test_mciam_008_negative_scp_enabled(self) -> None:
        doc = json.dumps({"scp_enabled": True, "org_guardrails_enabled": True})
        self.assertNotIn("MCIAM-008", _ids(iam_mod.audit_content(doc, "org.json")))

    def test_mciam_009_positive_escalation_create_policy_version(self) -> None:
        doc = json.dumps({"Statement": [{"Effect": "Allow", "Action": ["iam:CreatePolicyVersion", "iam:UpdateAssumeRolePolicy"], "Resource": "*"}]})
        self.assertIn("MCIAM-009", _ids(iam_mod.audit_content(doc, "esc.json")))

    def test_mciam_009_negative_readonly_iam(self) -> None:
        doc = json.dumps({"Statement": [{"Effect": "Allow", "Action": ["iam:GetRole"], "Resource": "arn:aws:iam::123:role/app"}]})
        self.assertNotIn("MCIAM-009", _ids(iam_mod.audit_content(doc, "esc.json")))

    def test_mciam_010_positive_long_session_duration(self) -> None:
        doc = json.dumps({"MaxSessionDuration": 43200})
        self.assertIn("MCIAM-010", _ids(iam_mod.audit_content(doc, "sess.json")))

    def test_mciam_010_negative_short_session_duration(self) -> None:
        doc = json.dumps({"MaxSessionDuration": 3600})
        self.assertNotIn("MCIAM-010", _ids(iam_mod.audit_content(doc, "sess.json")))

    def test_mciam_011_positive_gcp_all_users(self) -> None:
        doc = json.dumps({"bindings": [{"role": "roles/storage.objectViewer", "members": ["allUsers"]}]})
        self.assertIn("MCIAM-011", _ids(iam_mod.audit_content(doc, "gcp.json")))

    def test_mciam_011_negative_gcp_scoped_sa(self) -> None:
        doc = json.dumps({"bindings": [{"role": "roles/storage.objectViewer", "members": ["serviceAccount:app@proj.iam.gserviceaccount.com"]}]})
        self.assertNotIn("MCIAM-011", _ids(iam_mod.audit_content(doc, "gcp.json")))

    def test_mciam_012_positive_gcp_default_compute_sa_editor(self) -> None:
        doc = json.dumps({"bindings": [{"role": "roles/editor", "members": ["serviceAccount:123456-compute@developer.gserviceaccount.com"]}]})
        self.assertIn("MCIAM-012", _ids(iam_mod.audit_content(doc, "gcp.json")))

    def test_mciam_012_negative_gcp_custom_sa(self) -> None:
        doc = json.dumps({"bindings": [{"role": "roles/logging.logWriter", "members": ["serviceAccount:worker@myproj.iam.gserviceaccount.com"]}]})
        self.assertNotIn("MCIAM-012", _ids(iam_mod.audit_content(doc, "gcp.json")))

    def test_mciam_013_positive_azure_permanent_owner(self) -> None:
        doc = json.dumps({"role_assignments": [{"role": "Owner", "scope": "/subscriptions/0000-1111", "pim_jit_eligible": False}]})
        self.assertIn("MCIAM-013", _ids(iam_mod.audit_content(doc, "azure.json")))

    def test_mciam_013_negative_azure_pim_jit_eligible(self) -> None:
        doc = json.dumps({"role_assignments": [{"role": "Contributor", "scope": "/subscriptions/0000-1111/resourceGroups/app", "pim_jit_eligible": True}]})
        self.assertNotIn("MCIAM-013", _ids(iam_mod.audit_content(doc, "azure.json")))

    def test_mciam_014_positive_azure_graph_directory_write(self) -> None:
        doc = json.dumps({"graph_api_permissions": ["RoleManagement.ReadWrite.Directory"]})
        self.assertIn("MCIAM-014", _ids(iam_mod.audit_content(doc, "entra.json")))

    def test_mciam_014_negative_azure_graph_minimal_read(self) -> None:
        doc = json.dumps({"graph_api_permissions": ["User.Read"]})
        self.assertNotIn("MCIAM-014", _ids(iam_mod.audit_content(doc, "entra.json")))

    def test_mciam_015_positive_wildcard_kms_decrypt(self) -> None:
        doc = json.dumps({"Statement": [{"Effect": "Allow", "Action": "kms:Decrypt", "Resource": "*"}]})
        self.assertIn("MCIAM-015", _ids(iam_mod.audit_content(doc, "kms.json")))

    def test_mciam_015_negative_scoped_kms_decrypt(self) -> None:
        doc = json.dumps({
            "Statement": [{
                "Effect": "Allow",
                "Action": "kms:Decrypt",
                "Resource": "arn:aws:kms:us-east-1:123:key/abc",
                "Condition": {"StringEquals": {"kms:ViaService": "s3.us-east-1.amazonaws.com"}},
            }]
        })
        self.assertNotIn("MCIAM-015", _ids(iam_mod.audit_content(doc, "kms.json")))

    def test_mciam_016_positive_cloudtrail_stoplogging(self) -> None:
        doc = json.dumps({"Statement": [{"Effect": "Allow", "Action": "cloudtrail:StopLogging", "Resource": "*"}]})
        self.assertIn("MCIAM-016", _ids(iam_mod.audit_content(doc, "trail.json")))

    def test_mciam_016_negative_cloudtrail_readonly(self) -> None:
        doc = json.dumps({"Statement": [{"Effect": "Allow", "Action": "cloudtrail:LookupEvents", "Resource": "*"}]})
        self.assertNotIn("MCIAM-016", _ids(iam_mod.audit_content(doc, "trail.json")))

    def test_mciam_017_positive_missing_network_perimeter(self) -> None:
        doc = json.dumps({"vpc_sc_enabled": False})
        self.assertIn("MCIAM-017", _ids(iam_mod.audit_content(doc, "net.json")))

    def test_mciam_017_negative_source_vpce_enforced(self) -> None:
        doc = json.dumps({
            "is_privileged_policy": True,
            "vpc_sc_enabled": True,
            "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::vault/*", "Condition": {"StringEquals": {"aws:SourceVpce": "vpce-12345"}}}],
        })
        self.assertNotIn("MCIAM-017", _ids(iam_mod.audit_content(doc, "net.json")))

    def test_mciam_018_positive_root_access_keys(self) -> None:
        doc = json.dumps({"root_access_keys_present": True, "root_hardware_mfa": False})
        self.assertIn("MCIAM-018", _ids(iam_mod.audit_content(doc, "root.json")))

    def test_mciam_018_negative_root_hardened(self) -> None:
        doc = json.dumps({"root_access_keys_present": False, "root_hardware_mfa": True})
        self.assertNotIn("MCIAM-018", _ids(iam_mod.audit_content(doc, "root.json")))

    def test_mciam_019_positive_dormant_creds_and_no_analyzer(self) -> None:
        doc = json.dumps({"unused_credential_days": 145, "access_analyzer_enabled": False})
        self.assertIn("MCIAM-019", _ids(iam_mod.audit_content(doc, "hygiene.json")))

    def test_mciam_019_negative_active_rotated_analyzer(self) -> None:
        doc = json.dumps({"unused_credential_days": 14, "access_analyzer_enabled": True})
        self.assertNotIn("MCIAM-019", _ids(iam_mod.audit_content(doc, "hygiene.json")))

    def test_mciam_020_positive_http_cross_cloud_issuer(self) -> None:
        doc = json.dumps({"cross_cloud_federation": {"issuer_url": "http://oidc.internal", "allowed_audiences": []}})
        self.assertIn("MCIAM-020", _ids(iam_mod.audit_content(doc, "bridge.json")))

    def test_mciam_020_negative_https_pinned_cross_cloud_bridge(self) -> None:
        doc = json.dumps({"cross_cloud_federation": {"issuer_url": "https://sts.windows.net/tenant-1/", "allowed_audiences": ["api://aws-prod"], "tenant_id": "tenant-1"}})
        self.assertNotIn("MCIAM-020", _ids(iam_mod.audit_content(doc, "bridge.json")))


class TestCrossLayerCorrelationAndSarifCli(unittest.TestCase):
    """22 tests: EGIAM-X01..X05 positive/negative + SARIF 2.1.0 + SHA-256 + CLI exit codes + edge cases."""

    @staticmethod
    def _uf(rule_id: str, pillar: str, sev: str = "HIGH") -> gate_cli.UnifiedFinding:
        return gate_cli.UnifiedFinding(
            rule_id=rule_id,
            pillar=pillar,
            tool_id="tool_test",
            sku_id="LS-TEST",
            severity=sev,
            title=f"Test {rule_id}",
            message=f"Triggered {rule_id}",
            file_path="repo/config.yaml",
            line=12,
            cwe="CWE-269",
            remediation="Fix it.",
            evidence="ev",
        )

    def test_x01_positive_container_escape_to_cloud_admin(self) -> None:
        chains = _ids(gate_cli.correlate_findings([self._uf("EBPF-001", "eBPF"), self._uf("MCIAM-002", "IAM")]))
        self.assertIn("EGIAM-X01", chains)

    def test_x01_negative_only_single_pillar(self) -> None:
        chains = _ids(gate_cli.correlate_findings([self._uf("EBPF-001", "eBPF")]))
        self.assertNotIn("EGIAM-X01", chains)

    def test_x02_positive_graphql_idor_plus_blind_ebpf(self) -> None:
        chains = _ids(gate_cli.correlate_findings([self._uf("GQL-007", "GraphQL"), self._uf("EBPF-013", "eBPF")]))
        self.assertIn("EGIAM-X02", chains)

    def test_x02_negative_no_ebpf_blindness(self) -> None:
        chains = _ids(gate_cli.correlate_findings([self._uf("GQL-007", "GraphQL")]))
        self.assertNotIn("EGIAM-X02", chains)

    def test_x03_positive_graphql_exfil_plus_wildcard_kms(self) -> None:
        chains = _ids(gate_cli.correlate_findings([self._uf("GQL-001", "GraphQL"), self._uf("MCIAM-015", "IAM")]))
        self.assertIn("EGIAM-X03", chains)

    def test_x03_negative_only_iam(self) -> None:
        chains = _ids(gate_cli.correlate_findings([self._uf("MCIAM-015", "IAM")]))
        self.assertNotIn("EGIAM-X03", chains)

    def test_x04_positive_graphql_dos_plus_ebpf_perf_blind(self) -> None:
        chains = _ids(gate_cli.correlate_findings([self._uf("GQL-002", "GraphQL"), self._uf("EBPF-011", "eBPF")]))
        self.assertIn("EGIAM-X04", chains)

    def test_x04_negative_only_graphql_dos(self) -> None:
        chains = _ids(gate_cli.correlate_findings([self._uf("GQL-002", "GraphQL")]))
        self.assertNotIn("EGIAM-X04", chains)

    def test_x05_positive_oidc_drift_plus_unsigned_ebpf(self) -> None:
        chains = _ids(gate_cli.correlate_findings([self._uf("MCIAM-004", "IAM"), self._uf("EBPF-017", "eBPF")]))
        self.assertIn("EGIAM-X05", chains)

    def test_x05_negative_only_ebpf_unsigned(self) -> None:
        chains = _ids(gate_cli.correlate_findings([self._uf("EBPF-017", "eBPF")]))
        self.assertNotIn("EGIAM-X05", chains)

    def test_rule_catalog_has_exactly_65_rules(self) -> None:
        cat = gate_cli._all_rule_catalog()
        self.assertEqual(len(cat), 65)
        self.assertEqual(len([k for k in cat if k.startswith("EBPF-")]), 20)
        self.assertEqual(len([k for k in cat if k.startswith("GQL-")]), 20)
        self.assertEqual(len([k for k in cat if k.startswith("MCIAM-")]), 20)
        self.assertEqual(len([k for k in cat if k.startswith("EGIAM-X")]), 5)

    def test_sarif_210_schema_structure_and_fingerprints(self) -> None:
        findings = [self._uf("EBPF-001", "eBPF", "CRITICAL"), self._uf("GQL-001", "GraphQL", "CRITICAL")]
        sarif = gate_cli.build_sarif(findings)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["$schema"], "https://json.schemastore.org/sarif-2.1.0.json")
        run = sarif["runs"][0]
        self.assertEqual(len(run["tool"]["driver"]["rules"]), 65)
        self.assertEqual(len(run["results"]), 2)
        res = run["results"][0]
        self.assertIn("primaryLocationLineHash", res["partialFingerprints"])
        self.assertEqual(len(res["partialFingerprints"]["primaryLocationLineHash"]), 32)
        self.assertEqual(res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "repo/config.yaml")

    def test_sarif_uri_normalization_strips_leading_slash_and_backslashes(self) -> None:
        self.assertEqual(gate_cli._to_sarif_uri("/abs/path\\file.yaml"), "abs/path/file.yaml")

    def test_deterministic_sha256_report_digest(self) -> None:
        findings = [self._uf("MCIAM-001", "IAM", "CRITICAL")]
        r1 = gate_cli.build_json_report(findings, {"ebpf": None, "graphql": None, "iam": "a.json"}, "HIGH")
        r2 = gate_cli.build_json_report(findings, {"ebpf": None, "graphql": None, "iam": "a.json"}, "HIGH")
        self.assertEqual(r1["sha256"], r2["sha256"])
        self.assertEqual(len(r1["sha256"]), 64)

    def test_cli_exit_code_2_when_no_targets_provided(self) -> None:
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            rc = gate_cli.main([])
        self.assertEqual(rc, 2)

    def test_cli_exit_code_2_when_target_missing(self) -> None:
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            rc = gate_cli.main(["--ebpf", "/nonexistent/path/to/ebpf.yaml"])
        self.assertEqual(rc, 2)

    def test_cli_exit_code_0_for_clean_hardened_bundle(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            ebpf_f = p / "ebpf.json"
            gql_f = p / "graphql.json"
            iam_f = p / "iam.json"
            sarif_f = p / "out.sarif"
            json_f = p / "out.json"
            ebpf_f.write_text(json.dumps({"bpfLsmEnabled": True, "enableBTF": True, "verifySignature": True}), encoding="utf-8")
            gql_f.write_text(json.dumps(TestGraphQLApiAuditor._hardened_gateway()), encoding="utf-8")
            iam_f.write_text(json.dumps({"scp_enabled": True, "MaxSessionDuration": 1800, "access_analyzer_enabled": True}), encoding="utf-8")

            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                rc = gate_cli.main(["--ebpf", str(ebpf_f), "--graphql", str(gql_f), "--iam", str(iam_f), "--json-out", str(json_f), "--sarif-out", str(sarif_f)])
            self.assertEqual(rc, 0)
            self.assertTrue(sarif_f.exists())
            self.assertTrue(json_f.exists())
            sarif_parsed = json.loads(sarif_f.read_text(encoding="utf-8"))
            self.assertEqual(len(sarif_parsed["runs"][0]["results"]), 0)

    def test_cli_exit_code_1_and_all_five_chains_triggered(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            ebpf_f = p / "ebpf.json"
            gql_f = p / "graphql.json"
            iam_f = p / "iam.json"
            sarif_f = p / "fail.sarif"
            ebpf_f.write_text(json.dumps({
                "privileged": True,
                "bpfLsmEnabled": False,
                "bpf_maps": {"event_map_type": "BPF_MAP_TYPE_PERF_EVENT_ARRAY"},
                "verifySignature": False,
            }), encoding="utf-8")
            gql_f.write_text(json.dumps({
                "environment": "production",
                "introspection": True,
                "limits": {"maxDepth": 99},
            }), encoding="utf-8")
            iam_f.write_text(json.dumps({
                "Statement": [
                    {"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"},
                    {"Effect": "Allow", "Action": "kms:Decrypt", "Resource": "*"},
                    {"Effect": "Allow", "Action": "sts:AssumeRoleWithWebIdentity", "Principal": {"Federated": "arn:aws:iam::1:oidc-provider/gh"}},
                ]
            }), encoding="utf-8")

            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                rc = gate_cli.main(["--ebpf", str(ebpf_f), "--graphql", str(gql_f), "--iam", str(iam_f), "--format", "json", "--sarif-out", str(sarif_f)])
            self.assertEqual(rc, 1)
            rep = json.loads(stdout.getvalue())
            chains = set(rep["summary"]["cross_layer_chains"])
            self.assertEqual(chains, {"EGIAM-X01", "EGIAM-X02", "EGIAM-X03", "EGIAM-X04", "EGIAM-X05"})

    def test_multidoc_yaml_line_numbers_accurate(self) -> None:
        yaml = "kind: ConfigMap\nmetadata:\n  name: ok\n---\nkind: Pod\nspec:\n  containers:\n    - name: bad\n      securityContext:\n        privileged: true\n"
        findings = ebpf_mod.audit_content(yaml, "multi.yaml")
        priv = [f for f in findings if f.rule_id == "EBPF-001"]
        self.assertEqual(len(priv), 1)
        self.assertEqual(priv[0].line, 10)

    def test_empty_and_whitespace_inputs_return_zero_findings(self) -> None:
        self.assertEqual(ebpf_mod.audit_content("   \n\t\n", "empty.yaml"), [])
        self.assertEqual(gql_mod.audit_content("   \n", "empty.graphql"), [])
        self.assertEqual(iam_mod.audit_content("", "empty.json"), [])

    def test_malformed_json_gracefully_falls_back_without_crash(self) -> None:
        bad = "{not valid json: privileged: true"
        res = ebpf_mod.audit_content(bad, "broken.json")
        self.assertIsInstance(res, list)

    def test_individual_auditor_cli_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            f1 = p / "bad.tf"
            f1.write_text('resource "google_service_account_key" "k" {}\n', encoding="utf-8")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc_fail = iam_mod.main([str(f1), "--fail-on", "HIGH"])
                rc_pass = iam_mod.main([str(f1), "--fail-on", "NONE"])
            self.assertEqual(rc_fail, 1)
            self.assertEqual(rc_pass, 0)


if __name__ == "__main__":
    unittest.main()
