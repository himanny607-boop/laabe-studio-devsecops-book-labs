#!/usr/bin/env python3
"""
test_helm_envoy_edge_suite.py - 108-Test Zero-Dependency Verification Suite
Part of Book145: Helm, Envoy & Cloud-Native Edge Security Playbook

Verifies all 60 deterministic rules (HELM-001..020, ENVOY-001..020,
EDGE-001..015, EDGECROSS-001..005), hardened zero-false-positive baselines,
OASIS SARIF 2.1.0 schema compliance, CLI flags, exit codes, and parsers.
Run with:
  PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_helm_envoy_edge_suite.py
"""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

import cloudnative_edge_gate_cli as gate_cli
import envoy_edge_auditor as envoy_aud
import helm_chart_auditor as helm_aud
import k8s_gateway_mtls_auditor as edge_aud


HARDENED_DEPLOYMENT_YAML = """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: payment-edge
  namespace: payments
spec:
  replicas: 3
  template:
    spec:
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: app
          image: ghcr.io/acme/payment-edge@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
          securityContext:
            privileged: false
            allowPrivilegeEscalation: false
            runAsNonRoot: true
            runAsUser: 10001
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
          resources:
            requests:
              cpu: "100m"
              memory: "128Mi"
            limits:
              cpu: "500m"
              memory: "512Mi"
          livenessProbe:
            httpGet:
              path: /healthz
              port: 8443
          readinessProbe:
            httpGet:
              path: /readyz
              port: 8443
"""

HARDENED_CHART_YAML = """
apiVersion: v2
name: payment-edge
version: 2.1.0
appVersion: "2.1.0"
kubeVersion: ">=1.29.0-0"
maintainers:
  - name: Edge Security Team
    email: sec@acme.example
dependencies:
  - name: common-lib
    version: "1.4.2"
    repository: "https://charts.acme.example"
  - name: envoy-base
    version: "3.0.1"
    repository: "oci://ghcr.io/acme/charts"
"""

HARDENED_VALUES_YAML = """
image:
  repository: ghcr.io/acme/payment-edge
  digest: sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
networkPolicy:
  enabled: true
serviceAccount:
  automountServiceAccountToken: false
securityContext:
  privileged: false
  allowPrivilegeEscalation: false
  runAsNonRoot: true
  runAsUser: 10001
  readOnlyRootFilesystem: true
auth:
  password: ""
  apiKey: "vault:secret/data/edge#api_key"
"""

HARDENED_ENVOY_YAML = """
admin:
  address:
    socket_address:
      address: 127.0.0.1
      port_value: 9901
static_resources:
  listeners:
    - name: https_ingress
      address:
        socket_address:
          address: 0.0.0.0
          port_value: 8443
      filter_chains:
        - transport_socket:
            name: envoy.transport_sockets.tls
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
              require_client_certificate: true
              common_tls_context:
                tls_params:
                  tls_minimum_protocol_version: TLSv1_3
                  cipher_suites:
                    - ECDHE-ECDSA-AES256-GCM-SHA384
                    - ECDHE-RSA-CHACHA20-POLY1305
                validation_context:
                  trusted_ca:
                    filename: /etc/envoy/certs/ca.crt
          filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                stat_prefix: ingress_https
                use_remote_address: true
                xff_num_trusted_hops: 1
                normalize_path: true
                merge_slashes: true
                path_with_escaped_slashes_action: UNESCAPE_AND_REDIRECT
                stream_idle_timeout: 30s
                request_headers_timeout: 10s
                max_request_headers_kb: 32
                server_header_transformation: PASS_THROUGH
                server_name: ""
                http2_protocol_options:
                  max_concurrent_streams: 100
                access_log:
                  - name: envoy.access_loggers.stdout
                    typed_config:
                      log_format:
                        json_format:
                          method: "%REQ(:METHOD)%"
                          path: "%REQ(X-ENVOY-ORIGINAL-PATH?:PATH)%"
                          code: "%RESPONSE_CODE%"
                route_config:
                  name: edge_routes
                  virtual_hosts:
                    - name: payments
                      domains: ["api.acme.example"]
                      cors:
                        allow_origin_string_match:
                          - exact: "https://app.acme.example"
                        allow_credentials: true
                      routes:
                        - match:
                            prefix: "/v1/"
                          route:
                            cluster: payments_cluster
                http_filters:
                  - name: envoy.filters.http.local_ratelimit
                    typed_config:
                      stat_prefix: http_local_rate_limiter
                  - name: envoy.filters.http.jwt_authn
                    typed_config:
                      providers:
                        idp:
                          issuer: https://auth.acme.example/
                          audiences: ["payments-api"]
                  - name: envoy.filters.http.ext_authz
                    typed_config:
                      failure_mode_allow: false
                  - name: envoy.filters.http.rbac
                    typed_config:
                      rules:
                        action: ALLOW
                        policies:
                          payments_readers:
                            permissions:
                              - header:
                                  name: ":method"
                                  exact_match: "GET"
                            principals:
                              - authenticated:
                                  principal_name:
                                    exact: "spiffe://acme.example/ns/payments/sa/gateway"
                  - name: envoy.filters.http.router
                    typed_config: {}
  clusters:
    - name: payments_cluster
      type: STRICT_DNS
      transport_socket:
        name: envoy.transport_sockets.tls
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext
          common_tls_context:
            tls_params:
              tls_minimum_protocol_version: TLSv1_2
              cipher_suites:
                - ECDHE-ECDSA-AES128-GCM-SHA256
            validation_context:
              trusted_ca:
                filename: /etc/envoy/certs/upstream-ca.crt
      circuit_breakers:
        thresholds:
          - max_connections: 200
            max_pending_requests: 100
            max_requests: 500
      outlier_detection:
        consecutive_5xx: 5
"""


def _rule_ids(findings: list) -> set[str]:
    return {f.rule_id for f in findings}


class TestHelmChartAuditor(unittest.TestCase):
    """30 tests covering HELM-001 through HELM-020 and hardened baselines."""

    def test_01_hardened_deployment_zero_findings(self) -> None:
        self.assertEqual(helm_aud.audit_helm_text(HARDENED_DEPLOYMENT_YAML, "templates/deploy.yaml"), [])

    def test_02_hardened_chart_yaml_zero_findings(self) -> None:
        self.assertEqual(helm_aud.audit_helm_text(HARDENED_CHART_YAML, "Chart.yaml"), [])

    def test_03_hardened_values_yaml_zero_findings(self) -> None:
        self.assertEqual(helm_aud.audit_helm_text(HARDENED_VALUES_YAML, "values.yaml"), [])

    def test_04_helm_001_privileged_container(self) -> None:
        yaml_txt = HARDENED_DEPLOYMENT_YAML.replace("privileged: false", "privileged: true")
        self.assertIn("HELM-001", _rule_ids(helm_aud.audit_helm_text(yaml_txt, "deploy.yaml")))

    def test_05_helm_001_privileged_values_yaml(self) -> None:
        yaml_txt = "securityContext:\n  privileged: true\n"
        self.assertIn("HELM-001", _rule_ids(helm_aud.audit_helm_text(yaml_txt, "values.yaml")))

    def test_06_helm_002_allow_privilege_escalation(self) -> None:
        yaml_txt = HARDENED_DEPLOYMENT_YAML.replace("allowPrivilegeEscalation: false", "allowPrivilegeEscalation: true")
        self.assertIn("HELM-002", _rule_ids(helm_aud.audit_helm_text(yaml_txt, "deploy.yaml")))

    def test_07_helm_003_run_as_root_uid(self) -> None:
        yaml_txt = HARDENED_DEPLOYMENT_YAML.replace("runAsUser: 10001", "runAsUser: 0")
        self.assertIn("HELM-003", _rule_ids(helm_aud.audit_helm_text(yaml_txt, "deploy.yaml")))

    def test_08_helm_003_missing_run_as_non_root(self) -> None:
        yaml_txt = HARDENED_DEPLOYMENT_YAML.replace("runAsNonRoot: true", "runAsNonRoot: false")
        self.assertIn("HELM-003", _rule_ids(helm_aud.audit_helm_text(yaml_txt, "deploy.yaml")))

    def test_09_helm_004_writable_root_fs(self) -> None:
        yaml_txt = HARDENED_DEPLOYMENT_YAML.replace("readOnlyRootFilesystem: true", "readOnlyRootFilesystem: false")
        self.assertIn("HELM-004", _rule_ids(helm_aud.audit_helm_text(yaml_txt, "deploy.yaml")))

    def test_10_helm_005_missing_seccomp(self) -> None:
        yaml_txt = HARDENED_DEPLOYMENT_YAML.replace("type: RuntimeDefault", "type: Unconfined")
        self.assertIn("HELM-005", _rule_ids(helm_aud.audit_helm_text(yaml_txt, "deploy.yaml")))

    def test_11_helm_006_host_network(self) -> None:
        yaml_txt = HARDENED_DEPLOYMENT_YAML.replace(
            "automountServiceAccountToken: false",
            "automountServiceAccountToken: false\n      hostNetwork: true",
        )
        self.assertIn("HELM-006", _rule_ids(helm_aud.audit_helm_text(yaml_txt, "deploy.yaml")))

    def test_12_helm_006_host_pid_and_ipc(self) -> None:
        yaml_txt = HARDENED_DEPLOYMENT_YAML.replace(
            "automountServiceAccountToken: false",
            "automountServiceAccountToken: false\n      hostPID: true\n      hostIPC: true",
        )
        findings = [f for f in helm_aud.audit_helm_text(yaml_txt, "deploy.yaml") if f.rule_id == "HELM-006"]
        self.assertEqual(len(findings), 2)

    def test_13_helm_007_dangerous_capability_added(self) -> None:
        yaml_txt = HARDENED_DEPLOYMENT_YAML.replace(
            'drop: ["ALL"]',
            'drop: ["ALL"]\n              add: ["SYS_ADMIN"]',
        )
        self.assertIn("HELM-007", _rule_ids(helm_aud.audit_helm_text(yaml_txt, "deploy.yaml")))

    def test_14_helm_007_missing_drop_all(self) -> None:
        yaml_txt = HARDENED_DEPLOYMENT_YAML.replace('drop: ["ALL"]', 'drop: ["NET_RAW"]')
        self.assertIn("HELM-007", _rule_ids(helm_aud.audit_helm_text(yaml_txt, "deploy.yaml")))

    def test_15_helm_008_latest_image_tag(self) -> None:
        yaml_txt = HARDENED_DEPLOYMENT_YAML.replace(
            "ghcr.io/acme/payment-edge@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "ghcr.io/acme/payment-edge:latest",
        )
        self.assertIn("HELM-008", _rule_ids(helm_aud.audit_helm_text(yaml_txt, "deploy.yaml")))

    def test_16_helm_008_values_unpinned_image(self) -> None:
        yaml_txt = "image:\n  repository: nginx\n  tag: latest\n"
        self.assertIn("HELM-008", _rule_ids(helm_aud.audit_helm_text(yaml_txt, "values.yaml")))

    def test_17_helm_009_plaintext_secret_in_values(self) -> None:
        yaml_txt = "database:\n  password: SuperHardcodedPassword123!\n"
        self.assertIn("HELM-009", _rule_ids(helm_aud.audit_helm_text(yaml_txt, "values.yaml")))

    def test_18_helm_009_weak_template_default_secret(self) -> None:
        tpl_txt = 'apiVersion: v1\nkind: Secret\nstringData:\n  db_password: {{ .Values.db.password | default "admin123" }}\n'
        self.assertIn("HELM-009", _rule_ids(helm_aud.audit_helm_text(tpl_txt, "templates/secret.yaml")))

    def test_19_helm_009_plaintext_env_secret(self) -> None:
        yaml_txt = HARDENED_DEPLOYMENT_YAML.replace(
            "resources:",
            "env:\n            - name: JWT_SECRET\n              value: hardcoded-jwt-secret\n          resources:",
        )
        self.assertIn("HELM-009", _rule_ids(helm_aud.audit_helm_text(yaml_txt, "deploy.yaml")))

    def test_20_helm_010_automount_token_enabled(self) -> None:
        yaml_txt = HARDENED_DEPLOYMENT_YAML.replace("automountServiceAccountToken: false", "automountServiceAccountToken: true")
        self.assertIn("HELM-010", _rule_ids(helm_aud.audit_helm_text(yaml_txt, "deploy.yaml")))

    def test_21_helm_011_network_policy_disabled_in_values(self) -> None:
        yaml_txt = "networkPolicy:\n  enabled: false\n"
        self.assertIn("HELM-011", _rule_ids(helm_aud.audit_helm_text(yaml_txt, "values.yaml")))

    def test_22_helm_011_missing_network_policy_in_chart_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp) / "templates"
            tdir.mkdir()
            (Path(tmp) / "Chart.yaml").write_text(HARDENED_CHART_YAML, encoding="utf-8")
            (tdir / "deploy.yaml").write_text(HARDENED_DEPLOYMENT_YAML, encoding="utf-8")
            ids = _rule_ids(helm_aud.audit_helm_chart(tmp))
            self.assertIn("HELM-011", ids)
            self.assertIn("HELM-019", ids)

    def test_23_helm_012_missing_resource_limits(self) -> None:
        yaml_txt = HARDENED_DEPLOYMENT_YAML.replace('memory: "512Mi"', "")
        self.assertIn("HELM-012", _rule_ids(helm_aud.audit_helm_text(yaml_txt, "deploy.yaml")))

    def test_24_helm_013_dangerous_host_path(self) -> None:
        yaml_txt = HARDENED_DEPLOYMENT_YAML + """
      volumes:
        - name: dockersock
          hostPath:
            path: /var/run/docker.sock
"""
        self.assertIn("HELM-013", _rule_ids(helm_aud.audit_helm_text(yaml_txt, "deploy.yaml")))

    def test_25_helm_014_unpinned_chart_dependency(self) -> None:
        yaml_txt = HARDENED_CHART_YAML.replace('version: "1.4.2"', 'version: "^1.4.0"')
        self.assertIn("HELM-014", _rule_ids(helm_aud.audit_helm_text(yaml_txt, "Chart.yaml")))

    def test_26_helm_015_insecure_http_chart_repo(self) -> None:
        yaml_txt = HARDENED_CHART_YAML.replace("https://charts.acme.example", "http://charts.acme.example")
        self.assertIn("HELM-015", _rule_ids(helm_aud.audit_helm_text(yaml_txt, "Chart.yaml")))

    def test_27_helm_016_tpl_injection_risk(self) -> None:
        tpl = "apiVersion: v1\nkind: ConfigMap\ndata:\n  cfg: {{ tpl .Values.userConfig . | quote }}\n"
        self.assertIn("HELM-016", _rule_ids(helm_aud.audit_helm_text(tpl, "templates/cm.yaml")))

    def test_28_helm_017_cluster_admin_and_wildcard_rbac(self) -> None:
        rbac = """
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: bad-crb
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: cluster-admin
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: wildcard-role
rules:
  - apiGroups: [""]
    resources: ["*"]
    verbs: ["get"]
"""
        findings = [f for f in helm_aud.audit_helm_text(rbac, "rbac.yaml") if f.rule_id == "HELM-017"]
        self.assertEqual(len(findings), 2)

    def test_29_helm_018_deprecated_api_version(self) -> None:
        old_api = "apiVersion: extensions/v1beta1\nkind: Ingress\nmetadata:\n  name: legacy\n"
        self.assertIn("HELM-018", _rule_ids(helm_aud.audit_helm_text(old_api, "ingress.yaml")))

    def test_30_helm_019_and_020_probes_and_chart_metadata(self) -> None:
        no_probes = HARDENED_DEPLOYMENT_YAML.replace("readinessProbe:", "startupProbe:")
        self.assertIn("HELM-019", _rule_ids(helm_aud.audit_helm_text(no_probes, "deploy.yaml")))
        minimal_chart = "apiVersion: v2\nname: bare\nversion: 1.0.0\n"
        self.assertIn("HELM-020", _rule_ids(helm_aud.audit_helm_text(minimal_chart, "Chart.yaml")))


class TestEnvoyEdgeAuditor(unittest.TestCase):
    """30 tests covering ENVOY-001 through ENVOY-020, JSON/YAML parsing, and hardened baselines."""

    def test_31_hardened_envoy_zero_findings(self) -> None:
        self.assertEqual(envoy_aud.audit_envoy_text(HARDENED_ENVOY_YAML, "envoy.yaml"), [])

    def test_32_envoy_001_plaintext_http_listener(self) -> None:
        cfg = """
static_resources:
  listeners:
    - name: plain_http
      address:
        socket_address:
          address: 0.0.0.0
          port_value: 8080
      filter_chains:
        - filters: []
"""
        self.assertIn("ENVOY-001", _rule_ids(envoy_aud.audit_envoy_text(cfg, "envoy.yaml")))

    def test_33_envoy_001_loopback_listener_not_flagged(self) -> None:
        cfg = """
static_resources:
  listeners:
    - name: local_metrics
      address:
        socket_address:
          address: 127.0.0.1
          port_value: 8080
      filter_chains:
        - filters: []
"""
        self.assertNotIn("ENVOY-001", _rule_ids(envoy_aud.audit_envoy_text(cfg, "envoy.yaml")))

    def test_34_envoy_002_weak_tls_v1_0(self) -> None:
        cfg = HARDENED_ENVOY_YAML.replace("TLSv1_3", "TLSv1_0")
        self.assertIn("ENVOY-002", _rule_ids(envoy_aud.audit_envoy_text(cfg, "envoy.yaml")))

    def test_35_envoy_002_weak_tls_auto(self) -> None:
        cfg = HARDENED_ENVOY_YAML.replace("TLSv1_3", "TLS_AUTO")
        self.assertIn("ENVOY-002", _rule_ids(envoy_aud.audit_envoy_text(cfg, "envoy.yaml")))

    def test_36_envoy_003_weak_cbc_cipher(self) -> None:
        cfg = HARDENED_ENVOY_YAML.replace("ECDHE-ECDSA-AES256-GCM-SHA384", "AES256-CBC-SHA")
        self.assertIn("ENVOY-003", _rule_ids(envoy_aud.audit_envoy_text(cfg, "envoy.yaml")))

    def test_37_envoy_003_weak_rc4_cipher(self) -> None:
        cfg = HARDENED_ENVOY_YAML.replace("ECDHE-RSA-CHACHA20-POLY1305", "RC4-MD5")
        self.assertIn("ENVOY-003", _rule_ids(envoy_aud.audit_envoy_text(cfg, "envoy.yaml")))

    def test_38_envoy_004_missing_downstream_mtls(self) -> None:
        cfg = HARDENED_ENVOY_YAML.replace("require_client_certificate: true", "require_client_certificate: false")
        self.assertIn("ENVOY-004", _rule_ids(envoy_aud.audit_envoy_text(cfg, "envoy.yaml")))

    def test_39_envoy_005_missing_upstream_tls(self) -> None:
        cfg = """
static_resources:
  clusters:
    - name: insecure_backend
      type: STRICT_DNS
      circuit_breakers:
        thresholds:
          - max_connections: 50
      outlier_detection:
        consecutive_5xx: 3
"""
        self.assertIn("ENVOY-005", _rule_ids(envoy_aud.audit_envoy_text(cfg, "envoy.yaml")))

    def test_40_envoy_005_upstream_tls_missing_trusted_ca(self) -> None:
        cfg = HARDENED_ENVOY_YAML.replace("filename: /etc/envoy/certs/upstream-ca.crt", "")
        self.assertIn("ENVOY-005", _rule_ids(envoy_aud.audit_envoy_text(cfg, "envoy.yaml")))

    def test_41_envoy_006_admin_bound_0000(self) -> None:
        cfg = HARDENED_ENVOY_YAML.replace("address: 127.0.0.1", "address: 0.0.0.0")
        self.assertIn("ENVOY-006", _rule_ids(envoy_aud.audit_envoy_text(cfg, "envoy.yaml")))

    def test_42_envoy_007_missing_rbac_filter(self) -> None:
        cfg = HARDENED_ENVOY_YAML.replace("envoy.filters.http.rbac", "envoy.filters.http.gzip")
        self.assertIn("ENVOY-007", _rule_ids(envoy_aud.audit_envoy_text(cfg, "envoy.yaml")))

    def test_43_envoy_007_allow_all_rbac_policy(self) -> None:
        cfg = json.dumps({
            "static_resources": {
                "listeners": [{
                    "name": "l1",
                    "address": {"socket_address": {"address": "127.0.0.1", "port_value": 8080}},
                    "filter_chains": [{
                        "filters": [{
                            "name": "envoy.filters.network.http_connection_manager",
                            "typed_config": {
                                "http_filters": [{
                                    "name": "envoy.filters.http.rbac",
                                    "typed_config": {
                                        "rules": {
                                            "action": "ALLOW",
                                            "policies": {
                                                "open": {
                                                    "permissions": [{"any": True}],
                                                    "principals": [{"any": True}],
                                                }
                                            }
                                        }
                                    }
                                }]
                            }
                        }]
                    }]
                }]
            }
        })
        self.assertIn("ENVOY-007", _rule_ids(envoy_aud.audit_envoy_text(cfg, "envoy.json")))

    def test_44_envoy_008_missing_ratelimit_filter(self) -> None:
        cfg = HARDENED_ENVOY_YAML.replace("envoy.filters.http.local_ratelimit", "envoy.filters.http.buffer")
        self.assertIn("ENVOY-008", _rule_ids(envoy_aud.audit_envoy_text(cfg, "envoy.yaml")))

    def test_45_envoy_009_use_remote_address_false(self) -> None:
        cfg = HARDENED_ENVOY_YAML.replace("use_remote_address: true", "use_remote_address: false")
        self.assertIn("ENVOY-009", _rule_ids(envoy_aud.audit_envoy_text(cfg, "envoy.yaml")))

    def test_46_envoy_009_excessive_xff_hops(self) -> None:
        cfg = HARDENED_ENVOY_YAML.replace("xff_num_trusted_hops: 1", "xff_num_trusted_hops: 8")
        self.assertIn("ENVOY-009", _rule_ids(envoy_aud.audit_envoy_text(cfg, "envoy.yaml")))

    def test_47_envoy_010_normalize_path_false(self) -> None:
        cfg = HARDENED_ENVOY_YAML.replace("normalize_path: true", "normalize_path: false")
        self.assertIn("ENVOY-010", _rule_ids(envoy_aud.audit_envoy_text(cfg, "envoy.yaml")))

    def test_48_envoy_010_merge_slashes_false(self) -> None:
        cfg = HARDENED_ENVOY_YAML.replace("merge_slashes: true", "merge_slashes: false")
        self.assertIn("ENVOY-010", _rule_ids(envoy_aud.audit_envoy_text(cfg, "envoy.yaml")))

    def test_49_envoy_011_cors_wildcard_with_credentials(self) -> None:
        cfg = HARDENED_ENVOY_YAML.replace('exact: "https://app.acme.example"', 'exact: "*"')
        self.assertIn("ENVOY-011", _rule_ids(envoy_aud.audit_envoy_text(cfg, "envoy.yaml")))

    def test_50_envoy_012_lua_filter_detected(self) -> None:
        cfg = HARDENED_ENVOY_YAML.replace(
            "- name: envoy.filters.http.router",
            "- name: envoy.filters.http.lua\n                    typed_config: {}\n                  - name: envoy.filters.http.router",
        )
        self.assertIn("ENVOY-012", _rule_ids(envoy_aud.audit_envoy_text(cfg, "envoy.yaml")))

    def test_51_envoy_012_wasm_fail_open_or_missing_sha256(self) -> None:
        cfg = json.dumps({
            "static_resources": {
                "listeners": [{
                    "name": "l_wasm",
                    "address": {"socket_address": {"address": "127.0.0.1", "port_value": 8080}},
                    "filter_chains": [{
                        "filters": [{
                            "name": "envoy.filters.network.http_connection_manager",
                            "typed_config": {
                                "http_filters": [{
                                    "name": "envoy.filters.http.wasm",
                                    "typed_config": {
                                        "config": {
                                            "fail_open": True,
                                            "vm_config": {"code": {"remote": {"http_uri": {"uri": "https://x/a.wasm"}}}}
                                        }
                                    }
                                }]
                            }
                        }]
                    }]
                }]
            }
        })
        self.assertIn("ENVOY-012", _rule_ids(envoy_aud.audit_envoy_text(cfg, "wasm.json")))

    def test_52_envoy_013_missing_circuit_breakers(self) -> None:
        cfg = HARDENED_ENVOY_YAML.replace("circuit_breakers:", "ignored_cb:")
        self.assertIn("ENVOY-013", _rule_ids(envoy_aud.audit_envoy_text(cfg, "envoy.yaml")))

    def test_53_envoy_014_excessive_stream_idle_timeout(self) -> None:
        cfg = HARDENED_ENVOY_YAML.replace("stream_idle_timeout: 30s", "stream_idle_timeout: 300s")
        self.assertIn("ENVOY-014", _rule_ids(envoy_aud.audit_envoy_text(cfg, "envoy.yaml")))

    def test_54_envoy_015_jwt_missing_audiences_and_allow_missing(self) -> None:
        cfg = HARDENED_ENVOY_YAML.replace('audiences: ["payments-api"]', "allow_missing: {}")
        self.assertIn("ENVOY-015", _rule_ids(envoy_aud.audit_envoy_text(cfg, "envoy.yaml")))

    def test_55_envoy_016_original_dst_ssrf(self) -> None:
        cfg = HARDENED_ENVOY_YAML.replace("type: STRICT_DNS", "type: ORIGINAL_DST")
        self.assertIn("ENVOY-016", _rule_ids(envoy_aud.audit_envoy_text(cfg, "envoy.yaml")))

    def test_56_envoy_016_dynamic_forward_proxy_without_allowlist(self) -> None:
        cfg = HARDENED_ENVOY_YAML.replace(
            "- name: envoy.filters.http.router",
            "- name: envoy.filters.http.dynamic_forward_proxy\n                    typed_config:\n                      dns_cache_config:\n                        name: dyn_cache\n                  - name: envoy.filters.http.router",
        )
        self.assertIn("ENVOY-016", _rule_ids(envoy_aud.audit_envoy_text(cfg, "envoy.yaml")))

    def test_57_envoy_017_ext_authz_fail_open(self) -> None:
        cfg = HARDENED_ENVOY_YAML.replace("failure_mode_allow: false", "failure_mode_allow: true")
        self.assertIn("ENVOY-017", _rule_ids(envoy_aud.audit_envoy_text(cfg, "envoy.yaml")))

    def test_58_envoy_018_missing_or_leaky_access_log(self) -> None:
        cfg = HARDENED_ENVOY_YAML.replace('method: "%REQ(:METHOD)%"', 'auth: "%REQ(AUTHORIZATION)%"')
        self.assertIn("ENVOY-018", _rule_ids(envoy_aud.audit_envoy_text(cfg, "envoy.yaml")))

    def test_59_envoy_019_missing_outlier_detection(self) -> None:
        cfg = HARDENED_ENVOY_YAML.replace("outlier_detection:", "unused_od:")
        self.assertIn("ENVOY-019", _rule_ids(envoy_aud.audit_envoy_text(cfg, "envoy.yaml")))

    def test_60_envoy_020_missing_header_limit_and_server_header(self) -> None:
        cfg = HARDENED_ENVOY_YAML.replace("max_request_headers_kb: 32", "max_request_headers_kb: 256")
        self.assertIn("ENVOY-020", _rule_ids(envoy_aud.audit_envoy_text(cfg, "envoy.yaml")))


class TestK8sGatewayMtlsAuditor(unittest.TestCase):
    """24 tests covering EDGE-001 through EDGE-015 and hardened Gateway/Mesh baselines."""

    def test_61_hardened_gateway_api_and_mesh_zero_findings(self) -> None:
        hardened = """
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: prod-gw
  namespace: edge-system
spec:
  listeners:
    - name: https
      protocol: HTTPS
      port: 443
      hostname: api.acme.example
      tls:
        mode: Terminate
        certificateRefs:
          - name: api-tls
            namespace: edge-system
      allowedRoutes:
        namespaces:
          from: Same
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: payments-route
  namespace: edge-system
spec:
  hostnames:
    - api.acme.example
  rules:
    - timeouts:
        request: 15s
      filters:
        - type: ResponseHeaderModifier
          responseHeaderModifier:
            set:
              - name: Strict-Transport-Security
                value: "max-age=63072000; includeSubDomains"
              - name: X-Content-Type-Options
                value: "nosniff"
---
apiVersion: security.istio.io/v1beta1
kind: PeerAuthentication
metadata:
  name: default-strict
  namespace: payments
spec:
  mtls:
    mode: STRICT
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: payments-np
  namespace: payments
spec:
  policyTypes: ["Ingress", "Egress"]
  ingress:
    - from:
        - namespaceSelector:
            matchLabels:
              name: edge-system
  egress:
    - to:
        - ipBlock:
            cidr: 10.20.0.0/16
"""
        self.assertEqual(edge_aud.audit_gateway_mtls_text(hardened, "hardened-edge.yaml"), [])

    def test_62_edge_001_broad_reference_grant_missing_name(self) -> None:
        doc = """
apiVersion: gateway.networking.k8s.io/v1beta1
kind: ReferenceGrant
metadata:
  name: allow-all-svc
spec:
  from:
    - group: gateway.networking.k8s.io
      kind: HTTPRoute
      namespace: edge
  to:
    - group: ""
      kind: Service
"""
        self.assertIn("EDGE-001", _rule_ids(edge_aud.audit_gateway_mtls_text(doc, "rg.yaml")))

    def test_63_edge_001_reference_grant_secret_flagged(self) -> None:
        doc = """
apiVersion: gateway.networking.k8s.io/v1beta1
kind: ReferenceGrant
metadata:
  name: allow-secret
spec:
  to:
    - group: ""
      kind: Secret
      name: prod-cert
"""
        self.assertIn("EDGE-001", _rule_ids(edge_aud.audit_gateway_mtls_text(doc, "rg.yaml")))

    def test_64_edge_001_scoped_service_reference_grant_clean(self) -> None:
        doc = """
apiVersion: gateway.networking.k8s.io/v1beta1
kind: ReferenceGrant
metadata:
  name: allow-one-svc
spec:
  to:
    - group: ""
      kind: Service
      name: payments-svc
"""
        self.assertEqual(edge_aud.audit_gateway_mtls_text(doc, "rg.yaml"), [])

    def test_65_edge_002_permissive_peer_authentication(self) -> None:
        doc = """
apiVersion: security.istio.io/v1beta1
kind: PeerAuthentication
metadata:
  name: default
spec:
  mtls:
    mode: PERMISSIVE
"""
        self.assertIn("EDGE-002", _rule_ids(edge_aud.audit_gateway_mtls_text(doc, "pa.yaml")))

    def test_66_edge_002_disable_peer_authentication(self) -> None:
        doc = """
apiVersion: security.istio.io/v1beta1
kind: PeerAuthentication
metadata:
  name: default
spec:
  mtls:
    mode: DISABLE
"""
        self.assertIn("EDGE-002", _rule_ids(edge_aud.audit_gateway_mtls_text(doc, "pa.yaml")))

    def test_67_edge_003_httproute_missing_hostnames(self) -> None:
        doc = """
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: open-route
spec:
  rules:
    - timeouts:
        request: 10s
"""
        self.assertIn("EDGE-003", _rule_ids(edge_aud.audit_gateway_mtls_text(doc, "route.yaml")))

    def test_68_edge_003_httproute_wildcard_hostname(self) -> None:
        doc = """
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: star-route
spec:
  hostnames: ["*"]
  rules: []
"""
        self.assertIn("EDGE-003", _rule_ids(edge_aud.audit_gateway_mtls_text(doc, "route.yaml")))

    def test_69_edge_004_gateway_plaintext_http_listener(self) -> None:
        doc = """
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: gw
spec:
  listeners:
    - name: http
      protocol: HTTP
      port: 80
"""
        self.assertIn("EDGE-004", _rule_ids(edge_aud.audit_gateway_mtls_text(doc, "gw.yaml")))

    def test_70_edge_004_gateway_wildcard_sni_passthrough(self) -> None:
        doc = """
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: gw
spec:
  listeners:
    - name: tls-pass
      protocol: TLS
      port: 443
      hostname: "*.acme.example"
      tls:
        mode: Passthrough
"""
        self.assertIn("EDGE-004", _rule_ids(edge_aud.audit_gateway_mtls_text(doc, "gw.yaml")))

    def test_71_edge_005_missing_security_headers(self) -> None:
        doc = """
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: no-hdrs
spec:
  hostnames: ["api.acme.example"]
  rules:
    - timeouts:
        request: 10s
"""
        self.assertIn("EDGE-005", _rule_ids(edge_aud.audit_gateway_mtls_text(doc, "route.yaml")))

    def test_72_edge_006_networkpolicy_missing_egress(self) -> None:
        doc = """
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: ingress-only
spec:
  policyTypes: ["Ingress"]
"""
        self.assertIn("EDGE-006", _rule_ids(edge_aud.audit_gateway_mtls_text(doc, "np.yaml")))

    def test_73_edge_006_networkpolicy_allow_all_egress(self) -> None:
        doc = """
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: open-egress
spec:
  policyTypes: ["Egress"]
  egress:
    - {}
"""
        self.assertIn("EDGE-006", _rule_ids(edge_aud.audit_gateway_mtls_text(doc, "np.yaml")))

    def test_74_edge_007_webhook_failure_policy_ignore(self) -> None:
        doc = """
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingWebhookConfiguration
metadata:
  name: edge-validator
webhooks:
  - name: validate.edge.acme.example
    failurePolicy: Ignore
"""
        self.assertIn("EDGE-007", _rule_ids(edge_aud.audit_gateway_mtls_text(doc, "wh.yaml")))

    def test_75_edge_007_webhook_failure_policy_fail_clean(self) -> None:
        doc = """
apiVersion: admissionregistration.k8s.io/v1
kind: MutatingWebhookConfiguration
metadata:
  name: edge-mutator
webhooks:
  - name: mutate.edge.acme.example
    failurePolicy: Fail
"""
        self.assertEqual(edge_aud.audit_gateway_mtls_text(doc, "wh.yaml"), [])

    def test_76_edge_008_gateway_allowed_routes_all(self) -> None:
        doc = """
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: gw
spec:
  listeners:
    - name: https
      protocol: HTTPS
      port: 443
      hostname: api.acme.example
      allowedRoutes:
        namespaces:
          from: All
"""
        self.assertIn("EDGE-008", _rule_ids(edge_aud.audit_gateway_mtls_text(doc, "gw.yaml")))

    def test_77_edge_009_authorization_policy_wildcard_principal(self) -> None:
        doc = """
apiVersion: security.istio.io/v1beta1
kind: AuthorizationPolicy
metadata:
  name: open-authz
spec:
  action: ALLOW
  rules:
    - from:
        - source:
            principals: ["*"]
"""
        self.assertIn("EDGE-009", _rule_ids(edge_aud.audit_gateway_mtls_text(doc, "authz.yaml")))

    def test_78_edge_010_destination_rule_disable_mtls(self) -> None:
        doc = """
apiVersion: networking.istio.io/v1beta1
kind: DestinationRule
metadata:
  name: payments-dr
spec:
  host: payments.svc.cluster.local
  trafficPolicy:
    tls:
      mode: DISABLE
"""
        self.assertIn("EDGE-010", _rule_ids(edge_aud.audit_gateway_mtls_text(doc, "dr.yaml")))

    def test_79_edge_010_destination_rule_istio_mutual_clean(self) -> None:
        doc = """
apiVersion: networking.istio.io/v1beta1
kind: DestinationRule
metadata:
  name: payments-dr
spec:
  host: payments.svc.cluster.local
  trafficPolicy:
    tls:
      mode: ISTIO_MUTUAL
"""
        self.assertEqual(edge_aud.audit_gateway_mtls_text(doc, "dr.yaml"), [])

    def test_80_edge_011_backend_tls_policy_insecure(self) -> None:
        doc = """
apiVersion: gateway.networking.k8s.io/v1alpha3
kind: BackendTLSPolicy
metadata:
  name: backend-tls
spec:
  validation:
    insecureSkipVerify: true
"""
        self.assertIn("EDGE-011", _rule_ids(edge_aud.audit_gateway_mtls_text(doc, "btls.yaml")))

    def test_81_edge_012_envoy_filter_mesh_wide(self) -> None:
        doc = """
apiVersion: networking.istio.io/v1alpha3
kind: EnvoyFilter
metadata:
  name: global-lua
spec:
  configPatches: []
"""
        self.assertIn("EDGE-012", _rule_ids(edge_aud.audit_gateway_mtls_text(doc, "ef.yaml")))

    def test_82_edge_013_legacy_ingress_missing_tls(self) -> None:
        doc = """
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: plain-ing
spec:
  rules:
    - host: api.acme.example
"""
        self.assertIn("EDGE-013", _rule_ids(edge_aud.audit_gateway_mtls_text(doc, "ing.yaml")))

    def test_83_edge_014_httproute_missing_timeout(self) -> None:
        doc = """
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: slow-route
spec:
  hostnames: ["api.acme.example"]
  rules:
    - filters:
        - type: ResponseHeaderModifier
          responseHeaderModifier:
            set:
              - name: Strict-Transport-Security
                value: "max-age=31536000"
              - name: X-Content-Type-Options
                value: "nosniff"
"""
        self.assertIn("EDGE-014", _rule_ids(edge_aud.audit_gateway_mtls_text(doc, "route.yaml")))

    def test_84_edge_015_networkpolicy_open_ingress(self) -> None:
        doc = """
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: wide-ingress
spec:
  policyTypes: ["Ingress", "Egress"]
  ingress:
    - from:
        - namespaceSelector: {}
  egress:
    - to:
        - ipBlock:
            cidr: 10.0.0.0/8
"""
        self.assertIn("EDGE-015", _rule_ids(edge_aud.audit_gateway_mtls_text(doc, "np.yaml")))


class TestCrossLayerGateAndSarif(unittest.TestCase):
    """24 tests covering EDGECROSS-001..005, SARIF 2.1.0, Markdown/JSON reports, and CLI gates."""

    def _uf(self, rule_id: str, severity: str = "HIGH", layer: str = "helm") -> gate_cli.UnifiedFinding:
        return gate_cli.UnifiedFinding(
            rule_id=rule_id,
            severity=severity,
            title=f"Test {rule_id}",
            domain="Test",
            file_path="test.yaml",
            line=10,
            evidence="ev",
            remediation="rem",
            layer=layer,
        )

    def test_85_total_rule_catalog_count_is_60(self) -> None:
        self.assertEqual(len(helm_aud.RULE_CATALOG), 20)
        self.assertEqual(len(envoy_aud.RULE_CATALOG), 20)
        self.assertEqual(len(edge_aud.RULE_CATALOG), 15)
        self.assertEqual(len(gate_cli.CROSS_RULE_CATALOG), 5)
        self.assertEqual(len(gate_cli.ALL_RULES), 60)

    def test_86_edgecross_001_edge_to_host_escalation(self) -> None:
        base = [self._uf("ENVOY-001", "CRITICAL", "envoy"), self._uf("HELM-001", "CRITICAL", "helm")]
        cross = gate_cli.correlate_cross_layer_findings(base)
        self.assertIn("EDGECROSS-001", _rule_ids(cross))

    def test_87_edgecross_001_no_false_positive_single_layer(self) -> None:
        base = [self._uf("ENVOY-001", "CRITICAL", "envoy")]
        self.assertEqual(gate_cli.correlate_cross_layer_findings(base), [])

    def test_88_edgecross_002_mtls_collapse_chain(self) -> None:
        base = [
            self._uf("EDGE-002", "CRITICAL", "edge"),
            self._uf("ENVOY-004", "HIGH", "envoy"),
            self._uf("EDGE-006", "HIGH", "edge"),
        ]
        self.assertIn("EDGECROSS-002", _rule_ids(gate_cli.correlate_cross_layer_findings(base)))

    def test_89_edgecross_002_requires_all_three_links(self) -> None:
        base = [self._uf("EDGE-002", "CRITICAL", "edge"), self._uf("ENVOY-004", "HIGH", "envoy")]
        self.assertNotIn("EDGECROSS-002", _rule_ids(gate_cli.correlate_cross_layer_findings(base)))

    def test_90_edgecross_003_control_plane_takeover(self) -> None:
        base = [self._uf("ENVOY-006", "CRITICAL", "envoy"), self._uf("HELM-017", "CRITICAL", "helm")]
        self.assertIn("EDGECROSS-003", _rule_ids(gate_cli.correlate_cross_layer_findings(base)))

    def test_91_edgecross_003_wasm_and_tpl_chain(self) -> None:
        base = [self._uf("ENVOY-012", "CRITICAL", "envoy"), self._uf("HELM-016", "CRITICAL", "helm")]
        self.assertIn("EDGECROSS-003", _rule_ids(gate_cli.correlate_cross_layer_findings(base)))

    def test_92_edgecross_004_cross_ns_credential_hijack(self) -> None:
        base = [self._uf("EDGE-008", "HIGH", "edge"), self._uf("HELM-009", "CRITICAL", "helm")]
        self.assertIn("EDGECROSS-004", _rule_ids(gate_cli.correlate_cross_layer_findings(base)))

    def test_93_edgecross_005_availability_and_path_bypass(self) -> None:
        base = [
            self._uf("ENVOY-010", "HIGH", "envoy"),
            self._uf("ENVOY-014", "HIGH", "envoy"),
            self._uf("HELM-012", "MEDIUM", "helm"),
        ]
        self.assertIn("EDGECROSS-005", _rule_ids(gate_cli.correlate_cross_layer_findings(base)))

    def test_94_sarif_2_1_0_schema_and_version(self) -> None:
        sarif = gate_cli.build_sarif_report([self._uf("HELM-001", "CRITICAL", "helm")])
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["$schema"], gate_cli.SARIF_SCHEMA)
        self.assertEqual(len(sarif["runs"]), 1)

    def test_95_sarif_driver_exports_all_60_rules(self) -> None:
        sarif = gate_cli.build_sarif_report([])
        driver = sarif["runs"][0]["tool"]["driver"]
        self.assertEqual(driver["name"], "CloudNativeEdgeGate")
        self.assertEqual(len(driver["rules"]), 60)

    def test_96_sarif_results_physical_location_and_levels(self) -> None:
        findings = [
            self._uf("ENVOY-006", "CRITICAL", "envoy"),
            self._uf("HELM-012", "MEDIUM", "helm"),
            self._uf("HELM-020", "LOW", "helm"),
        ]
        sarif = gate_cli.build_sarif_report(findings)
        results = sarif["runs"][0]["results"]
        self.assertEqual([r["level"] for r in results], ["error", "warning", "note"])
        self.assertEqual(results[0]["locations"][0]["physicalLocation"]["region"]["startLine"], 10)

    def test_97_markdown_report_contains_summary_and_table(self) -> None:
        md = gate_cli.build_markdown_report([self._uf("EDGE-002", "CRITICAL", "edge")], "HIGH")
        self.assertIn("Cloud-Native Edge Security Gate Audit Report", md)
        self.assertIn("**FAILED**", md)
        self.assertIn("`EDGE-002`", md)

    def test_98_markdown_report_zero_findings_passed(self) -> None:
        md = gate_cli.build_markdown_report([], "HIGH")
        self.assertIn("**PASSED**", md)
        self.assertIn("Zero policy violations detected", md)

    def test_99_evaluate_gate_thresholds(self) -> None:
        med = [self._uf("HELM-012", "MEDIUM", "helm")]
        self.assertEqual(gate_cli.evaluate_gate(med, "CRITICAL"), 0)
        self.assertEqual(gate_cli.evaluate_gate(med, "HIGH"), 0)
        self.assertEqual(gate_cli.evaluate_gate(med, "MEDIUM"), 2)
        self.assertEqual(gate_cli.evaluate_gate(med, "LOW"), 2)
        self.assertEqual(gate_cli.evaluate_gate(med, "NONE"), 0)

    def test_100_cli_end_to_end_vulnerable_stack_fails_gate_and_writes_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "deploy.yaml").write_text(
                HARDENED_DEPLOYMENT_YAML.replace("privileged: false", "privileged: true"),
                encoding="utf-8",
            )
            (root / "envoy.yaml").write_text(
                HARDENED_ENVOY_YAML.replace("address: 127.0.0.1", "address: 0.0.0.0"),
                encoding="utf-8",
            )
            (root / "mesh.yaml").write_text(
                "apiVersion: security.istio.io/v1beta1\nkind: PeerAuthentication\nmetadata:\n  name: bad\nspec:\n  mtls:\n    mode: PERMISSIVE\n",
                encoding="utf-8",
            )
            sarif_p = root / "out.sarif"
            json_p = root / "out.json"
            md_p = root / "out.md"

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = gate_cli.main([
                    "--scan-dir", str(root),
                    "--fail-on", "HIGH",
                    "--sarif-out", str(sarif_p),
                    "--json-out", str(json_p),
                    "--md-out", str(md_p),
                ])
            self.assertEqual(rc, 2)
            self.assertTrue(sarif_p.exists() and json_p.exists() and md_p.exists())
            sarif_obj = json.loads(sarif_p.read_text(encoding="utf-8"))
            self.assertEqual(sarif_obj["version"], "2.1.0")
            json_obj = json.loads(json_p.read_text(encoding="utf-8"))
            self.assertEqual(json_obj["total_rules"], 60)
            self.assertGreaterEqual(json_obj["total_findings"], 3)

    def test_101_cli_end_to_end_hardened_stack_passes_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Chart.yaml").write_text(HARDENED_CHART_YAML, encoding="utf-8")
            (root / "values.yaml").write_text(HARDENED_VALUES_YAML, encoding="utf-8")
            tdir = root / "templates"
            tdir.mkdir()
            (tdir / "deploy.yaml").write_text(HARDENED_DEPLOYMENT_YAML, encoding="utf-8")
            (tdir / "np.yaml").write_text(
                "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: np\nspec:\n  policyTypes: [Ingress, Egress]\n  egress:\n    - to:\n        - ipBlock:\n            cidr: 10.0.0.0/8\n",
                encoding="utf-8",
            )
            (tdir / "pdb.yaml").write_text(
                "apiVersion: policy/v1\nkind: PodDisruptionBudget\nmetadata:\n  name: pdb\nspec:\n  minAvailable: 2\n",
                encoding="utf-8",
            )
            (root / "envoy.yaml").write_text(HARDENED_ENVOY_YAML, encoding="utf-8")

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = gate_cli.main([
                    "--helm", str(root),
                    "--envoy", str(root / "envoy.yaml"),
                    "--edge", str(tdir / "np.yaml"),
                    "--fail-on", "LOW",
                    "--summary-only",
                ])
            self.assertEqual(rc, 0)
            self.assertIn("PASSED", buf.getvalue())

    def test_102_cli_separate_layer_flags_trigger_cross_layer(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            hfile = root / "rbac.yaml"
            efile = root / "envoy.yaml"
            hfile.write_text(
                "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata:\n  name: x\nroleRef:\n  name: cluster-admin\n",
                encoding="utf-8",
            )
            efile.write_text(
                HARDENED_ENVOY_YAML.replace("address: 127.0.0.1", "address: 0.0.0.0"),
                encoding="utf-8",
            )
            findings = gate_cli.run_full_audit(helm_path=hfile, envoy_path=efile)
            ids = _rule_ids(findings)
            self.assertIn("HELM-017", ids)
            self.assertIn("ENVOY-006", ids)
            self.assertIn("EDGECROSS-003", ids)

    def test_103_standalone_helm_cli_main_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "values.yaml"
            p.write_text("auth:\n  password: leak123\n", encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = helm_aud.main([str(p), "--json"])
            self.assertEqual(rc, 1)
            data = json.loads(buf.getvalue())
            self.assertEqual(data[0]["rule_id"], "HELM-009")

    def test_104_standalone_envoy_cli_main_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "envoy.yaml"
            p.write_text(HARDENED_ENVOY_YAML, encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = envoy_aud.main([str(p), "--json"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(buf.getvalue()), [])

    def test_105_standalone_edge_cli_main_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "pa.yaml"
            p.write_text(
                "apiVersion: security.istio.io/v1beta1\nkind: PeerAuthentication\nmetadata:\n  name: p\nspec:\n  mtls:\n    mode: PERMISSIVE\n",
                encoding="utf-8",
            )
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = edge_aud.main([str(p), "--json"])
            self.assertEqual(rc, 1)
            self.assertEqual(json.loads(buf.getvalue())[0]["rule_id"], "EDGE-002")

    def test_106_duration_parser_units(self) -> None:
        self.assertAlmostEqual(envoy_aud._parse_duration_seconds("500ms") or 0.0, 0.5)
        self.assertAlmostEqual(envoy_aud._parse_duration_seconds("45s") or 0.0, 45.0)
        self.assertAlmostEqual(envoy_aud._parse_duration_seconds("2m") or 0.0, 120.0)
        self.assertAlmostEqual(envoy_aud._parse_duration_seconds("1h") or 0.0, 3600.0)
        self.assertIsNone(envoy_aud._parse_duration_seconds("invalid"))

    def test_107_helm_template_control_flow_sanitization(self) -> None:
        tpl = """
{{- if .Values.enabled }}
apiVersion: apps/v1
kind: Deployment
metadata:
  name: {{ include "app.fullname" . }}
spec:
  template:
    spec:
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: app
          image: {{ .Values.image.ref }}
          securityContext:
            privileged: true
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
          resources:
            requests:
              cpu: "100m"
              memory: "128Mi"
            limits:
              cpu: "200m"
              memory: "256Mi"
          livenessProbe:
            httpGet:
              path: /health
              port: 8080
          readinessProbe:
            httpGet:
              path: /ready
              port: 8080
{{- end }}
"""
        ids = _rule_ids(helm_aud.audit_helm_text(tpl, "templates/deploy.yaml"))
        self.assertEqual(ids, {"HELM-001"})

    def test_108_finding_serialization_and_deduplication(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "mesh.yaml"
            p.write_text(
                "apiVersion: security.istio.io/v1beta1\nkind: PeerAuthentication\nmetadata:\n  name: dup\nspec:\n  mtls:\n    mode: PERMISSIVE\n",
                encoding="utf-8",
            )
            findings = gate_cli.run_full_audit(scan_dir=tmp)
            self.assertEqual(len([f for f in findings if f.rule_id == "EDGE-002"]), 1)
            as_dict = findings[0].to_dict()
            self.assertIn("rule_id", as_dict)
            self.assertIn("remediation", as_dict)


if __name__ == "__main__":
    unittest.main()
