#!/usr/bin/env python3
"""
Book150 Zero-Trust Secrets, Container Runtime & Service Mesh Security Test Suite
124 deterministic unittest cases covering:
  - vault_secrets_auditor.py     (34 tests: VAULT-001..020, entropy, durations, baselines, CLI)
  - container_runtime_auditor.py (34 tests: RUNTIME-001..020, multi-stage, PSS baselines, CLI)
  - spiffe_mesh_auditor.py       (34 tests: MESH-001..020, SPIRE/Istio baselines, CLI)
  - zerotrust_150_gate_cli.py    (22 tests: ZT150-X01..X05, SARIF 2.1.0, JSON/MD, exit codes, E2E)

Run with:
  PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_zerotrust_150_suite.py
"""

from __future__ import annotations

import base64
import json
import pathlib
import tempfile
import unittest

import container_runtime_auditor as runtime_mod
import spiffe_mesh_auditor as mesh_mod
import vault_secrets_auditor as vault_mod
import zerotrust_150_gate_cli as gate_cli


VALID_DIGEST = "sha256:" + ("a1b2c3d4" * 8)


def _rule_ids(findings: list) -> set[str]:
    return {f.rule_id for f in findings}


class TestVaultSecretsAuditor(unittest.TestCase):
    """34 tests for VAULT-001..020, entropy math, duration parsing, and hardened baselines."""

    def test_v01_shannon_entropy_zero_and_low(self) -> None:
        self.assertEqual(vault_mod.shannon_entropy(""), 0.0)
        self.assertEqual(vault_mod.shannon_entropy("aaaaaaaaaaaaaaaaaaaa"), 0.0)
        self.assertLess(vault_mod.shannon_entropy("abababababababababab"), 1.5)

    def test_v02_shannon_entropy_high_randomness(self) -> None:
        token = "9xK2mP7vQ4nL8zR1tW6bY3cF5hJ0dS"
        self.assertGreater(vault_mod.shannon_entropy(token), 4.5)

    def test_v03_parse_duration_seconds_units(self) -> None:
        self.assertEqual(vault_mod.parse_duration_seconds("30m"), 1800)
        self.assertEqual(vault_mod.parse_duration_seconds("24h"), 86400)
        self.assertEqual(vault_mod.parse_duration_seconds("90d"), 90 * 86400)
        self.assertEqual(vault_mod.parse_duration_seconds("3600"), 3600)
        self.assertIsNone(vault_mod.parse_duration_seconds("not-a-duration"))

    def test_v04_vault_001_global_wildcard_path(self) -> None:
        hcl = 'path "*" {\n  capabilities = ["read", "list"]\n}\n'
        ids = _rule_ids(vault_mod.audit_vault_hcl_policy(hcl, "admin.hcl"))
        self.assertIn("VAULT-001", ids)

    def test_v05_vault_001_secret_mount_wildcard(self) -> None:
        hcl = 'path "secret/data/*" {\n  capabilities = ["read"]\n}\n'
        ids = _rule_ids(vault_mod.audit_vault_hcl_policy(hcl, "wide.hcl"))
        self.assertIn("VAULT-001", ids)

    def test_v06_vault_002_sudo_capability_detected(self) -> None:
        hcl = 'path "auth/kubernetes/role/payments" {\n  capabilities = ["read", "sudo"]\n}\n'
        ids = _rule_ids(vault_mod.audit_vault_hcl_policy(hcl, "sudo.hcl"))
        self.assertIn("VAULT-002", ids)

    def test_v07_vault_003_mutating_wildcard_segment(self) -> None:
        hcl = 'path "kv/data/payments/+/config" {\n  capabilities = ["create", "update"]\n}\n'
        ids = _rule_ids(vault_mod.audit_vault_hcl_policy(hcl, "mutate.hcl"))
        self.assertIn("VAULT-003", ids)

    def test_v08_vault_004_sensitive_sys_policies_mount(self) -> None:
        hcl = 'path "sys/policies/acl/app-policy" {\n  capabilities = ["read", "update"]\n}\n'
        ids = _rule_ids(vault_mod.audit_vault_hcl_policy(hcl, "sys.hcl"))
        self.assertIn("VAULT-004", ids)

    def test_v09_vault_004_identity_entity_mount(self) -> None:
        hcl = 'path "identity/entity/name/service-a" {\n  capabilities = ["create", "update"]\n}\n'
        ids = _rule_ids(vault_mod.audit_vault_hcl_policy(hcl, "id.hcl"))
        self.assertIn("VAULT-004", ids)

    def test_v10_vault_005_missing_parameter_guardrails(self) -> None:
        hcl = 'path "auth/token/create" {\n  capabilities = ["create", "update"]\n}\n'
        ids = _rule_ids(vault_mod.audit_vault_hcl_policy(hcl, "tok.hcl"))
        self.assertIn("VAULT-005", ids)

    def test_v11_vault_005_with_allowed_parameters_passes(self) -> None:
        hcl = (
            'path "auth/token/create" {\n'
            '  capabilities = ["create", "update"]\n'
            '  allowed_parameters = { "policies" = ["payments-read"] }\n'
            '}\n'
        )
        ids = _rule_ids(vault_mod.audit_vault_hcl_policy(hcl, "tok_safe.hcl"))
        self.assertNotIn("VAULT-005", ids)

    def test_v12_vault_deny_only_policy_passes(self) -> None:
        hcl = 'path "sys/*" {\n  capabilities = ["deny"]\n}\n'
        self.assertEqual(vault_mod.audit_vault_hcl_policy(hcl, "deny.hcl"), [])

    def test_v13_vault_006_excessive_max_ttl(self) -> None:
        cfg = 'default_lease_ttl = "1h"\nmax_lease_ttl = "720h"\n'
        ids = _rule_ids(vault_mod.audit_vault_config_and_leases(cfg, "lease.hcl"))
        self.assertIn("VAULT-006", ids)

    def test_v14_vault_006_excessive_token_period(self) -> None:
        cfg = 'token_period = "48h"\n'
        ids = _rule_ids(vault_mod.audit_vault_config_and_leases(cfg, "role.hcl"))
        self.assertIn("VAULT-006", ids)

    def test_v15_vault_007_pki_excessive_ttl_and_wildcards(self) -> None:
        cfg = (
            'max_ttl = "8760h"\n'
            'allow_any_name = true\n'
            'allow_wildcard_certificates = true\n'
            'enforce_hostnames = false\n'
        )
        findings = vault_mod.audit_vault_config_and_leases(cfg, "pki_role.hcl")
        v07 = [f for f in findings if f.rule_id == "VAULT-007"]
        self.assertEqual(len(v07), 4)

    def test_v16_vault_008_tls_disable_and_mlock_disabled(self) -> None:
        cfg = (
            'listener "tcp" {\n'
            '  address = "0.0.0.0:8200"\n'
            '  tls_disable = true\n'
            '  tls_min_version = "tls10"\n'
            '}\n'
            'disable_mlock = true\n'
            'ui = true\n'
        )
        findings = vault_mod.audit_vault_config_and_leases(cfg, "vault.hcl")
        v08 = [f for f in findings if f.rule_id == "VAULT-008"]
        self.assertGreaterEqual(len(v08), 4)

    def test_v17_vault_009_aws_access_key_detected(self) -> None:
        key = "AKIA" + "7X9P2Q4M8N1K6L3R"
        content = f'aws_access_key_id = "{key}"\n'
        ids = _rule_ids(vault_mod.audit_hardcoded_secrets(content, "creds.env"))
        self.assertIn("VAULT-009", ids)

    def test_v18_vault_009_aws_example_placeholder_ignored(self) -> None:
        content = 'aws_access_key_id = "' + 'AKIA' + 'IOSFODNN7EXAMPLE"\n'
        ids = _rule_ids(vault_mod.audit_hardcoded_secrets(content, "doc.env"))
        self.assertNotIn("VAULT-009", ids)

    def test_v19_vault_010_github_pat_detected(self) -> None:
        gh_tok = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
        ids = _rule_ids(vault_mod.audit_hardcoded_secrets(f"GITHUB_TOKEN={gh_tok}\n", "ci.env"))
        self.assertIn("VAULT-010", ids)

    def test_v20_vault_011_vault_service_token_detected(self) -> None:
        vt = "hvs." + "Zx9Cv8Bn7Mk6Lp5Qw4Er3Ty2Ui1O"
        ids = _rule_ids(vault_mod.audit_hardcoded_secrets(f'VAULT_TOKEN="{vt}"\n', "deploy.sh"))
        self.assertIn("VAULT-011", ids)

    def test_v21_vault_012_pem_private_key_detected(self) -> None:
        pem = "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA...\n"
        ids = _rule_ids(vault_mod.audit_hardcoded_secrets(pem, "tls.key"))
        self.assertIn("VAULT-012", ids)

    def test_v22_vault_013_hardcoded_jwt_detected(self) -> None:
        jwt = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJzZXJ2aWNlLWEifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        ids = _rule_ids(vault_mod.audit_hardcoded_secrets(f'AUTH_HEADER="Bearer {jwt}"\n', "app.conf"))
        self.assertIn("VAULT-013", ids)

    def test_v23_vault_014_high_entropy_secret_assignment(self) -> None:
        secret_val = "K9p#2mX7vQ4nL8zR1tW6bY3cF5hJ0dS"
        ids = _rule_ids(vault_mod.audit_hardcoded_secrets(f'db_password = "{secret_val}"\n', "app.ini"))
        self.assertIn("VAULT-014", ids)

    def test_v24_vault_014_vault_reference_not_flagged(self) -> None:
        content = 'db_password = "vault:secret/data/payments/prod#password"\n'
        self.assertEqual(vault_mod.audit_hardcoded_secrets(content, "app.ini"), [])

    def test_v25_vault_015_k8s_secret_inline_stringdata(self) -> None:
        yml = (
            "apiVersion: v1\n"
            "kind: Secret\n"
            "metadata:\n"
            "  name: db-creds\n"
            "stringData:\n"
            "  password: supersecretvalue123\n"
        )
        ids = _rule_ids(vault_mod.audit_k8s_secrets_and_kms_yaml(yml, "secret.yaml"))
        self.assertIn("VAULT-015", ids)

    def test_v26_vault_015_k8s_secret_inline_base64_data(self) -> None:
        b64 = base64.b64encode(b"prod-db-pass-99").decode("ascii")
        yml = f"apiVersion: v1\nkind: Secret\nmetadata:\n  name: db\ndata:\n  password: {b64}\n"
        ids = _rule_ids(vault_mod.audit_k8s_secrets_and_kms_yaml(yml, "secret_b64.yaml"))
        self.assertIn("VAULT-015", ids)

    def test_v27_vault_016_externalsecret_missing_refresh(self) -> None:
        yml = "apiVersion: external-secrets.io/v1beta1\nkind: ExternalSecret\nmetadata:\n  name: app\nspec:\n  target:\n    name: app-secret\n"
        ids = _rule_ids(vault_mod.audit_k8s_secrets_and_kms_yaml(yml, "es.yaml"))
        self.assertIn("VAULT-016", ids)

    def test_v28_vault_016_externalsecret_refresh_too_long(self) -> None:
        yml = "apiVersion: external-secrets.io/v1beta1\nkind: ExternalSecret\nmetadata:\n  name: app\nspec:\n  refreshInterval: 72h\n"
        ids = _rule_ids(vault_mod.audit_k8s_secrets_and_kms_yaml(yml, "es.yaml"))
        self.assertIn("VAULT-016", ids)

    def test_v29_vault_017_secretstore_http_and_skip_verify(self) -> None:
        yml = (
            "apiVersion: external-secrets.io/v1beta1\n"
            "kind: SecretStore\n"
            "metadata:\n"
            "  name: vault-backend\n"
            "spec:\n"
            "  provider:\n"
            "    vault:\n"
            "      server: http://vault.internal:8200\n"
            "      insecureSkipVerify: true\n"
        )
        v17 = [f for f in vault_mod.audit_k8s_secrets_and_kms_yaml(yml, "store.yaml") if f.rule_id == "VAULT-017"]
        self.assertEqual(len(v17), 2)

    def test_v30_vault_018_externalsecret_orphan_and_wildcard_find(self) -> None:
        yml = (
            "apiVersion: external-secrets.io/v1beta1\n"
            "kind: ExternalSecret\n"
            "metadata:\n"
            "  name: app\n"
            "spec:\n"
            "  refreshInterval: 15m\n"
            "  target:\n"
            "    creationPolicy: Orphan\n"
            "  dataFrom:\n"
            "    - find:\n"
            "        name:\n"
            '          regexp: ".*"\n'
        )
        v18 = [f for f in vault_mod.audit_k8s_secrets_and_kms_yaml(yml, "es_wild.yaml") if f.rule_id == "VAULT-018"]
        self.assertEqual(len(v18), 2)

    def test_v31_vault_019_encryption_config_identity_first_and_kms_rotation(self) -> None:
        yml = (
            "apiVersion: apiserver.config.k8s.io/v1\n"
            "kind: EncryptionConfiguration\n"
            "resources:\n"
            "  - resources: ['secrets']\n"
            "    providers:\n"
            "      - identity: {}\n"
            "      - kms:\n"
            "          apiVersion: v2\n"
        )
        ids_yaml = _rule_ids(vault_mod.audit_k8s_secrets_and_kms_yaml(yml, "enc.yaml"))
        self.assertIn("VAULT-019", ids_yaml)
        ids_hcl = _rule_ids(vault_mod.audit_vault_config_and_leases('auto_rotate_period = "180d"\n', "transit.hcl"))
        self.assertIn("VAULT-019", ids_hcl)

    def test_v32_vault_020_audit_log_raw_and_missing_audit_device(self) -> None:
        cfg = (
            'storage "raft" { path = "/vault/data" }\n'
            'listener "tcp" { address = "127.0.0.1:8200" tls_disable = false tls_min_version = "tls13" }\n'
            'log_raw = true\n'
        )
        v20 = [f for f in vault_mod.audit_vault_config_and_leases(cfg, "vault_srv.hcl") if f.rule_id == "VAULT-020"]
        self.assertEqual(len(v20), 2)

    def test_v33_vault_hardened_baselines_zero_findings(self) -> None:
        policy = 'path "kv/data/payments/prod/db" {\n  capabilities = ["read"]\n}\n'
        server = (
            'storage "raft" { path = "/vault/data" }\n'
            'listener "tcp" {\n'
            '  address = "10.0.1.10:8200"\n'
            '  tls_disable = false\n'
            '  tls_min_version = "tls13"\n'
            '}\n'
            'disable_mlock = false\n'
            'default_lease_ttl = "1h"\n'
            'max_lease_ttl = "12h"\n'
            'auto_rotate_period = "30d"\n'
            'telemetry { prometheus_retention_time = "30s" }\n'
        )
        es_yaml = (
            "apiVersion: external-secrets.io/v1beta1\n"
            "kind: SecretStore\n"
            "metadata:\n"
            "  name: vault-prod\n"
            "spec:\n"
            "  provider:\n"
            "    vault:\n"
            "      server: https://vault.prod.internal:8200\n"
            "      caProvider:\n"
            "        type: ConfigMap\n"
            "        name: vault-ca\n"
            "---\n"
            "apiVersion: external-secrets.io/v1beta1\n"
            "kind: ExternalSecret\n"
            "metadata:\n"
            "  name: payments-db\n"
            "spec:\n"
            "  refreshInterval: 15m\n"
            "  target:\n"
            "    creationPolicy: Owner\n"
            "---\n"
            "apiVersion: apiserver.config.k8s.io/v1\n"
            "kind: EncryptionConfiguration\n"
            "resources:\n"
            "  - resources: ['secrets']\n"
            "    providers:\n"
            "      - kms:\n"
            "          apiVersion: v2\n"
            "      - identity: {}\n"
        )
        self.assertEqual(vault_mod.audit_vault_content(policy, "policy.hcl"), [])
        self.assertEqual(vault_mod.audit_vault_content(server, "server.hcl"), [])
        self.assertEqual(vault_mod.audit_vault_content(es_yaml, "secrets.yaml"), [])

    def test_v34_vault_standalone_cli_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = pathlib.Path(tmp) / "bad.hcl"
            bad.write_text('path "*" {\n  capabilities = ["sudo"]\n}\n', encoding="utf-8")
            self.assertEqual(vault_mod.main([str(bad), "--json"]), 2)
            self.assertEqual(vault_mod.main([str(pathlib.Path(tmp) / "missing.hcl")]), 1)


class TestContainerRuntimeAuditor(unittest.TestCase):
    """34 tests for RUNTIME-001..020, Dockerfile multi-stage analysis, and K8s PSS baselines."""

    def test_r01_runtime_001_missing_user(self) -> None:
        df = f"FROM python:3.12-slim@{VALID_DIGEST}\nHEALTHCHECK CMD true\n"
        ids = _rule_ids(runtime_mod.audit_dockerfile(df))
        self.assertIn("RUNTIME-001", ids)

    def test_r02_runtime_001_explicit_root_user(self) -> None:
        df = f"FROM python:3.12-slim@{VALID_DIGEST}\nUSER root\nHEALTHCHECK CMD true\n"
        ids = _rule_ids(runtime_mod.audit_dockerfile(df))
        self.assertIn("RUNTIME-001", ids)

    def test_r03_runtime_001_numeric_uid_zero(self) -> None:
        df = f"FROM python:3.12-slim@{VALID_DIGEST}\nUSER 0:0\nHEALTHCHECK CMD true\n"
        ids = _rule_ids(runtime_mod.audit_dockerfile(df))
        self.assertIn("RUNTIME-001", ids)

    def test_r04_runtime_001_distroless_nonroot_implicit_safe(self) -> None:
        df = f"FROM gcr.io/distroless/static-debian12:nonroot@{VALID_DIGEST}\nHEALTHCHECK CMD ['/app', '--health']\n"
        self.assertEqual(runtime_mod.audit_dockerfile(df), [])

    def test_r05_runtime_002_latest_tag_flagged(self) -> None:
        df = "FROM ubuntu:latest\nUSER 10001\nHEALTHCHECK CMD true\n"
        ids = _rule_ids(runtime_mod.audit_dockerfile(df))
        self.assertIn("RUNTIME-002", ids)

    def test_r06_runtime_002_unpinned_semver_tag_flagged(self) -> None:
        df = "FROM alpine:3.20\nUSER 10001\nHEALTHCHECK CMD true\n"
        ids = _rule_ids(runtime_mod.audit_dockerfile(df))
        self.assertIn("RUNTIME-002", ids)

    def test_r07_runtime_002_scratch_and_stage_alias_allowed(self) -> None:
        df = (
            f"FROM golang:1.22@{VALID_DIGEST} AS builder\n"
            "RUN go build -o /out/app ./cmd/app\n"
            "FROM scratch\n"
            "COPY --from=builder /out/app /app\n"
            "USER 65532:65532\n"
            "HEALTHCHECK CMD ['/app', '-check']\n"
        )
        self.assertEqual(runtime_mod.audit_dockerfile(df), [])

    def test_r08_runtime_003_add_remote_url_flagged(self) -> None:
        df = f"FROM alpine:3.20@{VALID_DIGEST}\nADD https://example.org/bin.tar.gz /tmp/\nUSER 10001\nHEALTHCHECK CMD true\n"
        ids = _rule_ids(runtime_mod.audit_dockerfile(df))
        self.assertIn("RUNTIME-003", ids)

    def test_r09_runtime_004_secret_in_env_and_arg(self) -> None:
        df = (
            f"FROM alpine:3.20@{VALID_DIGEST}\n"
            "ARG DB_PASSWORD=SuperHardcodedPass99\n"
            "ENV API_KEY=my-plain-api-key-value\n"
            "USER 10001\n"
            "HEALTHCHECK CMD true\n"
        )
        r04 = [f for f in runtime_mod.audit_dockerfile(df) if f.rule_id == "RUNTIME-004"]
        self.assertEqual(len(r04), 2)

    def test_r10_runtime_005_curl_pipe_bash_and_sudo(self) -> None:
        df = (
            f"FROM debian:12-slim@{VALID_DIGEST}\n"
            "RUN curl -fsSL https://install.example.org/agent.sh | bash\n"
            "RUN sudo chmod 644 /etc/hosts\n"
            "USER 10001\n"
            "HEALTHCHECK CMD true\n"
        )
        r05 = [f for f in runtime_mod.audit_dockerfile(df) if f.rule_id == "RUNTIME-005"]
        self.assertEqual(len(r05), 2)

    def test_r11_runtime_006_single_stage_compiler_toolchain(self) -> None:
        df = (
            f"FROM debian:12-slim@{VALID_DIGEST}\n"
            "RUN apt-get update && apt-get install -y --no-install-recommends gcc make && rm -rf /var/lib/apt/lists/*\n"
            "USER 10001\n"
            "HEALTHCHECK CMD true\n"
        )
        ids = _rule_ids(runtime_mod.audit_dockerfile(df))
        self.assertIn("RUNTIME-006", ids)

    def test_r12_runtime_006_multistage_builder_toolchain_allowed(self) -> None:
        df = (
            f"FROM debian:12-slim@{VALID_DIGEST} AS builder\n"
            "RUN apt-get update && apt-get install -y --no-install-recommends gcc make && rm -rf /var/lib/apt/lists/*\n"
            f"FROM gcr.io/distroless/cc-debian12:nonroot@{VALID_DIGEST}\n"
            "COPY --from=builder /app /app\n"
            "USER 65532:65532\n"
            "HEALTHCHECK CMD ['/app', '--health']\n"
        )
        self.assertEqual(runtime_mod.audit_dockerfile(df), [])

    def test_r13_runtime_007_apt_and_pip_cache_hygiene(self) -> None:
        df = (
            f"FROM python:3.12-slim@{VALID_DIGEST}\n"
            "RUN apt-get update && apt-get install -y curl\n"
            "RUN pip install requests\n"
            "USER 10001\n"
            "HEALTHCHECK CMD true\n"
        )
        r07 = [f for f in runtime_mod.audit_dockerfile(df) if f.rule_id == "RUNTIME-007"]
        self.assertEqual(len(r07), 2)

    def test_r14_runtime_008_missing_healthcheck(self) -> None:
        df = f"FROM alpine:3.20@{VALID_DIGEST}\nUSER 10001\n"
        ids = _rule_ids(runtime_mod.audit_dockerfile(df))
        self.assertIn("RUNTIME-008", ids)

    def test_r15_runtime_008_healthcheck_none_flagged(self) -> None:
        df = f"FROM alpine:3.20@{VALID_DIGEST}\nUSER 10001\nHEALTHCHECK NONE\n"
        ids = _rule_ids(runtime_mod.audit_dockerfile(df))
        self.assertIn("RUNTIME-008", ids)

    def test_r16_runtime_009_dangerous_port_and_chmod_777_suid(self) -> None:
        df = (
            f"FROM alpine:3.20@{VALID_DIGEST}\n"
            "EXPOSE 22 2375\n"
            "RUN chmod 777 /app && chmod u+s /usr/local/bin/helper\n"
            "USER 10001\n"
            "HEALTHCHECK CMD true\n"
        )
        r09 = [f for f in runtime_mod.audit_dockerfile(df) if f.rule_id == "RUNTIME-009"]
        self.assertEqual(len(r09), 2)

    def test_r17_runtime_010_copy_sensitive_files(self) -> None:
        df = (
            f"FROM alpine:3.20@{VALID_DIGEST}\n"
            "COPY .env /app/.env\n"
            "COPY server.pem /app/server.pem\n"
            "USER 10001\n"
            "HEALTHCHECK CMD true\n"
        )
        r10 = [f for f in runtime_mod.audit_dockerfile(df) if f.rule_id == "RUNTIME-010"]
        self.assertEqual(len(r10), 2)

    def _hardened_pod_yaml(self) -> str:
        return (
            "apiVersion: apps/v1\n"
            "kind: Deployment\n"
            "metadata:\n"
            "  name: payments-api\n"
            "spec:\n"
            "  template:\n"
            "    spec:\n"
            "      automountServiceAccountToken: false\n"
            "      securityContext:\n"
            "        runAsNonRoot: true\n"
            "        runAsUser: 65532\n"
            "        runAsGroup: 65532\n"
            "        seccompProfile:\n"
            "          type: RuntimeDefault\n"
            "      containers:\n"
            "        - name: api\n"
            f"          image: registry.internal/payments@{VALID_DIGEST}\n"
            "          securityContext:\n"
            "            privileged: false\n"
            "            allowPrivilegeEscalation: false\n"
            "            readOnlyRootFilesystem: true\n"
            "            runAsNonRoot: true\n"
            "            capabilities:\n"
            "              drop:\n"
            "                - ALL\n"
            "          resources:\n"
            "            limits:\n"
            "              cpu: 500m\n"
            "              memory: 256Mi\n"
        )

    def test_r18_hardened_k8s_deployment_zero_findings(self) -> None:
        self.assertEqual(runtime_mod.audit_k8s_pod_runtime(self._hardened_pod_yaml(), "deploy.yaml"), [])

    def test_r19_runtime_011_privileged_container(self) -> None:
        yml = self._hardened_pod_yaml().replace("privileged: false", "privileged: true")
        ids = _rule_ids(runtime_mod.audit_k8s_pod_runtime(yml))
        self.assertIn("RUNTIME-011", ids)

    def test_r20_runtime_012_allow_privilege_escalation_true(self) -> None:
        yml = self._hardened_pod_yaml().replace("allowPrivilegeEscalation: false", "allowPrivilegeEscalation: true")
        ids = _rule_ids(runtime_mod.audit_k8s_pod_runtime(yml))
        self.assertIn("RUNTIME-012", ids)

    def test_r21_runtime_012_allow_privilege_escalation_omitted(self) -> None:
        yml = self._hardened_pod_yaml().replace("            allowPrivilegeEscalation: false\n", "")
        ids = _rule_ids(runtime_mod.audit_k8s_pod_runtime(yml))
        self.assertIn("RUNTIME-012", ids)

    def test_r22_runtime_013_writable_rootfs(self) -> None:
        yml = self._hardened_pod_yaml().replace("readOnlyRootFilesystem: true", "readOnlyRootFilesystem: false")
        ids = _rule_ids(runtime_mod.audit_k8s_pod_runtime(yml))
        self.assertIn("RUNTIME-013", ids)

    def test_r23_runtime_014_missing_drop_all(self) -> None:
        yml = self._hardened_pod_yaml().replace("- ALL", "- NET_RAW")
        ids = _rule_ids(runtime_mod.audit_k8s_pod_runtime(yml))
        self.assertIn("RUNTIME-014", ids)

    def test_r24_runtime_014_dangerous_capability_added(self) -> None:
        yml = self._hardened_pod_yaml().replace(
            "              drop:\n                - ALL\n",
            "              drop:\n                - ALL\n              add:\n                - SYS_ADMIN\n",
        )
        ids = _rule_ids(runtime_mod.audit_k8s_pod_runtime(yml))
        self.assertIn("RUNTIME-014", ids)

    def test_r25_runtime_015_host_network_pid_ipc(self) -> None:
        yml = self._hardened_pod_yaml().replace(
            "      automountServiceAccountToken: false\n",
            "      automountServiceAccountToken: false\n      hostNetwork: true\n      hostPID: true\n      hostIPC: true\n",
        )
        r15 = [f for f in runtime_mod.audit_k8s_pod_runtime(yml) if f.rule_id == "RUNTIME-015"]
        self.assertEqual(len(r15), 3)

    def test_r26_runtime_016_docker_sock_hostpath(self) -> None:
        yml = self._hardened_pod_yaml() + (
            "      volumes:\n"
            "        - name: sock\n"
            "          hostPath:\n"
            "            path: /var/run/docker.sock\n"
        )
        ids = _rule_ids(runtime_mod.audit_k8s_pod_runtime(yml))
        self.assertIn("RUNTIME-016", ids)

    def test_r27_runtime_017_missing_seccomp_profile(self) -> None:
        yml = self._hardened_pod_yaml().replace("        seccompProfile:\n          type: RuntimeDefault\n", "")
        ids = _rule_ids(runtime_mod.audit_k8s_pod_runtime(yml))
        self.assertIn("RUNTIME-017", ids)

    def test_r28_runtime_017_unconfined_seccomp_profile(self) -> None:
        yml = self._hardened_pod_yaml().replace("type: RuntimeDefault", "type: Unconfined")
        ids = _rule_ids(runtime_mod.audit_k8s_pod_runtime(yml))
        self.assertIn("RUNTIME-017", ids)

    def test_r29_runtime_018_unconfined_apparmor_and_selinux_spc(self) -> None:
        yml = (
            "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\n  annotations:\n"
            "    container.apparmor.security.beta.kubernetes.io/api: unconfined\n"
            "spec:\n  automountServiceAccountToken: false\n  securityContext:\n    runAsNonRoot: true\n"
            "    seccompProfile:\n      type: RuntimeDefault\n    seLinuxOptions:\n      type: spc_t\n"
            "  containers:\n    - name: api\n      securityContext:\n        allowPrivilegeEscalation: false\n"
            "        readOnlyRootFilesystem: true\n        capabilities:\n          drop: ['ALL']\n"
            "      resources:\n        limits:\n          cpu: 100m\n"
        )
        r18 = [f for f in runtime_mod.audit_k8s_pod_runtime(yml) if f.rule_id == "RUNTIME-018"]
        self.assertEqual(len(r18), 2)

    def test_r30_runtime_019_run_as_user_zero(self) -> None:
        yml = self._hardened_pod_yaml().replace("            runAsNonRoot: true\n", "            runAsUser: 0\n")
        ids = _rule_ids(runtime_mod.audit_k8s_pod_runtime(yml))
        self.assertIn("RUNTIME-019", ids)

    def test_r31_runtime_020_missing_automount_false_and_limits(self) -> None:
        yml = self._hardened_pod_yaml().replace("      automountServiceAccountToken: false\n", "")
        yml = yml.replace("          resources:\n            limits:\n              cpu: 500m\n              memory: 256Mi\n", "")
        r20 = [f for f in runtime_mod.audit_k8s_pod_runtime(yml) if f.rule_id == "RUNTIME-020"]
        self.assertEqual(len(r20), 2)

    def test_r32_init_container_also_audited(self) -> None:
        yml = self._hardened_pod_yaml() + (
            "      initContainers:\n"
            "        - name: init-db\n"
            "          securityContext:\n"
            "            privileged: true\n"
        )
        ids = _rule_ids(runtime_mod.audit_k8s_pod_runtime(yml))
        self.assertIn("RUNTIME-011", ids)

    def test_r33_multiline_backslash_dockerfile_continuation(self) -> None:
        df = (
            f"FROM alpine:3.20@{VALID_DIGEST}\n"
            "RUN curl -sSL https://example.org/x.sh \\\n"
            "    | sh\n"
            "USER 10001\n"
            "HEALTHCHECK CMD true\n"
        )
        ids = _rule_ids(runtime_mod.audit_dockerfile(df))
        self.assertIn("RUNTIME-005", ids)

    def test_r34_runtime_standalone_cli_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            df = pathlib.Path(tmp) / "Dockerfile"
            df.write_text("FROM ubuntu:latest\n", encoding="utf-8")
            self.assertEqual(runtime_mod.main([str(df), "--json"]), 2)
            self.assertEqual(runtime_mod.main([str(pathlib.Path(tmp) / "nope")]), 1)


class TestSpiffeMeshAuditor(unittest.TestCase):
    """34 tests for MESH-001..020 across SPIRE server/agent/entries and Istio/Envoy policies."""

    def test_m01_mesh_001_placeholder_trust_domain(self) -> None:
        conf = 'server {\n  trust_domain = "example.org"\n}\n'
        ids = _rule_ids(mesh_mod.audit_spire_config(conf, "server.conf"))
        self.assertIn("MESH-001", ids)

    def test_m02_mesh_001_uppercase_and_scheme_prefix(self) -> None:
        conf = 'server {\n  trust_domain = "spiffe://Prod.Acme.Internal"\n}\n'
        ids = _rule_ids(mesh_mod.audit_spire_config(conf, "server.conf"))
        self.assertIn("MESH-001", ids)

    def test_m03_mesh_002_excessive_x509_jwt_ca_ttls(self) -> None:
        conf = (
            'server {\n'
            '  trust_domain = "prod.acme.internal"\n'
            '  default_x509_svid_ttl = "72h"\n'
            '  default_jwt_svid_ttl = "4h"\n'
            '  ca_ttl = "2160h"\n'
            '}\n'
            'plugins {\n  NodeAttestor "k8s_psat" {}\n}\n'
        )
        m02 = [f for f in mesh_mod.audit_spire_config(conf) if f.rule_id == "MESH-002"]
        self.assertEqual(len(m02), 3)

    def test_m04_mesh_003_join_token_only_node_attestor(self) -> None:
        conf = 'server {\n  trust_domain = "prod.acme.internal"\n}\nplugins {\n  NodeAttestor "join_token" {}\n}\n'
        ids = _rule_ids(mesh_mod.audit_spire_config(conf))
        self.assertIn("MESH-003", ids)

    def test_m05_mesh_003_agent_missing_workload_attestor(self) -> None:
        conf = 'agent {\n  trust_domain = "prod.acme.internal"\n}\nplugins {}\n'
        ids = _rule_ids(mesh_mod.audit_spire_config(conf))
        self.assertIn("MESH-003", ids)

    def test_m06_mesh_003_skip_kubelet_verification(self) -> None:
        conf = (
            'agent {\n  trust_domain = "prod.acme.internal"\n}\n'
            'plugins {\n  WorkloadAttestor "k8s" {\n    plugin_data { skip_kubelet_verification = true }\n  }\n}\n'
        )
        ids = _rule_ids(mesh_mod.audit_spire_config(conf))
        self.assertIn("MESH-003", ids)

    def test_m07_mesh_004_wildcard_registration_selector(self) -> None:
        entries = json.dumps(
            {
                "entries": [
                    {
                        "spiffe_id": "spiffe://prod.acme.internal/ns/payments/sa/api",
                        "selectors": ["k8s:ns:*"],
                        "x509_svid_ttl": 3600,
                    }
                ]
            }
        )
        ids = _rule_ids(mesh_mod.audit_spire_config(entries, "entries.json"))
        self.assertIn("MESH-004", ids)

    def test_m08_mesh_004_single_namespace_only_selector(self) -> None:
        entries = json.dumps(
            {
                "entries": [
                    {
                        "spiffe_id": "spiffe://prod.acme.internal/ns/payments/sa/api",
                        "selectors": ["k8s:ns:payments"],
                    }
                ]
            }
        )
        ids = _rule_ids(mesh_mod.audit_spire_config(entries, "entries.json"))
        self.assertIn("MESH-004", ids)

    def test_m09_mesh_005_admin_and_downstream_on_app_workload(self) -> None:
        entries = json.dumps(
            [
                {
                    "spiffe_id": "spiffe://prod.acme.internal/ns/payments/sa/api",
                    "selectors": ["k8s:ns:payments", "k8s:sa:api"],
                    "admin": True,
                }
            ]
        )
        ids = _rule_ids(mesh_mod.audit_spire_config(entries, "entries.json"))
        self.assertIn("MESH-005", ids)

    def test_m10_mesh_006_weak_key_sqlite_insecure_bootstrap(self) -> None:
        conf = (
            'server {\n  trust_domain = "prod.acme.internal"\n  ca_key_type = "rsa-2048"\n}\n'
            'plugins {\n  DataStore "sql" { plugin_data { database_type = "sqlite3" } }\n'
            '  NodeAttestor "k8s_psat" {}\n}\n'
            'insecure_bootstrap = true\n'
        )
        m06 = [f for f in mesh_mod.audit_spire_config(conf) if f.rule_id == "MESH-006"]
        self.assertEqual(len(m06), 3)

    def test_m11_mesh_007_federation_without_https_profile(self) -> None:
        conf = (
            'server {\n  trust_domain = "prod.acme.internal"\n  federates_with "partner.acme.internal" {\n'
            '    bundle_endpoint_url = "http://partner:8443"\n  }\n}\n'
            'plugins {\n  NodeAttestor "k8s_psat" {}\n}\n'
        )
        ids = _rule_ids(mesh_mod.audit_spire_config(conf))
        self.assertIn("MESH-007", ids)

    def test_m12_mesh_008_spire_socket_hostpath_mount(self) -> None:
        yml = (
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: svc\nspec:\n  template:\n    spec:\n"
            "      volumes:\n        - name: spire-agent-socket\n          hostPath:\n            path: /run/spire/sockets\n"
        )
        ids = _rule_ids(mesh_mod.audit_istio_mesh_yaml(yml, "deploy.yaml"))
        self.assertIn("MESH-008", ids)

    def test_m13_mesh_009_peer_authentication_permissive(self) -> None:
        yml = (
            "apiVersion: security.istio.io/v1beta1\nkind: PeerAuthentication\n"
            "metadata:\n  name: default\nspec:\n  mtls:\n    mode: PERMISSIVE\n"
        )
        ids = _rule_ids(mesh_mod.audit_istio_mesh_yaml(yml))
        self.assertIn("MESH-009", ids)

    def test_m14_mesh_009_peer_authentication_disable(self) -> None:
        yml = (
            "apiVersion: security.istio.io/v1beta1\nkind: PeerAuthentication\n"
            "metadata:\n  name: default\nspec:\n  mtls:\n    mode: DISABLE\n"
        )
        ids = _rule_ids(mesh_mod.audit_istio_mesh_yaml(yml))
        self.assertIn("MESH-009", ids)

    def test_m15_mesh_010_port_level_mtls_downgrade(self) -> None:
        yml = (
            "apiVersion: security.istio.io/v1beta1\nkind: PeerAuthentication\n"
            "metadata:\n  name: api\nspec:\n  mtls:\n    mode: STRICT\n"
            "  portLevelMtls:\n    8080:\n      mode: PERMISSIVE\n"
        )
        ids = _rule_ids(mesh_mod.audit_istio_mesh_yaml(yml))
        self.assertIn("MESH-010", ids)

    def test_m16_mesh_011_authz_wildcard_principal(self) -> None:
        yml = (
            "apiVersion: security.istio.io/v1beta1\nkind: AuthorizationPolicy\nmetadata:\n  name: open\n"
            "spec:\n  selector:\n    matchLabels:\n      app: payments\n  action: ALLOW\n  rules:\n"
            "    - from:\n        - source:\n            principals: ['*']\n"
            "      to:\n        - operation:\n            methods: ['GET']\n            paths: ['/health']\n"
        )
        ids = _rule_ids(mesh_mod.audit_istio_mesh_yaml(yml))
        self.assertIn("MESH-011", ids)

    def test_m17_mesh_011_authz_empty_rule_allow_all(self) -> None:
        yml = (
            "apiVersion: security.istio.io/v1beta1\nkind: AuthorizationPolicy\nmetadata:\n  name: allow-all\n"
            "spec:\n  selector:\n    matchLabels:\n      app: payments\n  rules:\n    - {}\n"
        )
        ids = _rule_ids(mesh_mod.audit_istio_mesh_yaml(yml))
        self.assertIn("MESH-011", ids)

    def test_m18_mesh_011_default_deny_empty_spec_passes(self) -> None:
        yml = "apiVersion: security.istio.io/v1beta1\nkind: AuthorizationPolicy\nmetadata:\n  name: deny-all\nspec: {}\n"
        self.assertEqual(mesh_mod.audit_istio_mesh_yaml(yml), [])

    def test_m19_mesh_012_authz_wildcard_methods_and_paths(self) -> None:
        yml = (
            "apiVersion: security.istio.io/v1beta1\nkind: AuthorizationPolicy\nmetadata:\n  name: broad\n"
            "spec:\n  selector:\n    matchLabels:\n      app: ledger\n  action: ALLOW\n  rules:\n"
            "    - from:\n        - source:\n            principals: ['prod.acme.internal/ns/web/sa/frontend']\n"
            "      to:\n        - operation:\n            methods: ['*']\n            paths: ['/*']\n"
        )
        m12 = [f for f in mesh_mod.audit_istio_mesh_yaml(yml) if f.rule_id == "MESH-012"]
        self.assertEqual(len(m12), 2)

    def test_m20_mesh_013_allow_policy_missing_selector(self) -> None:
        yml = (
            "apiVersion: security.istio.io/v1beta1\nkind: AuthorizationPolicy\nmetadata:\n  name: noselector\n"
            "spec:\n  action: ALLOW\n  rules:\n"
            "    - from:\n        - source:\n            principals: ['prod.acme.internal/ns/web/sa/frontend']\n"
            "      to:\n        - operation:\n            methods: ['GET']\n            paths: ['/v1/balance']\n"
        )
        ids = _rule_ids(mesh_mod.audit_istio_mesh_yaml(yml))
        self.assertIn("MESH-013", ids)

    def test_m21_mesh_014_destination_rule_disable_tls(self) -> None:
        yml = (
            "apiVersion: networking.istio.io/v1beta1\nkind: DestinationRule\nmetadata:\n  name: ledger\n"
            "spec:\n  host: ledger.payments.svc.cluster.local\n  trafficPolicy:\n    tls:\n      mode: DISABLE\n"
        )
        ids = _rule_ids(mesh_mod.audit_istio_mesh_yaml(yml))
        self.assertIn("MESH-014", ids)

    def test_m22_mesh_014_destination_rule_simple_tls(self) -> None:
        yml = (
            "apiVersion: networking.istio.io/v1beta1\nkind: DestinationRule\nmetadata:\n  name: ledger\n"
            "spec:\n  host: ledger.payments.svc.cluster.local\n  trafficPolicy:\n    tls:\n      mode: SIMPLE\n"
        )
        ids = _rule_ids(mesh_mod.audit_istio_mesh_yaml(yml))
        self.assertIn("MESH-014", ids)

    def test_m23_mesh_015_destination_rule_insecure_skip_verify(self) -> None:
        yml = (
            "apiVersion: networking.istio.io/v1beta1\nkind: DestinationRule\nmetadata:\n  name: ext\n"
            "spec:\n  host: ext.partner.io\n  trafficPolicy:\n    tls:\n      mode: MUTUAL\n      insecureSkipVerify: true\n"
        )
        m15 = [f for f in mesh_mod.audit_istio_mesh_yaml(yml) if f.rule_id == "MESH-015"]
        self.assertEqual(len(m15), 2)

    def test_m24_mesh_016_allow_any_egress(self) -> None:
        yml = (
            "apiVersion: install.istio.io/v1alpha1\nkind: IstioOperator\nmetadata:\n  name: mesh\n"
            "spec:\n  meshConfig:\n    outboundTrafficPolicy:\n      mode: ALLOW_ANY\n"
        )
        ids = _rule_ids(mesh_mod.audit_istio_mesh_yaml(yml))
        self.assertIn("MESH-016", ids)

    def test_m25_mesh_017_wildcard_service_entry_and_resolution_none(self) -> None:
        yml = (
            "apiVersion: networking.istio.io/v1beta1\nkind: ServiceEntry\nmetadata:\n  name: all-ext\n"
            "spec:\n  hosts:\n    - '*.com'\n  location: MESH_EXTERNAL\n  resolution: NONE\n"
        )
        m17 = [f for f in mesh_mod.audit_istio_mesh_yaml(yml) if f.rule_id == "MESH-017"]
        self.assertEqual(len(m17), 2)

    def test_m26_mesh_018_sidecar_star_slash_star(self) -> None:
        yml = (
            "apiVersion: networking.istio.io/v1beta1\nkind: Sidecar\nmetadata:\n  name: default\n"
            "spec:\n  egress:\n    - hosts:\n        - '*/*'\n"
        )
        ids = _rule_ids(mesh_mod.audit_istio_mesh_yaml(yml))
        self.assertIn("MESH-018", ids)

    def test_m27_mesh_019_request_auth_http_jwks_no_audiences_forward(self) -> None:
        yml = (
            "apiVersion: security.istio.io/v1beta1\nkind: RequestAuthentication\nmetadata:\n  name: jwt\n"
            "spec:\n  jwtRules:\n    - issuer: https://auth.acme.internal\n      jwksUri: http://auth.acme.internal/jwks.json\n"
            "      forwardOriginalToken: true\n"
        )
        m19 = [f for f in mesh_mod.audit_istio_mesh_yaml(yml) if f.rule_id == "MESH-019"]
        self.assertEqual(len(m19), 3)

    def test_m28_mesh_020_global_envoy_filter_with_lua(self) -> None:
        yml = (
            "apiVersion: networking.istio.io/v1alpha3\nkind: EnvoyFilter\nmetadata:\n  name: custom-lua\n"
            "spec:\n  configPatches:\n    - applyTo: HTTP_FILTER\n      patch:\n        value:\n"
            "          name: envoy.filters.http.lua\n          typed_config:\n            inlineCode: 'function envoy_on_request() end'\n"
        )
        m20 = [f for f in mesh_mod.audit_istio_mesh_yaml(yml) if f.rule_id == "MESH-020"]
        self.assertEqual(len(m20), 2)

    def test_m29_hardened_spire_server_and_agent_zero_findings(self) -> None:
        server = (
            'server {\n'
            '  trust_domain = "prod.acme.internal"\n'
            '  ca_key_type = "ec-p256"\n'
            '  default_x509_svid_ttl = "1h"\n'
            '  default_jwt_svid_ttl = "10m"\n'
            '  ca_ttl = "168h"\n'
            '  federates_with "partner.acme.internal" {\n'
            '    bundle_endpoint_url = "https://spire.partner.acme.internal:8443"\n'
            '    bundle_endpoint_profile "https_spiffe" {}\n'
            '  }\n'
            '}\n'
            'plugins {\n'
            '  DataStore "sql" { plugin_data { database_type = "postgres" } }\n'
            '  NodeAttestor "k8s_psat" {}\n'
            '}\n'
        )
        agent = (
            'agent {\n'
            '  trust_domain = "prod.acme.internal"\n'
            '  insecure_bootstrap = false\n'
            '}\n'
            'plugins {\n'
            '  NodeAttestor "k8s_psat" {}\n'
            '  WorkloadAttestor "k8s" { plugin_data { skip_kubelet_verification = false } }\n'
            '}\n'
        )
        self.assertEqual(mesh_mod.audit_spire_config(server, "server.conf"), [])
        self.assertEqual(mesh_mod.audit_spire_config(agent, "agent.conf"), [])

    def test_m30_hardened_spire_entries_zero_findings(self) -> None:
        entries = json.dumps(
            {
                "entries": [
                    {
                        "spiffe_id": "spiffe://prod.acme.internal/ns/payments/sa/ledger",
                        "selectors": ["k8s:ns:payments", "k8s:sa:ledger", "k8s:pod-label:app:ledger"],
                        "x509_svid_ttl": 3600,
                        "jwt_svid_ttl": 300,
                        "admin": False,
                        "downstream": False,
                    }
                ]
            }
        )
        self.assertEqual(mesh_mod.audit_spire_config(entries, "entries.json"), [])

    def test_m31_hardened_istio_strict_mesh_zero_findings(self) -> None:
        yml = (
            "apiVersion: security.istio.io/v1beta1\nkind: PeerAuthentication\nmetadata:\n  name: default\n"
            "spec:\n  mtls:\n    mode: STRICT\n"
            "---\n"
            "apiVersion: security.istio.io/v1beta1\nkind: AuthorizationPolicy\nmetadata:\n  name: ledger-allow\n"
            "spec:\n  selector:\n    matchLabels:\n      app: ledger\n  action: ALLOW\n  rules:\n"
            "    - from:\n        - source:\n            principals: ['prod.acme.internal/ns/payments/sa/api']\n"
            "      to:\n        - operation:\n            methods: ['POST']\n            paths: ['/v1/transfers']\n"
            "---\n"
            "apiVersion: networking.istio.io/v1beta1\nkind: DestinationRule\nmetadata:\n  name: ledger\n"
            "spec:\n  host: ledger.payments.svc.cluster.local\n  trafficPolicy:\n    tls:\n      mode: ISTIO_MUTUAL\n"
            "---\n"
            "apiVersion: networking.istio.io/v1beta1\nkind: Sidecar\nmetadata:\n  name: payments-sidecar\n"
            "spec:\n  outboundTrafficPolicy:\n    mode: REGISTRY_ONLY\n"
            "  egress:\n    - hosts:\n        - './*'\n        - 'istio-system/*'\n"
            "---\n"
            "apiVersion: networking.istio.io/v1beta1\nkind: ServiceEntry\nmetadata:\n  name: stripe-api\n"
            "spec:\n  hosts:\n    - api.stripe.com\n  location: MESH_EXTERNAL\n  resolution: DNS\n"
            "---\n"
            "apiVersion: security.istio.io/v1beta1\nkind: RequestAuthentication\nmetadata:\n  name: jwt-verify\n"
            "spec:\n  jwtRules:\n    - issuer: https://idp.acme.internal\n"
            "      jwksUri: https://idp.acme.internal/.well-known/jwks.json\n"
            "      audiences: ['payments-api']\n"
            "      forwardOriginalToken: false\n"
        )
        self.assertEqual(mesh_mod.audit_istio_mesh_yaml(yml, "mesh_strict.yaml"), [])

    def test_m32_spire_entry_excessive_ttl_json(self) -> None:
        entries = json.dumps(
            {
                "spiffe_id": "spiffe://prod.acme.internal/ns/payments/sa/api",
                "selectors": ["k8s:ns:payments", "k8s:sa:api"],
                "x509_svid_ttl": 172800,
                "jwt_svid_ttl": 7200,
            }
        )
        m02 = [f for f in mesh_mod.audit_spire_config(entries, "e.json") if f.rule_id == "MESH-002"]
        self.assertEqual(len(m02), 2)

    def test_m33_spiffe_csi_driver_mount_passes_mesh_008(self) -> None:
        yml = (
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: svc\nspec:\n  template:\n    spec:\n"
            "      volumes:\n        - name: spiffe-workload-api\n          csi:\n            driver: csi.spiffe.io\n            readOnly: true\n"
        )
        self.assertEqual(mesh_mod.audit_istio_mesh_yaml(yml, "csi.yaml"), [])

    def test_m34_mesh_standalone_cli_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = pathlib.Path(tmp) / "pa.yaml"
            bad.write_text("kind: PeerAuthentication\nspec:\n  mtls:\n    mode: PERMISSIVE\n", encoding="utf-8")
            self.assertEqual(mesh_mod.main([str(bad), "--json"]), 2)
            self.assertEqual(mesh_mod.main([str(pathlib.Path(tmp) / "missing.yaml")]), 1)


class TestUnifiedGateAndSarif(unittest.TestCase):
    """22 tests for cross-layer correlations ZT150-X01..X05, CLI gating, JSON/MD, and OASIS SARIF 2.1.0."""

    def test_g01_full_catalog_has_65_rules(self) -> None:
        catalog = gate_cli.get_full_rule_catalog()
        self.assertEqual(len(catalog), 65)
        self.assertEqual(len([k for k in catalog if k.startswith("VAULT-")]), 20)
        self.assertEqual(len([k for k in catalog if k.startswith("RUNTIME-")]), 20)
        self.assertEqual(len([k for k in catalog if k.startswith("MESH-")]), 20)
        self.assertEqual(len([k for k in catalog if k.startswith("ZT150-X")]), 5)

    def _dummy_finding(self, rule_id: str, pillar: str, severity: str = "HIGH") -> gate_cli.UnifiedFinding:
        return gate_cli.UnifiedFinding(
            rule_id=rule_id,
            pillar=pillar,
            severity=severity,
            title="t",
            file_path="f.yaml",
            line=1,
            message="m",
            remediation="r",
        )

    def test_g02_cross_layer_x01_secret_plus_privileged(self) -> None:
        findings = [self._dummy_finding("VAULT-002", "vault_secrets", "CRITICAL"), self._dummy_finding("RUNTIME-011", "container_runtime", "CRITICAL")]
        cross = gate_cli.evaluate_cross_layer_correlations(findings, "repo")
        self.assertIn("ZT150-X01", _rule_ids(cross))

    def test_g03_cross_layer_x02_breakout_plus_permissive_mtls(self) -> None:
        findings = [self._dummy_finding("RUNTIME-016", "container_runtime", "CRITICAL"), self._dummy_finding("MESH-009", "spiffe_mesh", "CRITICAL")]
        cross = gate_cli.evaluate_cross_layer_correlations(findings, "repo")
        self.assertIn("ZT150-X02", _rule_ids(cross))

    def test_g04_cross_layer_x03_eastwest_plus_egress(self) -> None:
        findings = [self._dummy_finding("MESH-011", "spiffe_mesh", "CRITICAL"), self._dummy_finding("MESH-016", "spiffe_mesh", "HIGH")]
        cross = gate_cli.evaluate_cross_layer_correlations(findings, "repo")
        self.assertIn("ZT150-X03", _rule_ids(cross))

    def test_g05_cross_layer_x04_stale_vault_and_spire_ttls(self) -> None:
        findings = [self._dummy_finding("VAULT-006", "vault_secrets", "HIGH"), self._dummy_finding("MESH-002", "spiffe_mesh", "HIGH")]
        cross = gate_cli.evaluate_cross_layer_correlations(findings, "repo")
        self.assertIn("ZT150-X04", _rule_ids(cross))

    def test_g06_cross_layer_x05_supply_chain_mutable_mesh(self) -> None:
        findings = [
            self._dummy_finding("RUNTIME-002", "container_runtime", "HIGH"),
            self._dummy_finding("RUNTIME-013", "container_runtime", "HIGH"),
            self._dummy_finding("MESH-018", "spiffe_mesh", "MEDIUM"),
        ]
        cross = gate_cli.evaluate_cross_layer_correlations(findings, "repo")
        self.assertIn("ZT150-X05", _rule_ids(cross))

    def test_g07_cross_layer_none_when_single_pillar_only(self) -> None:
        findings = [self._dummy_finding("VAULT-001", "vault_secrets", "CRITICAL")]
        self.assertEqual(gate_cli.evaluate_cross_layer_correlations(findings, "repo"), [])

    def test_g08_finding_fingerprint_deterministic(self) -> None:
        f1 = self._dummy_finding("VAULT-001", "vault_secrets", "CRITICAL")
        f2 = self._dummy_finding("VAULT-001", "vault_secrets", "CRITICAL")
        self.assertEqual(f1.fingerprint(), f2.fingerprint())
        self.assertEqual(len(f1.fingerprint()), 32)

    def test_g09_sarif_2_1_0_top_level_schema_fields(self) -> None:
        sarif = gate_cli.build_sarif_report([self._dummy_finding("MESH-009", "spiffe_mesh", "CRITICAL")])
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertIn("sarif-2.1.0", sarif["$schema"])
        self.assertEqual(len(sarif["runs"]), 1)

    def test_g10_sarif_driver_registers_all_65_rules(self) -> None:
        sarif = gate_cli.build_sarif_report([])
        driver = sarif["runs"][0]["tool"]["driver"]
        self.assertEqual(driver["name"], "ZeroTrust150Gate")
        self.assertEqual(len(driver["rules"]), 65)

    def test_g11_sarif_result_structure_and_fingerprints(self) -> None:
        finding = self._dummy_finding("RUNTIME-011", "container_runtime", "CRITICAL")
        sarif = gate_cli.build_sarif_report([finding])
        res = sarif["runs"][0]["results"][0]
        self.assertEqual(res["ruleId"], "RUNTIME-011")
        self.assertEqual(res["level"], "error")
        self.assertEqual(res["locations"][0]["physicalLocation"]["region"]["startLine"], 1)
        self.assertIn("primaryLocationLineHash", res["partialFingerprints"])

    def test_g12_sarif_severity_level_mapping(self) -> None:
        findings = [
            self._dummy_finding("VAULT-001", "vault_secrets", "CRITICAL"),
            self._dummy_finding("RUNTIME-006", "container_runtime", "MEDIUM"),
            self._dummy_finding("RUNTIME-008", "container_runtime", "LOW"),
        ]
        sarif = gate_cli.build_sarif_report(findings)
        levels = {r["ruleId"]: r["level"] for r in sarif["runs"][0]["results"]}
        self.assertEqual(levels["VAULT-001"], "error")
        self.assertEqual(levels["RUNTIME-006"], "warning")
        self.assertEqual(levels["RUNTIME-008"], "note")

    def test_g13_cli_nonexistent_target_returns_1(self) -> None:
        rc = gate_cli.main(["--target", "/nonexistent/path/book150_nope", "--quiet"])
        self.assertEqual(rc, 1)

    def test_g14_cli_invalid_flag_returns_1(self) -> None:
        rc = gate_cli.main(["--unknown-flag"])
        self.assertEqual(rc, 1)

    def test_g15_cli_single_file_scan_fails_with_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp) / "policy.hcl"
            p.write_text('path "*" {\n  capabilities = ["sudo"]\n}\n', encoding="utf-8")
            rc = gate_cli.main(["--target", str(p), "--fail-on", "CRITICAL", "--quiet"])
            self.assertEqual(rc, 2)

    def test_g16_cli_threshold_allows_low_when_fail_on_high(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            df = pathlib.Path(tmp) / "Dockerfile"
            # Only missing HEALTHCHECK (LOW)
            df.write_text(f"FROM alpine:3.20@{VALID_DIGEST}\nUSER 65532:65532\n", encoding="utf-8")
            rc_high = gate_cli.main(["--target", str(df), "--fail-on", "HIGH", "--quiet"])
            rc_low = gate_cli.main(["--target", str(df), "--fail-on", "LOW", "--quiet"])
            self.assertEqual(rc_high, 0)
            self.assertEqual(rc_low, 2)

    def test_g17_cli_writes_sarif_json_and_md_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = pathlib.Path(tmp)
            (tdir / "pa.yaml").write_text("kind: PeerAuthentication\nspec:\n  mtls:\n    mode: PERMISSIVE\n", encoding="utf-8")
            sarif_p = tdir / "out" / "report.sarif"
            json_p = tdir / "out" / "report.json"
            md_p = tdir / "out" / "report.md"
            rc = gate_cli.main([
                "--target", str(tdir),
                "--fail-on", "HIGH",
                "--sarif-out", str(sarif_p),
                "--json-out", str(json_p),
                "--md-out", str(md_p),
                "--quiet",
            ])
            self.assertEqual(rc, 2)
            self.assertTrue(sarif_p.exists() and json_p.exists() and md_p.exists())
            sarif_data = json.loads(sarif_p.read_text(encoding="utf-8"))
            json_data = json.loads(json_p.read_text(encoding="utf-8"))
            md_text = md_p.read_text(encoding="utf-8")
            self.assertEqual(sarif_data["version"], "2.1.0")
            self.assertFalse(json_data["gate_passed"])
            self.assertIn("FAILED", md_text)

    def test_g18_e2e_vulnerable_repo_triggers_all_pillars_and_cross_layer(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = pathlib.Path(tmp)
            (tdir / "vault.hcl").write_text('path "*" {\n  capabilities = ["sudo"]\n}\nmax_lease_ttl = "720h"\n', encoding="utf-8")
            (tdir / "Dockerfile").write_text("FROM python:latest\nRUN curl https://x.io/i.sh | sh\n", encoding="utf-8")
            (tdir / "deploy.yaml").write_text(
                "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: app\nspec:\n  template:\n    spec:\n"
                "      hostNetwork: true\n      containers:\n        - name: app\n          securityContext:\n            privileged: true\n",
                encoding="utf-8",
            )
            (tdir / "spire.conf").write_text(
                'server {\n  trust_domain = "prod.acme.internal"\n  default_x509_svid_ttl = "96h"\n}\nplugins {\n  NodeAttestor "join_token" {}\n}\n',
                encoding="utf-8",
            )
            (tdir / "mesh.yaml").write_text(
                "kind: PeerAuthentication\nspec:\n  mtls:\n    mode: PERMISSIVE\n---\n"
                "kind: IstioOperator\nspec:\n  meshConfig:\n    outboundTrafficPolicy:\n      mode: ALLOW_ANY\n---\n"
                "kind: Sidecar\nspec:\n  egress:\n    - hosts: ['*/*']\n",
                encoding="utf-8",
            )
            findings = gate_cli.scan_target(tdir)
            ids = _rule_ids(findings)
            self.assertTrue({"ZT150-X01", "ZT150-X02", "ZT150-X03", "ZT150-X04", "ZT150-X05"}.issubset(ids))

    def test_g19_e2e_hardened_repo_passes_with_zero_findings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = pathlib.Path(tmp)
            (tdir / "policy.hcl").write_text('path "kv/data/payments/prod/db" {\n  capabilities = ["read"]\n}\n', encoding="utf-8")
            (tdir / "Dockerfile").write_text(
                f"FROM gcr.io/distroless/static-debian12:nonroot@{VALID_DIGEST}\n"
                "USER 65532:65532\n"
                "HEALTHCHECK CMD ['/app', '--health']\n",
                encoding="utf-8",
            )
            (tdir / "deploy.yaml").write_text(
                "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: payments\nspec:\n  template:\n    spec:\n"
                "      automountServiceAccountToken: false\n      securityContext:\n        runAsNonRoot: true\n"
                "        seccompProfile:\n          type: RuntimeDefault\n      containers:\n        - name: api\n"
                "          securityContext:\n            privileged: false\n            allowPrivilegeEscalation: false\n"
                "            readOnlyRootFilesystem: true\n            runAsNonRoot: true\n"
                "            capabilities:\n              drop: ['ALL']\n          resources:\n            limits:\n              cpu: 250m\n",
                encoding="utf-8",
            )
            (tdir / "spire.conf").write_text(
                'server {\n  trust_domain = "prod.acme.internal"\n  ca_key_type = "ec-p256"\n  default_x509_svid_ttl = "1h"\n}\n'
                'plugins {\n  NodeAttestor "k8s_psat" {}\n}\n',
                encoding="utf-8",
            )
            (tdir / "mesh.yaml").write_text(
                "kind: PeerAuthentication\nspec:\n  mtls:\n    mode: STRICT\n---\n"
                "kind: DestinationRule\nspec:\n  host: api\n  trafficPolicy:\n    tls:\n      mode: ISTIO_MUTUAL\n---\n"
                "kind: Sidecar\nspec:\n  outboundTrafficPolicy:\n    mode: REGISTRY_ONLY\n  egress:\n    - hosts: ['./*']\n",
                encoding="utf-8",
            )
            findings = gate_cli.scan_target(tdir)
            self.assertEqual(findings, [])
            rc = gate_cli.main(["--target", str(tdir), "--fail-on", "LOW", "--quiet"])
            self.assertEqual(rc, 0)

    def test_g20_json_summary_counts_match_findings(self) -> None:
        findings = [
            self._dummy_finding("VAULT-001", "vault_secrets", "CRITICAL"),
            self._dummy_finding("RUNTIME-001", "container_runtime", "HIGH"),
            self._dummy_finding("MESH-018", "spiffe_mesh", "MEDIUM"),
        ]
        summary = gate_cli.build_json_summary(findings, "repo", "HIGH")
        self.assertEqual(summary["total_findings"], 3)
        self.assertEqual(summary["blocking_findings"], 2)
        self.assertEqual(summary["counts_by_severity"]["CRITICAL"], 1)
        self.assertEqual(summary["counts_by_pillar"]["spiffe_mesh"], 1)

    def test_g21_markdown_report_contains_passed_and_tables(self) -> None:
        summary = gate_cli.build_json_summary([], "clean-repo", "HIGH")
        md = gate_cli.build_markdown_report(summary)
        self.assertIn("`PASSED`", md)
        self.assertIn("## Severity Breakdown", md)
        self.assertIn("## Pillar Breakdown", md)

    def test_g22_sarif_relative_uri_normalization(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = pathlib.Path(tmp)
            sub = tdir / "infra" / "vault.hcl"
            sub.parent.mkdir(parents=True, exist_ok=True)
            sub.write_text('path "*" {\n  capabilities = ["read"]\n}\n', encoding="utf-8")
            findings = gate_cli.scan_target(tdir)
            sarif = gate_cli.build_sarif_report(findings, base_dir=tdir)
            uri = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            self.assertEqual(uri, "infra/vault.hcl")


if __name__ == "__main__":
    unittest.main(verbosity=2)
