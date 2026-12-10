#!/usr/bin/env python3
"""
Deterministic Zero-Bytecode Verification Suite (225+ Independent Unit Tests)
============================================================================
Verifies:
  - AST pure Python 3.11+ standard-library compliance across all suite modules
  - Zero bytecode artifact footprint (PYC_COUNT = 0)
  - Shared zero-dependency YAML/JSON/Properties parser correctness
  - Pillar I  (AFW-001..AFW-015): Positive & Negative fixtures + CLI
  - Pillar II (TMP-001..TMP-015): Positive & Negative fixtures + CLI
  - Pillar III (LKH-001..LKH-015): Positive & Negative fixtures + CLI
  - Pillar IV (DPS-KC01..DPS-KC06): Boolean Kill-Chain correlators, OASIS
    SARIF 2.1.0 schema (51 rule IDs), Fail-Closed CLI Gate, and end-to-end
    multi-plane repository audits.

Run with:
  PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_data_platform_security_suite.py
"""

from __future__ import annotations

import ast
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Iterable, Set

SUITE_DIR = Path(__file__).resolve().parent
if str(SUITE_DIR) not in sys.path:
    sys.path.insert(0, str(SUITE_DIR))

import airflow_dag_security_auditor as afw
import spark_iceberg_trino_acl_auditor as lkh
import temporal_workflow_security_auditor as tmp
import unified_data_platform_sarif_gate as gate


def _rule_ids(findings: Iterable[afw.Finding]) -> Set[str]:
    return {f.rule_id for f in findings}


# ===========================================================================
# 1. Supply-Chain Purity, Zero-Bytecode, and Shared Parser Tests (18 tests)
# ===========================================================================


class TestPurityAndParsers(unittest.TestCase):
    MODULES = [
        "airflow_dag_security_auditor.py",
        "temporal_workflow_security_auditor.py",
        "spark_iceberg_trino_acl_auditor.py",
        "unified_data_platform_sarif_gate.py",
        "test_data_platform_security_suite.py",
    ]
    LOCAL_MODULES = {m[:-3] for m in MODULES}

    def _assert_stdlib_only(self, filename: str) -> None:
        source = (SUITE_DIR / filename).read_text(encoding="utf-8")
        tree = ast.parse(source, filename=filename)
        stdlib = set(sys.stdlib_module_names)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root = alias.name.split(".")[0]
                    self.assertIn(
                        root,
                        stdlib | self.LOCAL_MODULES,
                        f"Non-stdlib import `{root}` in {filename}",
                    )
            elif isinstance(node, ast.ImportFrom) and node.module:
                root = node.module.split(".")[0]
                self.assertIn(
                    root,
                    stdlib | self.LOCAL_MODULES,
                    f"Non-stdlib from-import `{root}` in {filename}",
                )

    def test_ast_stdlib_purity_airflow_module(self) -> None:
        self._assert_stdlib_only("airflow_dag_security_auditor.py")

    def test_ast_stdlib_purity_temporal_module(self) -> None:
        self._assert_stdlib_only("temporal_workflow_security_auditor.py")

    def test_ast_stdlib_purity_lakehouse_module(self) -> None:
        self._assert_stdlib_only("spark_iceberg_trino_acl_auditor.py")

    def test_ast_stdlib_purity_unified_gate_module(self) -> None:
        self._assert_stdlib_only("unified_data_platform_sarif_gate.py")

    def test_ast_stdlib_purity_test_suite_module(self) -> None:
        self._assert_stdlib_only("test_data_platform_security_suite.py")

    def test_zero_bytecode_artifacts_in_suite_dir(self) -> None:
        pyc_files = list(SUITE_DIR.rglob("*.pyc"))
        pycache_dirs = [p for p in SUITE_DIR.rglob("__pycache__") if p.is_dir()]
        self.assertEqual(len(pyc_files), 0, f"Unexpected .pyc files: {pyc_files}")
        self.assertEqual(len(pycache_dirs), 0, f"Unexpected __pycache__: {pycache_dirs}")

    def test_rule_catalog_counts_45_plus_6_equals_51(self) -> None:
        self.assertEqual(len(afw.AIRFLOW_RULES), 15)
        self.assertEqual(len(tmp.TEMPORAL_RULES), 15)
        self.assertEqual(len(lkh.LAKEHOUSE_RULES), 15)
        self.assertEqual(len(gate.KILL_CHAIN_SPECS), 6)
        self.assertEqual(len(gate.all_rule_specs()), 51)

    def test_all_51_rules_have_6_compliance_frameworks(self) -> None:
        expected_fw = {"SOC2", "ISO27001", "HIPAA", "GDPR", "PCI-DSS", "NIST-800-53"}
        for rid, spec in gate.all_rule_specs().items():
            self.assertEqual(set(spec.compliance.keys()), expected_fw, f"{rid} missing framework")
            self.assertTrue(spec.cwe.startswith("CWE-"), f"{rid} missing CWE")
            self.assertTrue(len(spec.remediation) > 20, f"{rid} short remediation")

    def test_yaml_parser_nested_dicts_and_lists(self) -> None:
        doc = """
global:
  tls:
    frontend:
      server:
        requireClientAuth: true
        clientCaFiles: ["/etc/ca.pem", "/etc/ca2.pem"]
"""
        parsed = afw.parse_simple_yaml_documents(doc)
        self.assertEqual(len(parsed), 1)
        srv = parsed[0]["global"]["tls"]["frontend"]["server"]
        self.assertTrue(srv["requireClientAuth"])
        self.assertEqual(srv["clientCaFiles"], ["/etc/ca.pem", "/etc/ca2.pem"])

    def test_yaml_parser_multi_document_stream(self) -> None:
        raw = "kind: DocOne\nflag: true\n---\nkind: DocTwo\ncount: 42\n"
        docs = afw.parse_simple_yaml_documents(raw)
        self.assertEqual(len(docs), 2)
        self.assertEqual(docs[0]["kind"], "DocOne")
        self.assertEqual(docs[1]["count"], 42)

    def test_yaml_parser_json_passthrough(self) -> None:
        docs = afw.parse_simple_yaml_documents('{"catalogs": [{"allow": "all"}]}')
        self.assertEqual(docs[0]["catalogs"][0]["allow"], "all")

    def test_yaml_parser_inline_comments_preserved_in_quotes(self) -> None:
        docs = afw.parse_simple_yaml_documents('url: "https://example.com/#frag" # trailing\n')
        self.assertEqual(docs[0]["url"], "https://example.com/#frag")

    def test_yaml_parser_list_of_dicts(self) -> None:
        raw = "tables:\n  - user: analyst\n    table: customers\n    filter: tenant_id = 1\n"
        docs = afw.parse_simple_yaml_documents(raw)
        self.assertEqual(docs[0]["tables"][0]["table"], "customers")
        self.assertEqual(docs[0]["tables"][0]["filter"], "tenant_id = 1")

    def test_yaml_parser_empty_input(self) -> None:
        self.assertEqual(afw.parse_simple_yaml_documents("   \n# comment only\n"), [])

    def test_properties_parser_equals_and_whitespace(self) -> None:
        raw = """
# comment
spark.authenticate true
spark.network.crypto.enabled=true
export AIRFLOW__CORE__FERNET_KEY=abc123
"""
        props = afw.parse_key_value_properties(raw)
        self.assertEqual(props["spark.authenticate"][0], "true")
        self.assertEqual(props["spark.network.crypto.enabled"][0], "true")
        self.assertEqual(props["AIRFLOW__CORE__FERNET_KEY"][0], "abc123")

    def test_walk_dict_paths_nested(self) -> None:
        paths = dict(afw.walk_dict_paths({"a": {"b": [10, {"c": "ok"}]}}))
        self.assertEqual(paths["a.b[0]"], 10)
        self.assertEqual(paths["a.b[1].c"], "ok")

    def test_finding_to_dict_serializable(self) -> None:
        f = afw._make_finding("AFW-001", "dag.py", 12, "msg", "ev")
        d = f.to_dict()
        self.assertEqual(d["rule_id"], "AFW-001")
        self.assertEqual(json.loads(json.dumps(d))["line"], 12)

    def test_product_alignment_identifiers_present(self) -> None:
        self.assertIn("LS-127", afw.AIRFLOW_RULES["AFW-001"].product)
        self.assertIn("tool_277", tmp.TEMPORAL_RULES["TMP-001"].product)
        self.assertIn("LS-129", lkh.LAKEHOUSE_RULES["LKH-001"].product)
        self.assertIn("tool_279", lkh.LAKEHOUSE_RULES["LKH-010"].product)
        self.assertIn("LS-115 ($799)", gate.KILL_CHAIN_SPECS["DPS-KC01"].product)


# ===========================================================================
# 2. Pillar I: Apache Airflow Auditor Tests AFW-001..AFW-015 (62 tests)
# ===========================================================================


class TestAirflowAuditor(unittest.TestCase):
    # AFW-001
    def test_afw_001_bash_jinja_dag_run_conf_flagged(self) -> None:
        code = '''
from airflow.operators.bash import BashOperator
t = BashOperator(task_id="t1", bash_command="echo {{ dag_run.conf['cmd'] }}")
'''
        self.assertIn("AFW-001", _rule_ids(afw.audit_airflow_python(code, "dag.py")))

    def test_afw_001_bash_jinja_params_flagged(self) -> None:
        code = '''
from airflow.operators.bash import BashOperator
t = BashOperator(task_id="t1", bash_command="ls {{ params.target_dir }}")
'''
        self.assertIn("AFW-001", _rule_ids(afw.audit_airflow_python(code, "dag.py")))

    def test_afw_001_bash_fstring_flagged(self) -> None:
        code = '''
from airflow.operators.bash import BashOperator
user_arg = "x"
t = BashOperator(task_id="t1", bash_command=f"python run.py {user_arg}")
'''
        self.assertIn("AFW-001", _rule_ids(afw.audit_airflow_python(code, "dag.py")))

    def test_afw_001_bash_concat_flagged(self) -> None:
        code = '''
from airflow.operators.bash import BashOperator
arg = "foo"
t = BashOperator(task_id="t1", bash_command="echo " + arg)
'''
        self.assertIn("AFW-001", _rule_ids(afw.audit_airflow_python(code, "dag.py")))

    def test_afw_001_bash_safe_env_var_clean(self) -> None:
        code = '''
from airflow.operators.bash import BashOperator
t = BashOperator(
    task_id="safe",
    bash_command='echo "$SAFE_ARG"',
    env={"SAFE_ARG": "{{ dag_run.conf.get('arg', '') }}"},
)
'''
        self.assertNotIn("AFW-001", _rule_ids(afw.audit_airflow_python(code, "dag.py")))

    # AFW-002
    def test_afw_002_eval_flagged(self) -> None:
        code = 'from airflow import DAG\nx = eval("1+1")\n'
        self.assertIn("AFW-002", _rule_ids(afw.audit_airflow_python(code, "dag.py")))

    def test_afw_002_exec_flagged(self) -> None:
        code = 'from airflow import DAG\nexec("import os")\n'
        self.assertIn("AFW-002", _rule_ids(afw.audit_airflow_python(code, "dag.py")))

    def test_afw_002_os_system_flagged(self) -> None:
        code = 'import os\nfrom airflow import DAG\nos.system("id")\n'
        self.assertIn("AFW-002", _rule_ids(afw.audit_airflow_python(code, "dag.py")))

    def test_afw_002_subprocess_shell_true_flagged(self) -> None:
        code = 'import subprocess\nfrom airflow import DAG\nsubprocess.run("ls -la", shell=True)\n'
        self.assertIn("AFW-002", _rule_ids(afw.audit_airflow_python(code, "dag.py")))

    def test_afw_002_subprocess_shell_false_clean(self) -> None:
        code = 'import subprocess\nfrom airflow import DAG\nsubprocess.run(["ls", "-la"], shell=False, check=True)\n'
        self.assertNotIn("AFW-002", _rule_ids(afw.audit_airflow_python(code, "dag.py")))

    def test_afw_002_syntax_error_flagged(self) -> None:
        code = 'from airflow import DAG\ndef broken(:\n'
        self.assertIn("AFW-002", _rule_ids(afw.audit_airflow_python(code, "dag.py")))

    # AFW-003
    def test_afw_003_aws_key_literal_flagged(self) -> None:
        code = 'from airflow import DAG\nKEY = "' + 'AKIA' + 'IOSFODNN7EXAMPLE"\n'
        self.assertIn("AFW-003", _rule_ids(afw.audit_airflow_python(code, "dag.py")))

    def test_afw_003_inline_connection_password_flagged(self) -> None:
        code = 'from airflow.models import Connection\nc = Connection(conn_id="pg", password="SuperSecretPassword123")\n'
        self.assertIn("AFW-003", _rule_ids(afw.audit_airflow_python(code, "dag.py")))

    def test_afw_003_connection_uri_credentials_flagged(self) -> None:
        code = 'from airflow.models import Connection\nc = Connection(conn_id="pg", uri="postgresql://admin:hunter2@db:5432/prod")\n'
        self.assertIn("AFW-003", _rule_ids(afw.audit_airflow_python(code, "dag.py")))

    def test_afw_003_cfg_sqlalchemy_plaintext_password_flagged(self) -> None:
        cfg = "[database]\nsql_alchemy_conn = postgresql+psycopg2://airflow:MyPlainPass99@pg.internal:5432/airflow?sslmode=verify-full\n"
        self.assertIn("AFW-003", _rule_ids(afw.audit_airflow_config(cfg, "airflow.cfg")))

    def test_afw_003_safe_env_lookup_clean(self) -> None:
        code = 'import os\nfrom airflow import DAG\npassword = os.getenv("DB_PASSWORD")\n'
        self.assertNotIn("AFW-003", _rule_ids(afw.audit_airflow_python(code, "dag.py")))

    # AFW-004
    def test_afw_004_weak_fernet_key_flagged(self) -> None:
        cfg = "[core]\nfernet_key = changeme\n"
        self.assertIn("AFW-004", _rule_ids(afw.audit_airflow_config(cfg, "airflow.cfg")))

    def test_afw_004_missing_fernet_key_in_core_flagged(self) -> None:
        cfg = "[core]\nload_examples = False\n"
        self.assertIn("AFW-004", _rule_ids(afw.audit_airflow_config(cfg, "airflow.cfg")))

    def test_afw_004_strong_fernet_key_clean(self) -> None:
        cfg = "[core]\nfernet_key = Z2J4cTJxZ3Z4cTJxZ3Z4cTJxZ3Z4cTJxZ3Z4cTJxZ3Y=\nload_examples = False\n"
        self.assertNotIn("AFW-004", _rule_ids(afw.audit_airflow_config(cfg, "airflow.cfg")))

    def test_afw_004_env_placeholder_fernet_key_clean(self) -> None:
        cfg = "[core]\nfernet_key = ${AIRFLOW_FERNET_KEY}\n"
        self.assertNotIn("AFW-004", _rule_ids(afw.audit_airflow_config(cfg, "airflow.cfg")))

    # AFW-005
    def test_afw_005_expose_config_true_flagged(self) -> None:
        cfg = "[webserver]\nexpose_config = True\n"
        self.assertIn("AFW-005", _rule_ids(afw.audit_airflow_config(cfg, "airflow.cfg")))

    def test_afw_005_expose_hostname_true_flagged(self) -> None:
        cfg = "[webserver]\nexpose_hostname = True\n"
        self.assertIn("AFW-005", _rule_ids(afw.audit_airflow_config(cfg, "airflow.cfg")))

    def test_afw_005_expose_stacktrace_true_flagged(self) -> None:
        cfg = "[webserver]\nexpose_stacktrace = True\n"
        self.assertIn("AFW-005", _rule_ids(afw.audit_airflow_config(cfg, "airflow.cfg")))

    def test_afw_005_expose_disabled_clean(self) -> None:
        cfg = "[webserver]\nexpose_config = False\nexpose_hostname = False\nexpose_stacktrace = False\n"
        self.assertNotIn("AFW-005", _rule_ids(afw.audit_airflow_config(cfg, "airflow.cfg")))

    # AFW-006
    def test_afw_006_default_auth_backend_flagged(self) -> None:
        cfg = "[api]\nauth_backends = airflow.api.auth.backend.default\n"
        self.assertIn("AFW-006", _rule_ids(afw.audit_airflow_config(cfg, "airflow.cfg")))

    def test_afw_006_rbac_false_flagged(self) -> None:
        cfg = "[webserver]\nrbac = False\n"
        self.assertIn("AFW-006", _rule_ids(afw.audit_airflow_config(cfg, "airflow.cfg")))

    def test_afw_006_public_admin_role_flagged(self) -> None:
        cfg = "[webserver]\nAUTH_ROLE_PUBLIC = Admin\n"
        self.assertIn("AFW-006", _rule_ids(afw.audit_airflow_config(cfg, "airflow.cfg")))

    def test_afw_006_session_rbac_clean(self) -> None:
        cfg = "[api]\nauth_backends = airflow.api.auth.backend.session\n[webserver]\nrbac = True\nauthenticate = True\n"
        self.assertNotIn("AFW-006", _rule_ids(afw.audit_airflow_config(cfg, "airflow.cfg")))

    # AFW-007
    def test_afw_007_default_flask_secret_key_flagged(self) -> None:
        cfg = "[webserver]\nsecret_key = temporary_key\n"
        self.assertIn("AFW-007", _rule_ids(afw.audit_airflow_config(cfg, "airflow.cfg")))

    def test_afw_007_short_flask_secret_key_flagged(self) -> None:
        cfg = "[webserver]\nsecret_key = shortkey123\n"
        self.assertIn("AFW-007", _rule_ids(afw.audit_airflow_config(cfg, "airflow.cfg")))

    def test_afw_007_strong_flask_secret_key_clean(self) -> None:
        cfg = "[webserver]\nsecret_key = 9f8e7d6c5b4a39281716151413121110aabbccddeeff00112233445566778899\n"
        self.assertNotIn("AFW-007", _rule_ids(afw.audit_airflow_config(cfg, "airflow.cfg")))

    # AFW-008
    def test_afw_008_pickle_loads_flagged(self) -> None:
        code = "import pickle\nfrom airflow import DAG\ndef f(b): return pickle.loads(b)\n"
        self.assertIn("AFW-008", _rule_ids(afw.audit_airflow_python(code, "dag.py")))

    def test_afw_008_yaml_load_without_safeloader_flagged(self) -> None:
        code = "import yaml\nfrom airflow import DAG\ndef f(s): return yaml.load(s)\n"
        self.assertIn("AFW-008", _rule_ids(afw.audit_airflow_python(code, "dag.py")))

    def test_afw_008_yaml_load_with_safeloader_clean(self) -> None:
        code = "import yaml\nfrom airflow import DAG\ndef f(s): return yaml.load(s, Loader=yaml.SafeLoader)\n"
        self.assertNotIn("AFW-008", _rule_ids(afw.audit_airflow_python(code, "dag.py")))

    def test_afw_008_cfg_xcom_pickling_true_flagged(self) -> None:
        cfg = "[core]\nfernet_key = ${KEY}\nenable_xcom_pickling = True\n"
        self.assertIn("AFW-008", _rule_ids(afw.audit_airflow_config(cfg, "airflow.cfg")))

    def test_afw_008_cfg_xcom_pickling_false_clean(self) -> None:
        cfg = "[core]\nfernet_key = ${KEY}\nenable_xcom_pickling = False\n"
        self.assertNotIn("AFW-008", _rule_ids(afw.audit_airflow_config(cfg, "airflow.cfg")))

    # AFW-009
    def test_afw_009_xcom_push_password_flagged(self) -> None:
        code = 'from airflow import DAG\ndef t(ti): ti.xcom_push(key="db_password", value=val)\n'
        self.assertIn("AFW-009", _rule_ids(afw.audit_airflow_python(code, "dag.py")))

    def test_afw_009_xcom_push_ssn_flagged(self) -> None:
        code = 'from airflow import DAG\ndef t(ti): ti.xcom_push(key="payload", value=customer_ssn)\n'
        self.assertIn("AFW-009", _rule_ids(afw.audit_airflow_python(code, "dag.py")))

    def test_afw_009_xcom_push_safe_s3_uri_clean(self) -> None:
        code = 'from airflow import DAG\ndef t(ti): ti.xcom_push(key="artifact_uri", value="s3://kms-bucket/run-1.parquet")\n'
        self.assertNotIn("AFW-009", _rule_ids(afw.audit_airflow_python(code, "dag.py")))

    # AFW-010
    def test_afw_010_k8s_pod_privileged_flagged(self) -> None:
        code = '''
from airflow.providers.cncf.kubernetes.operators.pod import KubernetesPodOperator
sc = V1SecurityContext(privileged=True, run_as_user=0)
'''
        self.assertIn("AFW-010", _rule_ids(afw.audit_airflow_python(code, "dag.py")))

    def test_afw_010_k8s_pod_hostpath_docker_sock_flagged(self) -> None:
        code = '''
from airflow.providers.cncf.kubernetes.operators.pod import KubernetesPodOperator
vol = V1HostPathVolumeSource(path="/var/run/docker.sock")
'''
        self.assertIn("AFW-010", _rule_ids(afw.audit_airflow_python(code, "dag.py")))

    def test_afw_010_k8s_pod_override_root_flagged(self) -> None:
        code = '''
from airflow.providers.cncf.kubernetes.operators.pod import KubernetesPodOperator
t = KubernetesPodOperator(task_id="x", container_security_context={"privileged": True, "runAsUser": 0})
'''
        self.assertIn("AFW-010", _rule_ids(afw.audit_airflow_python(code, "dag.py")))

    def test_afw_010_k8s_pod_non_root_clean(self) -> None:
        code = '''
from airflow.providers.cncf.kubernetes.operators.pod import KubernetesPodOperator
sc = V1SecurityContext(privileged=False, allow_privilege_escalation=False, run_as_user=10001)
'''
        self.assertNotIn("AFW-010", _rule_ids(afw.audit_airflow_python(code, "dag.py")))

    # AFW-011
    def test_afw_011_sql_alchemy_sslmode_disable_flagged(self) -> None:
        cfg = "[database]\nsql_alchemy_conn = postgresql://pg.internal:5432/airflow?sslmode=disable\n"
        self.assertIn("AFW-011", _rule_ids(afw.audit_airflow_config(cfg, "airflow.cfg")))

    def test_afw_011_empty_secrets_backend_flagged(self) -> None:
        cfg = "[core]\nfernet_key = ${KEY}\n[secrets]\nbackend =\n"
        self.assertIn("AFW-011", _rule_ids(afw.audit_airflow_config(cfg, "airflow.cfg")))

    def test_afw_011_tls_verify_full_and_vault_clean(self) -> None:
        cfg = (
            "[database]\nsql_alchemy_conn = postgresql://${PG_USER}@pg.internal:5432/airflow?sslmode=verify-full\n"
            "[secrets]\nbackend = airflow.providers.hashicorp.secrets.vault.VaultBackend\n"
        )
        self.assertNotIn("AFW-011", _rule_ids(afw.audit_airflow_config(cfg, "airflow.cfg")))

    # AFW-012
    def test_afw_012_catchup_true_flagged(self) -> None:
        code = 'from airflow import DAG\nwith DAG("d", catchup=True, max_active_runs=2, dagrun_timeout=60): pass\n'
        self.assertIn("AFW-012", _rule_ids(afw.audit_airflow_python(code, "dag.py")))

    def test_afw_012_excessive_max_active_runs_flagged(self) -> None:
        code = 'from airflow import DAG\nwith DAG("d", catchup=False, max_active_runs=100, dagrun_timeout=60): pass\n'
        self.assertIn("AFW-012", _rule_ids(afw.audit_airflow_python(code, "dag.py")))

    def test_afw_012_missing_timeout_flagged(self) -> None:
        code = 'from airflow import DAG\nwith DAG("d", catchup=False, max_active_runs=2): pass\n'
        self.assertIn("AFW-012", _rule_ids(afw.audit_airflow_python(code, "dag.py")))

    def test_afw_012_hardened_dag_bounds_clean(self) -> None:
        code = 'from airflow import DAG\nwith DAG("d", catchup=False, max_active_runs=4, dagrun_timeout=3600): pass\n'
        self.assertNotIn("AFW-012", _rule_ids(afw.audit_airflow_python(code, "dag.py")))

    # AFW-013
    def test_afw_013_ssh_no_host_key_check_flagged(self) -> None:
        code = 'from airflow.providers.ssh.operators.ssh import SSHOperator\nt = SSHOperator(task_id="s", no_host_key_check=True)\n'
        self.assertIn("AFW-013", _rule_ids(afw.audit_airflow_python(code, "dag.py")))

    def test_afw_013_http_verify_false_flagged(self) -> None:
        code = 'from airflow.providers.http.operators.http import HttpOperator\nt = HttpOperator(task_id="h", extra_options={"verify": False})\n'
        self.assertIn("AFW-013", _rule_ids(afw.audit_airflow_python(code, "dag.py")))

    def test_afw_013_plaintext_http_url_flagged(self) -> None:
        code = 'import requests\nfrom airflow import DAG\nrequests.get("http://api.external.corp/v1/data")\n'
        self.assertIn("AFW-013", _rule_ids(afw.audit_airflow_python(code, "dag.py")))

    def test_afw_013_https_verified_clean(self) -> None:
        code = 'import requests\nfrom airflow import DAG\nrequests.get("https://api.external.corp/v1/data", verify=True)\n'
        self.assertNotIn("AFW-013", _rule_ids(afw.audit_airflow_python(code, "dag.py")))

    # AFW-014
    def test_afw_014_public_can_edit_access_control_flagged(self) -> None:
        code = 'from airflow import DAG\nwith DAG("d", catchup=False, dagrun_timeout=60, access_control={"Public": {"can_edit", "can_read"}}): pass\n'
        self.assertIn("AFW-014", _rule_ids(afw.audit_airflow_python(code, "dag.py")))

    def test_afw_014_cfg_load_examples_true_flagged(self) -> None:
        cfg = "[core]\nfernet_key = ${KEY}\nload_examples = True\n"
        self.assertIn("AFW-014", _rule_ids(afw.audit_airflow_config(cfg, "airflow.cfg")))

    def test_afw_014_scoped_team_rbac_clean(self) -> None:
        code = 'from airflow import DAG\nwith DAG("d", catchup=False, dagrun_timeout=60, access_control={"DataEngTeam": {"can_read", "can_edit"}}): pass\n'
        self.assertNotIn("AFW-014", _rule_ids(afw.audit_airflow_python(code, "dag.py")))

    # AFW-015
    def test_afw_015_virtualenv_unpinned_requirements_flagged(self) -> None:
        code = 'from airflow.operators.python import PythonVirtualenvOperator\nt = PythonVirtualenvOperator(task_id="v", requirements=["pandas", "requests>=2.0"])\n'
        self.assertIn("AFW-015", _rule_ids(afw.audit_airflow_python(code, "dag.py")))

    def test_afw_015_virtualenv_http_index_flagged(self) -> None:
        code = 'from airflow.operators.python import PythonVirtualenvOperator\nt = PythonVirtualenvOperator(task_id="v", requirements=["pandas==2.2.2"], index_urls=["http://pypi.internal/simple"])\n'
        self.assertIn("AFW-015", _rule_ids(afw.audit_airflow_python(code, "dag.py")))

    def test_afw_015_virtualenv_pinned_https_clean(self) -> None:
        code = 'from airflow.operators.python import PythonVirtualenvOperator\nt = PythonVirtualenvOperator(task_id="v", requirements=["pandas==2.2.2"], index_urls=["https://pypi.internal/simple"])\n'
        self.assertNotIn("AFW-015", _rule_ids(afw.audit_airflow_python(code, "dag.py")))

    # Non-Airflow & CLI
    def test_airflow_ignores_unrelated_python_file(self) -> None:
        self.assertEqual(afw.audit_airflow_python("x = 1 + 2\n", "utils.py"), [])

    def test_airflow_cli_missing_target_returns_2(self) -> None:
        err = io.StringIO()
        with redirect_stderr(err):
            rc = afw.main(["--target", "/nonexistent/airflow/path"])
        self.assertEqual(rc, 2)


# ===========================================================================
# 3. Pillar II: Temporal Workflow Auditor Tests TMP-001..TMP-015 (60 tests)
# ===========================================================================


class TestTemporalAuditor(unittest.TestCase):
    # TMP-001
    def test_tmp_001_missing_global_tls_flagged(self) -> None:
        cfg = "global:\n  membership:\n    maxJoinDuration: 30s\nservices:\n  frontend:\n    rpc:\n      grpcPort: 7233\n"
        self.assertIn("TMP-001", _rule_ids(tmp.audit_temporal_config(cfg, "temporal.yaml")))

    def test_tmp_001_frontend_require_client_auth_false_flagged(self) -> None:
        cfg = """
global:
  tls:
    frontend:
      server:
        certFile: /etc/certs/frontend.pem
        requireClientAuth: false
    internode:
      server:
        certFile: /etc/certs/node.pem
        requireClientAuth: true
"""
        self.assertIn("TMP-001", _rule_ids(tmp.audit_temporal_config(cfg, "temporal.yaml")))

    def test_tmp_001_frontend_mtls_enabled_clean(self) -> None:
        cfg = """
global:
  tls:
    frontend:
      server:
        certFile: /etc/certs/frontend.pem
        requireClientAuth: true
    internode:
      server:
        certFile: /etc/certs/node.pem
        requireClientAuth: true
"""
        self.assertNotIn("TMP-001", _rule_ids(tmp.audit_temporal_config(cfg, "temporal.yaml")))

    # TMP-002
    def test_tmp_002_missing_internode_tls_flagged(self) -> None:
        cfg = """
global:
  tls:
    frontend:
      server:
        certFile: /etc/certs/frontend.pem
        requireClientAuth: true
"""
        self.assertIn("TMP-002", _rule_ids(tmp.audit_temporal_config(cfg, "temporal.yaml")))

    def test_tmp_002_internode_client_auth_false_flagged(self) -> None:
        cfg = """
global:
  tls:
    frontend:
      server:
        certFile: /etc/certs/frontend.pem
        requireClientAuth: true
    internode:
      server:
        certFile: /etc/certs/node.pem
        requireClientAuth: false
"""
        self.assertIn("TMP-002", _rule_ids(tmp.audit_temporal_config(cfg, "temporal.yaml")))

    def test_tmp_002_internode_mtls_enabled_clean(self) -> None:
        cfg = """
global:
  tls:
    internode:
      server:
        certFile: /etc/certs/node.pem
        requireClientAuth: true
    frontend:
      server:
        certFile: /etc/certs/frontend.pem
        requireClientAuth: true
"""
        self.assertNotIn("TMP-002", _rule_ids(tmp.audit_temporal_config(cfg, "temporal.yaml")))

    # TMP-003
    def test_tmp_003_noop_authorizer_flagged(self) -> None:
        cfg = "global:\n  authorization:\n    authorizer: noop\n    claimMapper: noop\n"
        self.assertIn("TMP-003", _rule_ids(tmp.audit_temporal_config(cfg, "temporal.yaml")))

    def test_tmp_003_missing_authorization_in_server_cfg_flagged(self) -> None:
        cfg = "global:\n  tls:\n    frontend:\n      server:\n        certFile: /a.pem\n        requireClientAuth: true\nservices:\n  frontend:\n    rpc:\n      grpcPort: 7233\n"
        self.assertIn("TMP-003", _rule_ids(tmp.audit_temporal_config(cfg, "temporal.yaml")))

    def test_tmp_003_default_authorizer_and_claim_mapper_clean(self) -> None:
        cfg = "global:\n  authorization:\n    authorizer: default\n    claimMapper: default\n"
        self.assertNotIn("TMP-003", _rule_ids(tmp.audit_temporal_config(cfg, "temporal.yaml")))

    # TMP-004
    def test_tmp_004_client_connect_missing_data_converter_flagged(self) -> None:
        code = '''
from temporalio.client import Client
async def run():
    client = await Client.connect("temporal.internal:7233", namespace="finance")
'''
        self.assertIn("TMP-004", _rule_ids(tmp.audit_temporal_python(code, "worker.py")))

    def test_tmp_004_client_connect_with_encrypted_converter_clean(self) -> None:
        code = '''
from temporalio.client import Client
async def run(dc, tls_cfg):
    client = await Client.connect("temporal.internal:7233", namespace="finance", tls=tls_cfg, data_converter=dc)
'''
        self.assertNotIn("TMP-004", _rule_ids(tmp.audit_temporal_python(code, "worker.py")))

    # TMP-005
    def test_tmp_005_random_inside_workflow_defn_flagged(self) -> None:
        code = '''
import random
from temporalio import workflow
@workflow.defn
class PayWorkflow:
    @workflow.run
    async def run(self):
        return random.randint(1, 100)
'''
        self.assertIn("TMP-005", _rule_ids(tmp.audit_temporal_python(code, "wf.py")))

    def test_tmp_005_datetime_now_inside_workflow_flagged(self) -> None:
        code = '''
from datetime import datetime
from temporalio import workflow
@workflow.defn
class AuditWorkflow:
    @workflow.run
    async def run(self):
        return datetime.now().isoformat()
'''
        self.assertIn("TMP-005", _rule_ids(tmp.audit_temporal_python(code, "wf.py")))

    def test_tmp_005_requests_get_inside_workflow_flagged(self) -> None:
        code = '''
import requests
from temporalio import workflow
@workflow.defn
class NetWorkflow:
    @workflow.run
    async def run(self):
        return requests.get("https://internal/api").text
'''
        self.assertIn("TMP-005", _rule_ids(tmp.audit_temporal_python(code, "wf.py")))

    def test_tmp_005_uuid4_inside_workflow_flagged(self) -> None:
        code = '''
import uuid
from temporalio import workflow
@workflow.defn
class IdWorkflow:
    @workflow.run
    async def run(self):
        return str(uuid.uuid4())
'''
        self.assertIn("TMP-005", _rule_ids(tmp.audit_temporal_python(code, "wf.py")))

    def test_tmp_005_deterministic_workflow_apis_clean(self) -> None:
        code = '''
from temporalio import workflow
@workflow.defn
class SafeWorkflow:
    @workflow.run
    async def run(self):
        now = workflow.now()
        uid = workflow.uuid4()
        return f"{now}-{uid}"
'''
        self.assertNotIn("TMP-005", _rule_ids(tmp.audit_temporal_python(code, "wf.py")))

    def test_tmp_005_requests_inside_activity_allowed(self) -> None:
        code = '''
import requests
from temporalio import activity
@activity.defn
async def fetch_api():
    return requests.get("https://internal/api").status_code
'''
        self.assertNotIn("TMP-005", _rule_ids(tmp.audit_temporal_python(code, "act.py")))

    # TMP-006
    def test_tmp_006_wildcard_permissions_flagged(self) -> None:
        cfg = "global:\n  authorization:\n    authorizer: default\n    claimMapper: default\n    permissions: [\"*\"]\n"
        self.assertIn("TMP-006", _rule_ids(tmp.audit_temporal_config(cfg, "temporal.yaml")))

    def test_tmp_006_wildcard_namespaces_flagged(self) -> None:
        cfg = "global:\n  authorization:\n    authorizer: default\n    claimMapper: default\n    namespaces: [\"*\"]\n"
        self.assertIn("TMP-006", _rule_ids(tmp.audit_temporal_config(cfg, "temporal.yaml")))

    def test_tmp_006_scoped_namespace_permissions_clean(self) -> None:
        cfg = "global:\n  authorization:\n    authorizer: default\n    claimMapper: default\n    permissions: [\"payments:write\", \"payments:read\"]\n"
        self.assertNotIn("TMP-006", _rule_ids(tmp.audit_temporal_config(cfg, "temporal.yaml")))

    # TMP-007
    def test_tmp_007_ui_auth_disabled_flagged(self) -> None:
        cfg = "temporalAddress: temporal:7233\nauth:\n  enabled: false\n"
        self.assertIn("TMP-007", _rule_ids(tmp.audit_temporal_config(cfg, "temporal-ui.yaml")))

    def test_tmp_007_ui_missing_auth_block_flagged(self) -> None:
        cfg = "temporalAddress: temporal:7233\ndisableWriteActions: false\n"
        self.assertIn("TMP-007", _rule_ids(tmp.audit_temporal_config(cfg, "temporal-ui.yaml")))

    def test_tmp_007_ui_wildcard_cors_flagged(self) -> None:
        cfg = "temporalAddress: temporal:7233\nauth:\n  enabled: true\ncors:\n  allowOrigins: [\"*\"]\n"
        self.assertIn("TMP-007", _rule_ids(tmp.audit_temporal_config(cfg, "temporal-ui.yaml")))

    def test_tmp_007_ui_oidc_and_explicit_cors_clean(self) -> None:
        cfg = "temporalAddress: temporal:7233\nauth:\n  enabled: true\ncors:\n  allowOrigins: [\"https://temporal-ui.corp.internal\"]\n"
        self.assertNotIn("TMP-007", _rule_ids(tmp.audit_temporal_config(cfg, "temporal-ui.yaml")))

    # TMP-008
    def test_tmp_008_persistence_sql_tls_disabled_flagged(self) -> None:
        cfg = """
persistence:
  defaultStore: default
  datastores:
    default:
      sql:
        pluginName: postgres12
        tls:
          enabled: false
"""
        self.assertIn("TMP-008", _rule_ids(tmp.audit_temporal_config(cfg, "temporal.yaml")))

    def test_tmp_008_persistence_host_verification_false_flagged(self) -> None:
        cfg = """
persistence:
  defaultStore: default
  datastores:
    default:
      sql:
        pluginName: postgres12
        tls:
          enabled: true
          enableHostVerification: false
"""
        self.assertIn("TMP-008", _rule_ids(tmp.audit_temporal_config(cfg, "temporal.yaml")))

    def test_tmp_008_persistence_tls_verified_clean(self) -> None:
        cfg = """
persistence:
  defaultStore: default
  datastores:
    default:
      sql:
        pluginName: postgres12
        tls:
          enabled: true
          enableHostVerification: true
"""
        self.assertNotIn("TMP-008", _rule_ids(tmp.audit_temporal_config(cfg, "temporal.yaml")))

    # TMP-009
    def test_tmp_009_retention_365d_flagged(self) -> None:
        cfg = "namespaceDefaults:\n  retention: 365d\n"
        self.assertIn("TMP-009", _rule_ids(tmp.audit_temporal_config(cfg, "temporal.yaml")))

    def test_tmp_009_retention_4000h_flagged(self) -> None:
        cfg = "namespaceDefaults:\n  retention: 4000h\n"
        self.assertIn("TMP-009", _rule_ids(tmp.audit_temporal_config(cfg, "temporal.yaml")))

    def test_tmp_009_retention_30d_clean(self) -> None:
        cfg = "namespaceDefaults:\n  retention: 30d\n"
        self.assertNotIn("TMP-009", _rule_ids(tmp.audit_temporal_config(cfg, "temporal.yaml")))

    # TMP-010
    def test_tmp_010_yaml_hardcoded_password_flagged(self) -> None:
        cfg = "persistence:\n  defaultStore: default\n  datastores:\n    default:\n      sql:\n        password: HardcodedPgPassword99\n        tls:\n          enabled: true\n"
        self.assertIn("TMP-010", _rule_ids(tmp.audit_temporal_config(cfg, "temporal.yaml")))

    def test_tmp_010_python_hardcoded_api_key_flagged(self) -> None:
        code = '''
from temporalio.client import Client
async def run(dc, tls_cfg):
    await Client.connect("cloud.temporal.io:7233", api_key="live_secret_token_99887766", tls=tls_cfg, data_converter=dc)
'''
        self.assertIn("TMP-010", _rule_ids(tmp.audit_temporal_python(code, "temporal_client.py")))

    def test_tmp_010_yaml_env_var_password_clean(self) -> None:
        cfg = "persistence:\n  defaultStore: default\n  datastores:\n    default:\n      sql:\n        password: ${TEMPORAL_PG_PASS}\n        tls:\n          enabled: true\n"
        self.assertNotIn("TMP-010", _rule_ids(tmp.audit_temporal_config(cfg, "temporal.yaml")))

    # TMP-011
    def test_tmp_011_worker_default_task_queue_flagged(self) -> None:
        code = '''
from temporalio.worker import Worker
w = Worker(client, task_queue="default", workflows=[MyWf])
'''
        self.assertIn("TMP-011", _rule_ids(tmp.audit_temporal_python(code, "worker.py")))

    def test_tmp_011_worker_excessive_concurrency_flagged(self) -> None:
        code = '''
from temporalio.worker import Worker
w = Worker(client, task_queue="payments-prod-tq", max_concurrent_activities=9000)
'''
        self.assertIn("TMP-011", _rule_ids(tmp.audit_temporal_python(code, "worker.py")))

    def test_tmp_011_worker_isolated_bounded_clean(self) -> None:
        code = '''
from temporalio.worker import Worker
w = Worker(client, task_queue="payments-prod-tq", max_concurrent_activities=100, max_concurrent_workflow_tasks=100)
'''
        self.assertNotIn("TMP-011", _rule_ids(tmp.audit_temporal_python(code, "worker.py")))

    # TMP-012
    def test_tmp_012_retry_policy_infinite_without_non_retryable_flagged(self) -> None:
        code = '''
from temporalio.common import RetryPolicy
rp = RetryPolicy(maximum_attempts=0, backoff_coefficient=2.0)
'''
        self.assertIn("TMP-012", _rule_ids(tmp.audit_temporal_python(code, "wf.py")))

    def test_tmp_012_retry_policy_flat_backoff_flagged(self) -> None:
        code = '''
from temporalio.common import RetryPolicy
rp = RetryPolicy(maximum_attempts=5, backoff_coefficient=1.0)
'''
        self.assertIn("TMP-012", _rule_ids(tmp.audit_temporal_python(code, "wf.py")))

    def test_tmp_012_retry_policy_bounded_exponential_clean(self) -> None:
        code = '''
from temporalio.common import RetryPolicy
rp = RetryPolicy(maximum_attempts=5, backoff_coefficient=2.0, non_retryable_error_types=["AuthError"])
'''
        self.assertNotIn("TMP-012", _rule_ids(tmp.audit_temporal_python(code, "wf.py")))

    # TMP-013
    def test_tmp_013_yaml_insecure_skip_verify_flagged(self) -> None:
        cfg = "global:\n  tls:\n    frontend:\n      server:\n        certFile: /c.pem\n        requireClientAuth: true\n      client:\n        insecureSkipVerify: true\n    internode:\n      server:\n        certFile: /n.pem\n        requireClientAuth: true\n"
        self.assertIn("TMP-013", _rule_ids(tmp.audit_temporal_config(cfg, "temporal.yaml")))

    def test_tmp_013_yaml_legacy_tls_10_flagged(self) -> None:
        cfg = "global:\n  tls:\n    minTlsVersion: TLS1.0\n    frontend:\n      server:\n        certFile: /c.pem\n        requireClientAuth: true\n    internode:\n      server:\n        certFile: /n.pem\n        requireClientAuth: true\n"
        self.assertIn("TMP-013", _rule_ids(tmp.audit_temporal_config(cfg, "temporal.yaml")))

    def test_tmp_013_python_client_tls_false_flagged(self) -> None:
        code = '''
from temporalio.client import Client
async def f(dc):
    await Client.connect("temporal:7233", tls=False, data_converter=dc)
'''
        self.assertIn("TMP-013", _rule_ids(tmp.audit_temporal_python(code, "temporal_client.py")))

    def test_tmp_013_yaml_tls_13_clean(self) -> None:
        cfg = "global:\n  tls:\n    minTlsVersion: TLS1.3\n    frontend:\n      server:\n        certFile: /c.pem\n        requireClientAuth: true\n    internode:\n      server:\n        certFile: /n.pem\n        requireClientAuth: true\n"
        self.assertNotIn("TMP-013", _rule_ids(tmp.audit_temporal_config(cfg, "temporal.yaml")))

    # TMP-014
    def test_tmp_014_nexus_wildcard_caller_namespaces_flagged(self) -> None:
        cfg = "nexusEndpoints:\n  billing-endpoint:\n    allowedCallerNamespaces: [\"*\"]\n"
        self.assertIn("TMP-014", _rule_ids(tmp.audit_temporal_config(cfg, "temporal-nexus.yaml")))

    def test_tmp_014_nexus_explicit_caller_namespaces_clean(self) -> None:
        cfg = "nexusEndpoints:\n  billing-endpoint:\n    allowedCallerNamespaces: [\"checkout-prod\", \"ledger-prod\"]\n"
        self.assertNotIn("TMP-014", _rule_ids(tmp.audit_temporal_config(cfg, "temporal-nexus.yaml")))

    # TMP-015
    def test_tmp_015_yaml_debug_logging_flagged(self) -> None:
        cfg = "temporalAddress: temporal:7233\nauth:\n  enabled: true\nlog:\n  level: debug\n"
        self.assertIn("TMP-015", _rule_ids(tmp.audit_temporal_config(cfg, "temporal.yaml")))

    def test_tmp_015_yaml_pii_search_attribute_flagged(self) -> None:
        cfg = "temporalAddress: temporal:7233\nauth:\n  enabled: true\ncustomSearchAttributes:\n  customer_ssn: Keyword\n"
        self.assertIn("TMP-015", _rule_ids(tmp.audit_temporal_config(cfg, "temporal.yaml")))

    def test_tmp_015_python_upsert_pii_search_attr_flagged(self) -> None:
        code = '''
from temporalio import workflow
@workflow.defn
class W:
    @workflow.run
    async def run(self):
        workflow.upsert_search_attributes({"email": ["a@b.com"]})
'''
        self.assertIn("TMP-015", _rule_ids(tmp.audit_temporal_python(code, "wf.py")))

    def test_tmp_015_hashed_tenant_search_attr_and_info_log_clean(self) -> None:
        cfg = "temporalAddress: temporal:7233\nauth:\n  enabled: true\nlog:\n  level: info\ncustomSearchAttributes:\n  tenant_hash: Keyword\n"
        self.assertNotIn("TMP-015", _rule_ids(tmp.audit_temporal_config(cfg, "temporal.yaml")))

    def test_temporal_ignores_unrelated_yaml(self) -> None:
        self.assertEqual(tmp.audit_temporal_config("app: blog\nport: 8080\n", "app.yaml"), [])

    def test_temporal_ignores_unrelated_python(self) -> None:
        self.assertEqual(tmp.audit_temporal_python("print('hello')\n", "hello.py"), [])

    def test_temporal_cli_missing_target_returns_2(self) -> None:
        err = io.StringIO()
        with redirect_stderr(err):
            rc = tmp.main(["--target", "/nonexistent/temporal/path"])
        self.assertEqual(rc, 2)

    def test_temporal_cli_clean_dir_returns_0(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "temporal.yaml"
            p.write_text(
                "global:\n  tls:\n    frontend:\n      server:\n        certFile: /c.pem\n        requireClientAuth: true\n"
                "    internode:\n      server:\n        certFile: /n.pem\n        requireClientAuth: true\n"
                "  authorization:\n    authorizer: default\n    claimMapper: default\n",
                encoding="utf-8",
            )
            out = io.StringIO()
            with redirect_stdout(out):
                rc = tmp.main(["--target", td])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out.getvalue())["gate_decision"], "PASSED")

    def test_temporal_cli_vulnerable_dir_returns_2(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "temporal.yaml"
            p.write_text("global:\n  authorization:\n    authorizer: noop\n", encoding="utf-8")
            out = io.StringIO()
            with redirect_stdout(out):
                rc = tmp.main(["--target", td])
            self.assertEqual(rc, 2)
            self.assertEqual(json.loads(out.getvalue())["gate_decision"], "BLOCKED")

    def test_temporal_cli_json_out_written(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "temporal.yaml"
            j = Path(td) / "out.json"
            p.write_text("namespaceDefaults:\n  retention: 180d\n", encoding="utf-8")
            rc = tmp.main(["--target", td, "--json", str(j), "--fail-on", "HIGH"])
            self.assertEqual(rc, 0)
            data = json.loads(j.read_text(encoding="utf-8"))
            self.assertEqual(data["total_findings"], 1)


# ===========================================================================
# 4. Pillar III: Spark, Iceberg & Trino Lakehouse Auditor LKH-001..015 (64 tests)
# ===========================================================================


class TestLakehouseAuditor(unittest.TestCase):
    # LKH-001
    def test_lkh_001_spark_authenticate_false_flagged(self) -> None:
        conf = "spark.authenticate false\nspark.network.crypto.enabled true\n"
        self.assertIn("LKH-001", _rule_ids(lkh.audit_lakehouse_properties(conf, "spark-defaults.conf")))

    def test_lkh_001_spark_authenticate_missing_flagged(self) -> None:
        conf = "spark.master k8s://https://k8s:443\nspark.network.crypto.enabled true\n"
        self.assertIn("LKH-001", _rule_ids(lkh.audit_lakehouse_properties(conf, "spark-defaults.conf")))

    def test_lkh_001_spark_authenticate_true_clean(self) -> None:
        conf = "spark.authenticate true\nspark.network.crypto.enabled true\nspark.io.encryption.enabled true\nspark.ssl.enabled true\n"
        self.assertNotIn("LKH-001", _rule_ids(lkh.audit_lakehouse_properties(conf, "spark-defaults.conf")))

    # LKH-002
    def test_lkh_002_spark_network_crypto_false_flagged(self) -> None:
        conf = "spark.authenticate true\nspark.network.crypto.enabled false\n"
        self.assertIn("LKH-002", _rule_ids(lkh.audit_lakehouse_properties(conf, "spark-defaults.conf")))

    def test_lkh_002_spark_io_encryption_false_flagged(self) -> None:
        conf = "spark.authenticate true\nspark.network.crypto.enabled true\nspark.io.encryption.enabled false\n"
        self.assertIn("LKH-002", _rule_ids(lkh.audit_lakehouse_properties(conf, "spark-defaults.conf")))

    def test_lkh_002_spark_ssl_false_flagged(self) -> None:
        conf = "spark.authenticate true\nspark.network.crypto.enabled true\nspark.ssl.enabled false\n"
        self.assertIn("LKH-002", _rule_ids(lkh.audit_lakehouse_properties(conf, "spark-defaults.conf")))

    def test_lkh_002_spark_crypto_and_shuffle_enabled_clean(self) -> None:
        conf = "spark.authenticate true\nspark.network.crypto.enabled true\nspark.io.encryption.enabled true\nspark.ssl.enabled true\n"
        self.assertNotIn("LKH-002", _rule_ids(lkh.audit_lakehouse_properties(conf, "spark-defaults.conf")))

    # LKH-003
    def test_lkh_003_spark_acls_false_flagged(self) -> None:
        conf = "spark.authenticate true\nspark.network.crypto.enabled true\nspark.acls.enable false\n"
        self.assertIn("LKH-003", _rule_ids(lkh.audit_lakehouse_properties(conf, "spark-defaults.conf")))

    def test_lkh_003_spark_ui_view_acls_wildcard_flagged(self) -> None:
        conf = "spark.authenticate true\nspark.network.crypto.enabled true\nspark.acls.enable true\nspark.ui.view.acls *\n"
        self.assertIn("LKH-003", _rule_ids(lkh.audit_lakehouse_properties(conf, "spark-defaults.conf")))

    def test_lkh_003_spark_modify_acls_wildcard_flagged(self) -> None:
        conf = "spark.authenticate true\nspark.network.crypto.enabled true\nspark.acls.enable true\nspark.modify.acls *\n"
        self.assertIn("LKH-003", _rule_ids(lkh.audit_lakehouse_properties(conf, "spark-defaults.conf")))

    def test_lkh_003_spark_scoped_acls_clean(self) -> None:
        conf = "spark.authenticate true\nspark.network.crypto.enabled true\nspark.acls.enable true\nspark.ui.view.acls data-sec-ops\nspark.modify.acls data-sec-ops\n"
        self.assertNotIn("LKH-003", _rule_ids(lkh.audit_lakehouse_properties(conf, "spark-defaults.conf")))

    # LKH-004
    def test_lkh_004_s3a_secret_key_in_spark_conf_flagged(self) -> None:
        conf = "spark.authenticate true\nspark.network.crypto.enabled true\nspark.hadoop.fs.s3a.secret.key wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n"
        self.assertIn("LKH-004", _rule_ids(lkh.audit_lakehouse_properties(conf, "spark-defaults.conf")))

    def test_lkh_004_azure_account_key_flagged(self) -> None:
        conf = "spark.authenticate true\nspark.network.crypto.enabled true\nfs.azure.account.key=SuperStaticAzureStorageKey123456==\n"
        self.assertIn("LKH-004", _rule_ids(lkh.audit_lakehouse_properties(conf, "spark-defaults.conf")))

    def test_lkh_004_pyspark_hardcoded_s3_key_flagged(self) -> None:
        code = '''
from pyspark.sql import SparkSession
spark = SparkSession.builder.config("spark.hadoop.fs.s3a.secret.key", "HARDCODED_SECRET_12345").getOrCreate()
'''
        self.assertIn("LKH-004", _rule_ids(lkh.audit_lakehouse_python(code, "etl.py")))

    def test_lkh_004_iceberg_yaml_hardcoded_key_flagged(self) -> None:
        yml = "catalog:\n  warehouse: s3://corp-lakehouse/prod\n  secret-access-key: StaticIcebergSecretKey999\n"
        self.assertIn("LKH-004", _rule_ids(lkh.audit_lakehouse_yaml_json(yml, "iceberg-catalog.yaml")))

    def test_lkh_004_irsa_provider_without_static_key_clean(self) -> None:
        conf = "spark.authenticate true\nspark.network.crypto.enabled true\nspark.hadoop.fs.s3a.aws.credentials.provider com.amazonaws.auth.WebIdentityTokenCredentialsProvider\n"
        self.assertNotIn("LKH-004", _rule_ids(lkh.audit_lakehouse_properties(conf, "spark-defaults.conf")))

    # LKH-005
    def test_lkh_005_spark_app_privileged_root_flagged(self) -> None:
        yml = """
kind: SparkApplication
spec:
  driver:
    securityContext:
      runAsUser: 0
      privileged: true
"""
        self.assertIn("LKH-005", _rule_ids(lkh.audit_lakehouse_yaml_json(yml, "spark-app.yaml")))

    def test_lkh_005_spark_app_hostpath_flagged(self) -> None:
        yml = """
kind: SparkApplication
spec:
  volumes:
    - name: scratch
      hostPath:
        path: /tmp/host-scratch
"""
        self.assertIn("LKH-005", _rule_ids(lkh.audit_lakehouse_yaml_json(yml, "spark-app.yaml")))

    def test_lkh_005_spark_unbounded_max_executors_flagged(self) -> None:
        conf = "spark.authenticate true\nspark.network.crypto.enabled true\nspark.dynamicAllocation.maxExecutors 2000\n"
        self.assertIn("LKH-005", _rule_ids(lkh.audit_lakehouse_properties(conf, "spark-defaults.conf")))

    def test_lkh_005_spark_app_nonroot_and_bounded_clean(self) -> None:
        yml = """
kind: SparkApplication
spec:
  sparkConf:
    spark.authenticate: "true"
    spark.network.crypto.enabled: "true"
    spark.dynamicAllocation.maxExecutors: "64"
  driver:
    securityContext:
      runAsUser: 10001
      privileged: false
"""
        self.assertNotIn("LKH-005", _rule_ids(lkh.audit_lakehouse_yaml_json(yml, "spark-app.yaml")))

    # LKH-006
    def test_lkh_006_iceberg_rest_plaintext_http_properties_flagged(self) -> None:
        props = "connector.name=iceberg\niceberg.catalog.type=rest\niceberg.rest-catalog.uri=http://catalog.internal:8181\n"
        self.assertIn("LKH-006", _rule_ids(lkh.audit_lakehouse_properties(props, "iceberg.properties")))

    def test_lkh_006_hms_sasl_disabled_flagged(self) -> None:
        props = "connector.name=iceberg\nhive.metastore.sasl.enabled=false\n"
        self.assertIn("LKH-006", _rule_ids(lkh.audit_lakehouse_properties(props, "iceberg.properties")))

    def test_lkh_006_iceberg_rest_security_none_flagged(self) -> None:
        props = "connector.name=iceberg\niceberg.rest-catalog.uri=https://catalog.corp:8181\niceberg.rest-catalog.security=NONE\n"
        self.assertIn("LKH-006", _rule_ids(lkh.audit_lakehouse_properties(props, "iceberg.properties")))

    def test_lkh_006_iceberg_yaml_http_uri_flagged(self) -> None:
        yml = "catalog:\n  uri: http://polaris.internal:8181\n  warehouse: s3://corp-lakehouse/prod\n"
        self.assertIn("LKH-006", _rule_ids(lkh.audit_lakehouse_yaml_json(yml, "iceberg.yaml")))

    def test_lkh_006_iceberg_https_oauth2_clean(self) -> None:
        props = "connector.name=iceberg\niceberg.rest-catalog.uri=https://polaris.corp:8181\niceberg.rest-catalog.security=OAUTH2\n"
        self.assertNotIn("LKH-006", _rule_ids(lkh.audit_lakehouse_properties(props, "iceberg.properties")))

    # LKH-007
    def test_lkh_007_iceberg_path_traversal_dotdot_flagged(self) -> None:
        meta = json.dumps({
            "format-version": 2,
            "table-uuid": "abc-123",
            "location": "s3://corp-lakehouse/tenant-a/../../tenant-b/secrets",
        })
        self.assertIn("LKH-007", _rule_ids(lkh.audit_lakehouse_yaml_json(meta, "v1.metadata.json")))

    def test_lkh_007_iceberg_file_scheme_flagged(self) -> None:
        props = "connector.name=iceberg\nwarehouse=file:///etc/passwd\n"
        self.assertIn("LKH-007", _rule_ids(lkh.audit_lakehouse_properties(props, "iceberg.properties")))

    def test_lkh_007_iceberg_untrusted_bucket_flagged(self) -> None:
        meta = json.dumps({
            "format-version": 2,
            "metadata-location": "s3://untrusted-attacker-bucket/metadata/v2.metadata.json",
        })
        self.assertIn("LKH-007", _rule_ids(lkh.audit_lakehouse_yaml_json(meta, "v2.metadata.json")))

    def test_lkh_007_iceberg_scoped_s3_warehouse_clean(self) -> None:
        meta = json.dumps({
            "format-version": 2,
            "table-uuid": "abc-123",
            "location": "s3://corp-lakehouse-prod/finance/ledger",
        })
        self.assertNotIn("LKH-007", _rule_ids(lkh.audit_lakehouse_yaml_json(meta, "v1.metadata.json")))

    # LKH-008
    def test_lkh_008_vended_credentials_disabled_properties_flagged(self) -> None:
        props = "connector.name=iceberg\niceberg.rest-catalog.vended-credentials-enabled=false\n"
        self.assertIn("LKH-008", _rule_ids(lkh.audit_lakehouse_properties(props, "iceberg.properties")))

    def test_lkh_008_vended_credentials_disabled_yaml_flagged(self) -> None:
        yml = "catalog:\n  warehouse: s3://corp-lakehouse/prod\n  vended-credentials: false\n"
        self.assertIn("LKH-008", _rule_ids(lkh.audit_lakehouse_yaml_json(yml, "iceberg.yaml")))

    def test_lkh_008_wildcard_s3_iam_action_flagged(self) -> None:
        yml = "catalog:\n  warehouse: s3://corp-lakehouse/prod\n  iamPolicy:\n    actions: [\"s3:*\"]\n"
        self.assertIn("LKH-008", _rule_ids(lkh.audit_lakehouse_yaml_json(yml, "iceberg.yaml")))

    def test_lkh_008_vended_credentials_enabled_clean(self) -> None:
        props = "connector.name=iceberg\niceberg.rest-catalog.vended-credentials-enabled=true\n"
        self.assertNotIn("LKH-008", _rule_ids(lkh.audit_lakehouse_properties(props, "iceberg.properties")))

    # LKH-009
    def test_lkh_009_snapshot_age_over_30d_properties_flagged(self) -> None:
        props = "connector.name=iceberg\nhistory.expire.max-snapshot-age-ms=7776000000\n"
        self.assertIn("LKH-009", _rule_ids(lkh.audit_lakehouse_properties(props, "iceberg.properties")))

    def test_lkh_009_delete_metadata_after_commit_false_flagged(self) -> None:
        props = "connector.name=iceberg\nwrite.metadata.delete-after-commit.enabled=false\n"
        self.assertIn("LKH-009", _rule_ids(lkh.audit_lakehouse_properties(props, "iceberg.properties")))

    def test_lkh_009_snapshot_age_json_over_30d_flagged(self) -> None:
        meta = json.dumps({
            "format-version": 2,
            "properties": {"history.expire.max-snapshot-age-ms": "9000000000"},
        })
        self.assertIn("LKH-009", _rule_ids(lkh.audit_lakehouse_yaml_json(meta, "table.metadata.json")))

    def test_lkh_009_snapshot_age_7d_and_cleanup_clean(self) -> None:
        props = "connector.name=iceberg\nhistory.expire.max-snapshot-age-ms=604800000\nwrite.metadata.delete-after-commit.enabled=true\n"
        self.assertNotIn("LKH-009", _rule_ids(lkh.audit_lakehouse_properties(props, "iceberg.properties")))

    # LKH-010
    def test_lkh_010_trino_allow_all_access_control_flagged(self) -> None:
        props = "access-control.name=allow-all\n"
        self.assertIn("LKH-010", _rule_ids(lkh.audit_lakehouse_properties(props, "access-control.properties")))

    def test_lkh_010_trino_rules_json_wildcard_catalog_all_flagged(self) -> None:
        rules = json.dumps({"catalogs": [{"user": ".*", "catalog": ".*", "allow": "all"}]})
        self.assertIn("LKH-010", _rule_ids(lkh.audit_lakehouse_yaml_json(rules, "rules.json")))

    def test_lkh_010_trino_rules_json_missing_default_deny_tables_flagged(self) -> None:
        rules = json.dumps({"tables": [{"group": "analysts", "table": "metrics", "privileges": ["SELECT"]}]})
        self.assertIn("LKH-010", _rule_ids(lkh.audit_lakehouse_yaml_json(rules, "rules.json")))

    def test_lkh_010_trino_file_acl_with_default_deny_clean(self) -> None:
        rules = json.dumps({
            "catalogs": [
                {"group": "analytics", "catalog": "iceberg_prod", "allow": "read-only"},
                {"allow": "none"},
            ],
            "tables": [
                {"group": "analytics", "table": "metrics_daily", "privileges": ["SELECT"]},
                {"privileges": []},
            ],
        })
        self.assertNotIn("LKH-010", _rule_ids(lkh.audit_lakehouse_yaml_json(rules, "rules.json")))

    # LKH-011
    def test_lkh_011_trino_pii_table_without_filter_or_mask_flagged(self) -> None:
        rules = json.dumps({
            "tables": [
                {"group": "analysts", "table": "customers_prod", "privileges": ["SELECT"]},
                {"privileges": []},
            ]
        })
        self.assertIn("LKH-011", _rule_ids(lkh.audit_lakehouse_yaml_json(rules, "rules.json")))

    def test_lkh_011_trino_payments_table_unmasked_flagged(self) -> None:
        rules = json.dumps({
            "tables": [
                {"group": "bi", "table": "payments_ledger", "privileges": ["SELECT"]},
                {"privileges": []},
            ]
        })
        self.assertIn("LKH-011", _rule_ids(lkh.audit_lakehouse_yaml_json(rules, "rules.json")))

    def test_lkh_011_trino_pii_table_with_row_filter_and_mask_clean(self) -> None:
        rules = json.dumps({
            "tables": [
                {
                    "group": "analysts",
                    "table": "customers_prod",
                    "privileges": ["SELECT"],
                    "filter": "region = current_user",
                    "columns": [{"name": "ssn", "mask": "concat('***-**-', substr(ssn, -4))"}],
                },
                {"privileges": []},
            ]
        })
        self.assertNotIn("LKH-011", _rule_ids(lkh.audit_lakehouse_yaml_json(rules, "rules.json")))

    # LKH-012
    def test_lkh_012_trino_https_disabled_flagged(self) -> None:
        props = "coordinator=true\nhttp-server.https.enabled=false\ninternal-communication.shared-secret=a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6\nhttp-server.authentication.type=OAUTH2\n"
        self.assertIn("LKH-012", _rule_ids(lkh.audit_lakehouse_properties(props, "config.properties")))

    def test_lkh_012_trino_weak_shared_secret_flagged(self) -> None:
        props = "coordinator=true\nhttp-server.https.enabled=true\ninternal-communication.shared-secret=trino\nhttp-server.authentication.type=OAUTH2\n"
        self.assertIn("LKH-012", _rule_ids(lkh.audit_lakehouse_properties(props, "config.properties")))

    def test_lkh_012_trino_internal_https_false_flagged(self) -> None:
        props = "coordinator=true\nhttp-server.https.enabled=true\ninternal-communication.https.required=false\ninternal-communication.shared-secret=a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6\n"
        self.assertIn("LKH-012", _rule_ids(lkh.audit_lakehouse_properties(props, "config.properties")))

    def test_lkh_012_trino_https_and_strong_secret_clean(self) -> None:
        props = (
            "coordinator=true\n"
            "http-server.https.enabled=true\n"
            "internal-communication.https.required=true\n"
            "internal-communication.shared-secret=9f8e7d6c5b4a39281716151413121110aabbccddeeff\n"
            "http-server.authentication.type=OAUTH2\n"
            "event-listener.config-files=/etc/trino/event-listener.properties\n"
        )
        self.assertNotIn("LKH-012", _rule_ids(lkh.audit_lakehouse_properties(props, "config.properties")))

    # LKH-013
    def test_lkh_013_trino_auth_none_flagged(self) -> None:
        props = "coordinator=true\nhttp-server.https.enabled=true\ninternal-communication.shared-secret=a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6\nhttp-server.authentication.type=NONE\n"
        self.assertIn("LKH-013", _rule_ids(lkh.audit_lakehouse_properties(props, "config.properties")))

    def test_lkh_013_trino_wildcard_impersonation_flagged(self) -> None:
        rules = json.dumps({"impersonation": [{"original_user": ".*", "new_user": "admin", "allow": True}]})
        self.assertIn("LKH-013", _rule_ids(lkh.audit_lakehouse_yaml_json(rules, "rules.json")))

    def test_lkh_013_trino_scoped_impersonation_clean(self) -> None:
        rules = json.dumps({"impersonation": [{"original_user": "superset_svc", "new_user": "bi_viewer", "allow": True}]})
        self.assertNotIn("LKH-013", _rule_ids(lkh.audit_lakehouse_yaml_json(rules, "rules.json")))

    # LKH-014
    def test_lkh_014_pyspark_sql_fstring_injection_flagged(self) -> None:
        code = '''
from pyspark.sql import SparkSession
def query(spark, tenant):
    return spark.sql(f"SELECT * FROM orders WHERE tenant = '{tenant}'")
'''
        self.assertIn("LKH-014", _rule_ids(lkh.audit_lakehouse_python(code, "job.py")))

    def test_lkh_014_trino_cursor_concat_injection_flagged(self) -> None:
        code = '''
import trino.dbapi
def query(cur, uid):
    cur.execute("SELECT * FROM users WHERE id = " + uid)
'''
        self.assertIn("LKH-014", _rule_ids(lkh.audit_lakehouse_python(code, "trino_client.py")))

    def test_lkh_014_trino_coordinator_missing_event_listener_flagged(self) -> None:
        props = "coordinator=true\nhttp-server.https.enabled=true\ninternal-communication.shared-secret=a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6\nhttp-server.authentication.type=JWT\n"
        self.assertIn("LKH-014", _rule_ids(lkh.audit_lakehouse_properties(props, "config.properties")))

    def test_lkh_014_pyspark_parameterized_sql_clean(self) -> None:
        code = '''
from pyspark.sql import SparkSession
def query(spark, tenant):
    return spark.sql("SELECT * FROM orders WHERE tenant = :t", args={"t": tenant})
'''
        self.assertNotIn("LKH-014", _rule_ids(lkh.audit_lakehouse_python(code, "job.py")))

    # LKH-015
    def test_lkh_015_s3a_ssl_false_flagged(self) -> None:
        conf = "spark.authenticate true\nspark.network.crypto.enabled true\nspark.hadoop.fs.s3a.connection.ssl.enabled false\n"
        self.assertIn("LKH-015", _rule_ids(lkh.audit_lakehouse_properties(conf, "spark-defaults.conf")))

    def test_lkh_015_trino_ssl_verification_none_flagged(self) -> None:
        props = "connector.name=iceberg\ntrino.ssl.verification=NONE\n"
        self.assertIn("LKH-015", _rule_ids(lkh.audit_lakehouse_properties(props, "iceberg.properties")))

    def test_lkh_015_s3a_sse_disabled_flagged(self) -> None:
        conf = "spark.authenticate true\nspark.network.crypto.enabled true\nfs.s3a.server-side-encryption-algorithm NONE\n"
        self.assertIn("LKH-015", _rule_ids(lkh.audit_lakehouse_properties(conf, "spark-defaults.conf")))

    def test_lkh_015_pyspark_ssl_false_flagged(self) -> None:
        code = '''
from pyspark.sql import SparkSession
spark = SparkSession.builder.config("spark.hadoop.fs.s3a.connection.ssl.enabled", "false").getOrCreate()
'''
        self.assertIn("LKH-015", _rule_ids(lkh.audit_lakehouse_python(code, "job.py")))

    def test_lkh_015_sse_kms_and_ssl_true_clean(self) -> None:
        conf = "spark.authenticate true\nspark.network.crypto.enabled true\nfs.s3a.connection.ssl.enabled true\nfs.s3a.server-side-encryption-algorithm SSE-KMS\n"
        self.assertNotIn("LKH-015", _rule_ids(lkh.audit_lakehouse_properties(conf, "spark-defaults.conf")))

    # CLI tests
    def test_lakehouse_cli_missing_target_returns_2(self) -> None:
        err = io.StringIO()
        with redirect_stderr(err):
            rc = lkh.main(["--target", "/nonexistent/lakehouse/path"])
        self.assertEqual(rc, 2)

    def test_lakehouse_cli_clean_returns_0(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "spark-defaults.conf").write_text(
                "spark.authenticate true\nspark.network.crypto.enabled true\nspark.io.encryption.enabled true\nspark.ssl.enabled true\nspark.acls.enable true\n",
                encoding="utf-8",
            )
            out = io.StringIO()
            with redirect_stdout(out):
                rc = lkh.main(["--target", td])
            self.assertEqual(rc, 0)

    def test_lakehouse_cli_vulnerable_returns_2(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "access-control.properties").write_text("access-control.name=allow-all\n", encoding="utf-8")
            out = io.StringIO()
            with redirect_stdout(out):
                rc = lkh.main(["--target", td])
            self.assertEqual(rc, 2)


# ===========================================================================
# 5. Pillar IV: Cross-Plane Kill-Chains, SARIF 2.1.0 & Fail-Closed Gate (44 tests)
# ===========================================================================


class TestUnifiedKillChainAndSarifGate(unittest.TestCase):
    def _f(self, rule_id: str, path: str = "a.cfg") -> afw.Finding:
        spec = gate.all_rule_specs()[rule_id]
        return afw.Finding(
            rule_id=rule_id,
            pillar=spec.pillar,
            severity=spec.severity,
            title=spec.title,
            message=f"Synthetic {rule_id}",
            file_path=path,
            line=1,
            evidence="ev",
            remediation=spec.remediation,
            cwe=spec.cwe,
            compliance=dict(spec.compliance),
            product=spec.product,
        )

    # DPS-KC01
    def test_kc01_triggered_when_all_3_clauses_met(self) -> None:
        chains = gate.correlate_kill_chains([self._f("AFW-001"), self._f("LKH-001"), self._f("LKH-004")])
        self.assertIn("DPS-KC01", {c.chain_id for c in chains})

    def test_kc01_triggered_with_alt_rules(self) -> None:
        chains = gate.correlate_kill_chains([self._f("AFW-010"), self._f("LKH-005"), self._f("AFW-003")])
        self.assertIn("DPS-KC01", {c.chain_id for c in chains})

    def test_kc01_not_triggered_when_missing_third_clause(self) -> None:
        chains = gate.correlate_kill_chains([self._f("AFW-001"), self._f("LKH-001")])
        self.assertNotIn("DPS-KC01", {c.chain_id for c in chains})

    # DPS-KC02
    def test_kc02_triggered_airflow_control_to_iceberg_traversal(self) -> None:
        chains = gate.correlate_kill_chains([self._f("AFW-004"), self._f("LKH-007")])
        self.assertIn("DPS-KC02", {c.chain_id for c in chains})

    def test_kc02_triggered_with_alt_rules(self) -> None:
        chains = gate.correlate_kill_chains([self._f("AFW-006"), self._f("LKH-006")])
        self.assertIn("DPS-KC02", {c.chain_id for c in chains})

    def test_kc02_not_triggered_single_plane_only(self) -> None:
        chains = gate.correlate_kill_chains([self._f("AFW-004"), self._f("AFW-005")])
        self.assertNotIn("DPS-KC02", {c.chain_id for c in chains})

    # DPS-KC03
    def test_kc03_triggered_temporal_cleartext_to_trino_exfil(self) -> None:
        chains = gate.correlate_kill_chains([self._f("TMP-001"), self._f("TMP-004"), self._f("LKH-010")])
        self.assertIn("DPS-KC03", {c.chain_id for c in chains})

    def test_kc03_triggered_with_ui_and_pii_mask_missing(self) -> None:
        chains = gate.correlate_kill_chains([self._f("TMP-007"), self._f("TMP-008"), self._f("LKH-011")])
        self.assertIn("DPS-KC03", {c.chain_id for c in chains})

    def test_kc03_not_triggered_missing_trino_clause(self) -> None:
        chains = gate.correlate_kill_chains([self._f("TMP-001"), self._f("TMP-004")])
        self.assertNotIn("DPS-KC03", {c.chain_id for c in chains})

    # DPS-KC04
    def test_kc04_triggered_xcom_leak_plus_trino_http(self) -> None:
        chains = gate.correlate_kill_chains([self._f("AFW-009"), self._f("LKH-012")])
        self.assertIn("DPS-KC04", {c.chain_id for c in chains})

    def test_kc04_triggered_temporal_payload_plus_spark_plaintext(self) -> None:
        chains = gate.correlate_kill_chains([self._f("TMP-004"), self._f("LKH-002")])
        self.assertIn("DPS-KC04", {c.chain_id for c in chains})

    def test_kc04_not_triggered_without_lakehouse_channel(self) -> None:
        chains = gate.correlate_kill_chains([self._f("AFW-009"), self._f("TMP-010")])
        self.assertNotIn("DPS-KC04", {c.chain_id for c in chains})

    # DPS-KC05
    def test_kc05_triggered_nexus_wildcard_to_trino_impersonation(self) -> None:
        chains = gate.correlate_kill_chains([self._f("TMP-014"), self._f("LKH-013")])
        self.assertIn("DPS-KC05", {c.chain_id for c in chains})

    def test_kc05_triggered_airflow_rbac_to_sql_injection(self) -> None:
        chains = gate.correlate_kill_chains([self._f("AFW-006"), self._f("LKH-014")])
        self.assertIn("DPS-KC05", {c.chain_id for c in chains})

    def test_kc05_not_triggered_single_clause(self) -> None:
        chains = gate.correlate_kill_chains([self._f("TMP-014")])
        self.assertNotIn("DPS-KC05", {c.chain_id for c in chains})

    # DPS-KC06
    def test_kc06_triggered_retry_storm_to_spark_unbounded(self) -> None:
        chains = gate.correlate_kill_chains([self._f("TMP-012"), self._f("LKH-005")])
        self.assertIn("DPS-KC06", {c.chain_id for c in chains})

    def test_kc06_triggered_airflow_catchup_to_iceberg_retention(self) -> None:
        chains = gate.correlate_kill_chains([self._f("AFW-012"), self._f("LKH-009")])
        self.assertIn("DPS-KC06", {c.chain_id for c in chains})

    def test_kc06_not_triggered_without_second_clause(self) -> None:
        chains = gate.correlate_kill_chains([self._f("AFW-012"), self._f("TMP-012")])
        self.assertNotIn("DPS-KC06", {c.chain_id for c in chains})

    def test_all_6_kill_chains_triggered_simultaneously(self) -> None:
        fs = [
            self._f("AFW-001"), self._f("AFW-004"), self._f("AFW-006"), self._f("AFW-009"), self._f("AFW-012"),
            self._f("TMP-001"), self._f("TMP-004"), self._f("TMP-014"),
            self._f("LKH-001"), self._f("LKH-004"), self._f("LKH-007"), self._f("LKH-010"), self._f("LKH-012"), self._f("LKH-009"),
        ]
        chains = {c.chain_id for c in gate.correlate_kill_chains(fs)}
        self.assertEqual(chains, {"DPS-KC01", "DPS-KC02", "DPS-KC03", "DPS-KC04", "DPS-KC05", "DPS-KC06"})

    def test_kill_chain_match_tracks_affected_files(self) -> None:
        chains = gate.correlate_kill_chains([
            self._f("AFW-004", "infra/airflow.cfg"),
            self._f("LKH-007", "catalog/iceberg.json"),
        ])
        kc2 = [c for c in chains if c.chain_id == "DPS-KC02"][0]
        self.assertEqual(kc2.affected_files, ["catalog/iceberg.json", "infra/airflow.cfg"])

    # SARIF 2.1.0 Schema Verification
    def test_sarif_version_and_schema_uri(self) -> None:
        sarif = gate.build_sarif_report([], [], ".")
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertIn("sarif-2.1.0", sarif["$schema"])

    def test_sarif_driver_registers_all_51_rules(self) -> None:
        sarif = gate.build_sarif_report([], [], ".")
        rules = sarif["runs"][0]["tool"]["driver"]["rules"]
        self.assertEqual(len(rules), 51)
        ids = {r["id"] for r in rules}
        self.assertIn("AFW-001", ids)
        self.assertIn("AFW-015", ids)
        self.assertIn("TMP-001", ids)
        self.assertIn("TMP-015", ids)
        self.assertIn("LKH-001", ids)
        self.assertIn("LKH-015", ids)
        self.assertIn("DPS-KC01", ids)
        self.assertIn("DPS-KC06", ids)

    def test_sarif_emits_both_findings_and_kill_chains(self) -> None:
        fs = [self._f("AFW-004", "airflow.cfg"), self._f("LKH-007", "iceberg.json")]
        kcs = gate.correlate_kill_chains(fs)
        sarif = gate.build_sarif_report(fs, kcs, ".")
        results = sarif["runs"][0]["results"]
        result_ids = [r["ruleId"] for r in results]
        self.assertIn("AFW-004", result_ids)
        self.assertIn("LKH-007", result_ids)
        self.assertIn("DPS-KC02", result_ids)

    def test_sarif_levels_map_correctly(self) -> None:
        self.assertEqual(gate._sarif_level("CRITICAL"), "error")
        self.assertEqual(gate._sarif_level("HIGH"), "error")
        self.assertEqual(gate._sarif_level("MEDIUM"), "warning")
        self.assertEqual(gate._sarif_level("LOW"), "note")

    def test_sarif_locations_have_valid_start_line(self) -> None:
        sarif = gate.build_sarif_report([self._f("AFW-001", "dags/etl.py")], [], ".")
        loc = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
        self.assertEqual(loc["artifactLocation"]["uri"], "dags/etl.py")
        self.assertGreaterEqual(loc["region"]["startLine"], 1)

    # Gate Policy Logic
    def test_evaluate_gate_passes_when_empty(self) -> None:
        blocked, decision = gate.evaluate_gate([], [], fail_on="HIGH")
        self.assertFalse(blocked)
        self.assertEqual(decision, "PASSED")

    def test_evaluate_gate_blocks_on_high_finding(self) -> None:
        blocked, decision = gate.evaluate_gate([self._f("AFW-005")], [], fail_on="HIGH")
        self.assertTrue(blocked)
        self.assertEqual(decision, "BLOCKED")

    def test_evaluate_gate_passes_medium_when_fail_on_high(self) -> None:
        blocked, decision = gate.evaluate_gate([self._f("AFW-012")], [], fail_on="HIGH")
        self.assertFalse(blocked)
        self.assertEqual(decision, "PASSED")

    def test_evaluate_gate_blocks_medium_when_fail_on_medium(self) -> None:
        blocked, decision = gate.evaluate_gate([self._f("AFW-012")], [], fail_on="MEDIUM")
        self.assertTrue(blocked)
        self.assertEqual(decision, "BLOCKED")

    def test_evaluate_gate_blocks_on_kill_chain_even_if_findings_below_threshold(self) -> None:
        fs = [self._f("AFW-012"), self._f("LKH-009")]  # Both MEDIUM, trigger HIGH DPS-KC06
        kcs = gate.correlate_kill_chains(fs)
        blocked, decision = gate.evaluate_gate(fs, kcs, fail_on="CRITICAL")
        self.assertTrue(blocked)
        self.assertEqual(decision, "BLOCKED")

    def test_evaluate_gate_allow_kill_chains_flag(self) -> None:
        fs = [self._f("AFW-012"), self._f("LKH-009")]
        kcs = gate.correlate_kill_chains(fs)
        blocked, decision = gate.evaluate_gate(fs, kcs, fail_on="CRITICAL", allow_kill_chains=True)
        self.assertFalse(blocked)
        self.assertEqual(decision, "PASSED")

    # End-to-End Repository Audits & CLI Tests
    def test_e2e_hardened_enterprise_repo_passes_exit_0(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "airflow.cfg").write_text(
                "[core]\n"
                "fernet_key = Z2J4cTJxZ3Z4cTJxZ3Z4cTJxZ3Z4cTJxZ3Z4cTJxZ3Y=\n"
                "load_examples = False\n"
                "enable_xcom_pickling = False\n"
                "[database]\n"
                "sql_alchemy_conn = postgresql://${PG_USER}@pg.internal:5432/airflow?sslmode=verify-full\n"
                "[webserver]\n"
                "expose_config = False\n"
                "expose_hostname = False\n"
                "expose_stacktrace = False\n"
                "rbac = True\n"
                "secret_key = 9f8e7d6c5b4a39281716151413121110aabbccddeeff00112233445566778899\n"
                "[api]\n"
                "auth_backends = airflow.api.auth.backend.session\n"
                "[secrets]\n"
                "backend = airflow.providers.hashicorp.secrets.vault.VaultBackend\n",
                encoding="utf-8",
            )
            (root / "hardened_dag.py").write_text(
                "from airflow import DAG\n"
                "from airflow.operators.bash import BashOperator\n"
                "with DAG('etl_secure', catchup=False, max_active_runs=4, dagrun_timeout=3600) as dag:\n"
                "    t = BashOperator(task_id='run', bash_command='echo \"$ARG\"', env={'ARG': '{{ params.x }}'})\n",
                encoding="utf-8",
            )
            (root / "temporal.yaml").write_text(
                "global:\n"
                "  tls:\n"
                "    frontend:\n"
                "      server:\n"
                "        certFile: /certs/frontend.pem\n"
                "        requireClientAuth: true\n"
                "    internode:\n"
                "      server:\n"
                "        certFile: /certs/node.pem\n"
                "        requireClientAuth: true\n"
                "  authorization:\n"
                "    authorizer: default\n"
                "    claimMapper: default\n"
                "namespaceDefaults:\n"
                "  retention: 30d\n",
                encoding="utf-8",
            )
            (root / "spark-defaults.conf").write_text(
                "spark.authenticate true\n"
                "spark.network.crypto.enabled true\n"
                "spark.io.encryption.enabled true\n"
                "spark.ssl.enabled true\n"
                "spark.acls.enable true\n"
                "fs.s3a.connection.ssl.enabled true\n"
                "fs.s3a.server-side-encryption-algorithm SSE-KMS\n",
                encoding="utf-8",
            )
            (root / "rules.json").write_text(
                json.dumps({
                    "catalogs": [
                        {"group": "analytics", "catalog": "iceberg_prod", "allow": "read-only"},
                        {"allow": "none"},
                    ],
                    "tables": [
                        {
                            "group": "analytics",
                            "table": "customers_gold",
                            "privileges": ["SELECT"],
                            "filter": "region = current_user",
                            "columns": [{"name": "ssn", "mask": "'***'"}],
                        },
                        {"privileges": []},
                    ],
                }),
                encoding="utf-8",
            )
            sarif_path = root / "out.sarif"
            json_path = root / "out.json"
            rc = gate.main([
                "--target", td,
                "--sarif", str(sarif_path),
                "--json", str(json_path),
                "--fail-on", "HIGH",
            ])
            self.assertEqual(rc, 0)
            summary = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(summary["gate_decision"], "PASSED")
            self.assertEqual(summary["total_findings"], 0)
            self.assertEqual(summary["active_kill_chains"], 0)
            sarif_doc = json.loads(sarif_path.read_text(encoding="utf-8"))
            self.assertEqual(len(sarif_doc["runs"][0]["results"]), 0)

    def test_e2e_vulnerable_multi_plane_repo_blocks_exit_2_with_kill_chains(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "airflow.cfg").write_text(
                "[core]\nfernet_key = changeme\n[api]\nauth_backends = airflow.api.auth.backend.default\n",
                encoding="utf-8",
            )
            (root / "bad_dag.py").write_text(
                "from airflow.operators.bash import BashOperator\n"
                "t = BashOperator(task_id='x', bash_command='sh -c {{ dag_run.conf.cmd }}')\n",
                encoding="utf-8",
            )
            (root / "temporal.yaml").write_text(
                "global:\n  authorization:\n    authorizer: noop\nservices:\n  frontend:\n    rpc:\n      grpcPort: 7233\n",
                encoding="utf-8",
            )
            (root / "temporal_worker.py").write_text(
                "from temporalio.client import Client\n"
                "async def f(): await Client.connect('temporal:7233')\n",
                encoding="utf-8",
            )
            (root / "spark-defaults.conf").write_text(
                "spark.authenticate false\nspark.network.crypto.enabled false\nspark.hadoop.fs.s3a.secret.key StaticKey99999\n",
                encoding="utf-8",
            )
            (root / "iceberg.json").write_text(
                json.dumps({"format-version": 2, "location": "s3://corp/../untrusted-bucket/data"}),
                encoding="utf-8",
            )
            (root / "rules.json").write_text(
                json.dumps({"catalogs": [{"user": ".*", "catalog": ".*", "allow": "all"}]}),
                encoding="utf-8",
            )
            sarif_path = root / "gate.sarif"
            json_path = root / "gate.json"
            rc = gate.main(["--target", td, "--sarif", str(sarif_path), "--json", str(json_path)])
            self.assertEqual(rc, 2)
            summary = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(summary["gate_decision"], "BLOCKED")
            active_kcs = {kc["chain_id"] for kc in summary["kill_chains"]}
            self.assertIn("DPS-KC01", active_kcs)
            self.assertIn("DPS-KC02", active_kcs)
            self.assertIn("DPS-KC03", active_kcs)
            self.assertIn("DPS-KC04", active_kcs)
            self.assertIn("DPS-KC05", active_kcs)

    def test_gate_cli_missing_target_fails_closed_exit_2(self) -> None:
        err = io.StringIO()
        with redirect_stderr(err):
            rc = gate.main(["--target", "/does/not/exist/anywhere"])
        self.assertEqual(rc, 2)

    def test_gate_cli_stdout_json_when_no_output_flags(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out = io.StringIO()
            with redirect_stdout(out):
                rc = gate.main(["--target", td])
            self.assertEqual(rc, 0)
            payload = json.loads(out.getvalue())
            self.assertEqual(payload["total_rules_registered"], 51)
            self.assertEqual(payload["gate_decision"], "PASSED")

    def test_gate_cli_single_file_target_supported(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "access-control.properties"
            f.write_text("access-control.name=allow-all\n", encoding="utf-8")
            out = io.StringIO()
            with redirect_stdout(out):
                rc = gate.main(["--target", str(f)])
            self.assertEqual(rc, 2)
            payload = json.loads(out.getvalue())
            self.assertEqual(payload["findings"][0]["rule_id"], "LKH-010")

    def test_sarif_driver_metadata_mentions_ecosystem_products(self) -> None:
        sarif = gate.build_sarif_report([], [], ".")
        eco = sarif["runs"][0]["tool"]["driver"]["properties"]["ecosystem"]
        for tok in ("LS-127", "LS-129", "LS-115 ($799)", "tool_277", "tool_279"):
            self.assertIn(tok, eco)

    def test_sarif_rule_properties_include_security_severity_string(self) -> None:
        sarif = gate.build_sarif_report([], [], ".")
        for r in sarif["runs"][0]["tool"]["driver"]["rules"]:
            score = float(r["properties"]["security-severity"])
            self.assertGreaterEqual(score, 1.0)
            self.assertLessEqual(score, 10.0)

    def test_severity_counts_populated_in_summary_json(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "airflow.cfg").write_text("[core]\nfernet_key = changeme\nload_examples = True\n", encoding="utf-8")
            out = io.StringIO()
            with redirect_stdout(out):
                gate.main(["--target", td])
            counts = json.loads(out.getvalue())["severity_counts"]
            self.assertGreaterEqual(counts["CRITICAL"], 1)
            self.assertGreaterEqual(counts["MEDIUM"], 1)

    def test_airflow_helm_yaml_config_audited(self) -> None:
        yml = "webserver:\n  expose_config: true\n  secret_key: temporary_key\n"
        rids = _rule_ids(afw.audit_airflow_config(yml, "airflow-values.yaml"))
        self.assertIn("AFW-005", rids)
        self.assertIn("AFW-007", rids)

    def test_airflow_env_file_audited(self) -> None:
        env = "AIRFLOW__CORE__FERNET_KEY=short\nAIRFLOW__CORE__ENABLE_XCOM_PICKLING=True\n"
        rids = _rule_ids(afw.audit_airflow_config(env, "airflow.env"))
        self.assertIn("AFW-004", rids)
        self.assertIn("AFW-008", rids)

    def test_spark_app_yaml_propagates_spark_conf_rules(self) -> None:
        yml = "kind: SparkApplication\nspec:\n  sparkConf:\n    spark.authenticate: 'false'\n    spark.network.crypto.enabled: 'false'\n"
        rids = _rule_ids(lkh.audit_lakehouse_yaml_json(yml, "spark-app.yaml"))
        self.assertIn("LKH-001", rids)
        self.assertIn("LKH-002", rids)

    def test_pyspark_format_sql_injection_flagged(self) -> None:
        code = 'from pyspark.sql import SparkSession\ndef f(spark, x): spark.sql("SELECT * FROM t WHERE a={}".format(x))\n'
        self.assertIn("LKH-014", _rule_ids(lkh.audit_lakehouse_python(code, "etl.py")))

    def test_airflow_os_popen_flagged(self) -> None:
        code = 'import os\nfrom airflow import DAG\nos.popen("whoami")\n'
        self.assertIn("AFW-002", _rule_ids(afw.audit_airflow_python(code, "dag.py")))

    def test_airflow_dill_loads_flagged(self) -> None:
        code = 'import dill\nfrom airflow import DAG\ndill.loads(b"abc")\n'
        self.assertIn("AFW-008", _rule_ids(afw.audit_airflow_python(code, "dag.py")))

    def test_airflow_bash_xcom_pull_jinja_flagged(self) -> None:
        code = 'from airflow.operators.bash import BashOperator\nBashOperator(task_id="x", bash_command="echo {{ ti.xcom_pull(task_ids=\'a\') }}")\n'
        self.assertIn("AFW-001", _rule_ids(afw.audit_airflow_python(code, "dag.py")))

    def test_airflow_ssh_allow_host_key_change_flagged(self) -> None:
        code = 'from airflow.providers.ssh.hooks.ssh import SSHHook\nSSHHook(ssh_conn_id="s", allow_host_key_change=True)\n'
        self.assertIn("AFW-013", _rule_ids(afw.audit_airflow_python(code, "dag.py")))

    def test_temporal_subprocess_in_workflow_flagged(self) -> None:
        code = 'import subprocess\nfrom temporalio import workflow\n@workflow.defn\nclass W:\n    @workflow.run\n    async def run(self): subprocess.run(["id"])\n'
        self.assertIn("TMP-005", _rule_ids(tmp.audit_temporal_python(code, "wf.py")))

    def test_temporal_time_sleep_in_workflow_flagged(self) -> None:
        code = 'import time\nfrom temporalio import workflow\n@workflow.defn\nclass W:\n    @workflow.run\n    async def run(self): time.sleep(5)\n'
        self.assertIn("TMP-005", _rule_ids(tmp.audit_temporal_python(code, "wf.py")))

    def test_temporal_elasticsearch_visibility_no_tls_flagged(self) -> None:
        cfg = "persistence:\n  visibilityStore: es\n  datastores:\n    es:\n      elasticsearch:\n        version: v7\n        tls:\n          enabled: false\n"
        self.assertIn("TMP-008", _rule_ids(tmp.audit_temporal_config(cfg, "temporal.yaml")))

    def test_trino_hive_s3_ssl_disabled_flagged(self) -> None:
        props = "connector.name=iceberg\nhive.s3.ssl.enabled=false\n"
        self.assertIn("LKH-015", _rule_ids(lkh.audit_lakehouse_properties(props, "iceberg.properties")))

    def test_airflow_cli_clean_target_returns_0(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "airflow.cfg").write_text(
                "[core]\nfernet_key = Z2J4cTJxZ3Z4cTJxZ3Z4cTJxZ3Z4cTJxZ3Z4cTJxZ3Y=\nload_examples = False\n",
                encoding="utf-8",
            )
            out = io.StringIO()
            with redirect_stdout(out):
                rc = afw.main(["--target", td])
            self.assertEqual(rc, 0)

    def test_airflow_cli_vulnerable_target_returns_2(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "airflow.cfg").write_text("[core]\nfernet_key = changeme\n", encoding="utf-8")
            out = io.StringIO()
            with redirect_stdout(out):
                rc = afw.main(["--target", td])
            self.assertEqual(rc, 2)


if __name__ == "__main__":
    unittest.main()
