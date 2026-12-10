#!/usr/bin/env python3
"""
Pillar I: Apache Airflow DAG & Configuration Security Auditor (AFW-001..AFW-015)
================================================================================
Zero-dependency Python 3.11+ static security analyzer for Apache Airflow DAG
Python files (AST + pattern analysis), airflow.cfg / INI configuration files,
and Airflow Helm/Kubernetes YAML manifests.

Product & Ecosystem Alignment:
  - LS-127: Apache Airflow DAG & Temporal Workflow Orchestration Security Guard Pro
  - tool_277: AutoFactory Airflow DAG & Temporal Workflow Security Auditor
  - LS-115 ($799): 900th Empire 300-Seat Enterprise Complete DevSecOps Master Suite

Execution Contract:
  Always run with `PYTHONDONTWRITEBYTECODE=1 python3 -B` to guarantee PYC_COUNT = 0.
"""

from __future__ import annotations

import argparse
import ast
import configparser
import dataclasses
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

SEVERITY_ORDER: Dict[str, int] = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "INFO": 0,
}

# ---------------------------------------------------------------------------
# Shared Zero-Dependency Data Models & Lightweight YAML / Config Parsers
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class RuleSpec:
    """Metadata descriptor for a deterministic security rule."""

    rule_id: str
    pillar: str
    severity: str
    title: str
    description: str
    remediation: str
    cwe: str
    compliance: Dict[str, str]
    product: str


@dataclasses.dataclass
class Finding:
    """Single deterministic finding emitted by any Pillar auditor."""

    rule_id: str
    pillar: str
    severity: str
    title: str
    message: str
    file_path: str
    line: int = 1
    evidence: str = ""
    remediation: str = ""
    cwe: str = ""
    compliance: Dict[str, str] = dataclasses.field(default_factory=dict)
    product: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


def _strip_yaml_comment(line: str) -> str:
    """Strip inline YAML comments while preserving quoted literals."""
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx].rstrip()
    return line.rstrip()


def _parse_yaml_scalar(raw: str) -> Any:
    """Parse a scalar YAML value (bool, int, float, null, inline list/dict, string)."""
    val = raw.strip()
    if not val:
        return ""
    if (val.startswith('"') and val.endswith('"')) or (
        val.startswith("'") and val.endswith("'")
    ):
        return val[1:-1]
    lower = val.lower()
    if lower in ("true", "yes", "on"):
        return True
    if lower in ("false", "no", "off"):
        return False
    if lower in ("null", "none", "~"):
        return None
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        parts: List[str] = []
        buf: List[str] = []
        quote: Optional[str] = None
        depth = 0
        for ch in inner:
            if quote:
                buf.append(ch)
                if ch == quote:
                    quote = None
            else:
                if ch in ("'", '"'):
                    quote = ch
                    buf.append(ch)
                elif ch in ("[", "{"):
                    depth += 1
                    buf.append(ch)
                elif ch in ("]", "}"):
                    depth -= 1
                    buf.append(ch)
                elif ch == "," and depth == 0:
                    parts.append("".join(buf).strip())
                    buf = []
                else:
                    buf.append(ch)
        if buf:
            parts.append("".join(buf).strip())
        return [_parse_yaml_scalar(p) for p in parts if p]
    if val.startswith("{") and val.endswith("}"):
        inner = val[1:-1].strip()
        if not inner:
            return {}
        out: Dict[str, Any] = {}
        for item in inner.split(","):
            if ":" in item:
                k, v = item.split(":", 1)
                out[k.strip().strip("'\"")] = _parse_yaml_scalar(v)
        return out
    if re.fullmatch(r"-?\d+", val):
        try:
            return int(val)
        except ValueError:
            pass
    if re.fullmatch(r"-?\d+\.\d+", val):
        try:
            return float(val)
        except ValueError:
            pass
    return val


def parse_simple_yaml_documents(text: str) -> List[Any]:
    """
    Zero-dependency multi-document YAML/JSON parser supporting nested dicts,
    lists, inline collections, and scalar types commonly found in Temporal,
    Airflow Helm, SparkApplication, Iceberg Catalog, and Kubernetes manifests.
    """
    stripped = text.strip()
    if not stripped:
        return []
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            loaded = json.loads(stripped)
            return [loaded] if not isinstance(loaded, list) else [loaded]
        except json.JSONDecodeError:
            pass

    docs_raw = re.split(r"(?m)^---\s*$", text)
    results: List[Any] = []
    for doc_str in docs_raw:
        lines: List[Tuple[int, str]] = []
        for raw_line in doc_str.splitlines():
            cleaned = _strip_yaml_comment(raw_line)
            if not cleaned.strip() or cleaned.strip() == "...":
                continue
            indent = len(cleaned) - len(cleaned.lstrip(" "))
            lines.append((indent, cleaned.lstrip(" ")))
        if not lines:
            continue
        parsed, _ = _parse_yaml_block(lines, 0, lines[0][0])
        if parsed is not None:
            results.append(parsed)
    return results


def _parse_yaml_block(
    lines: List[Tuple[int, str]], idx: int, base_indent: int
) -> Tuple[Any, int]:
    """Recursive indentation-driven YAML block parser."""
    if idx >= len(lines):
        return None, idx
    indent, content = lines[idx]
    if content.startswith("- ") or content == "-":
        arr: List[Any] = []
        while idx < len(lines):
            c_indent, c_text = lines[idx]
            if c_indent < base_indent:
                break
            if c_indent != base_indent or not (
                c_text.startswith("- ") or c_text == "-"
            ):
                break
            rest = c_text[2:].strip() if c_text.startswith("- ") else ""
            idx += 1
            if not rest:
                if idx < len(lines) and lines[idx][0] > base_indent:
                    child, idx = _parse_yaml_block(lines, idx, lines[idx][0])
                    arr.append(child)
                else:
                    arr.append(None)
            elif ":" in rest and not rest.startswith(("'", '"', "{", "[")):
                k, v = rest.split(":", 1)
                item_dict: Dict[str, Any] = {}
                key_name = k.strip().strip("'\"")
                val_str = v.strip()
                if val_str:
                    item_dict[key_name] = _parse_yaml_scalar(val_str)
                elif idx < len(lines) and lines[idx][0] > base_indent + 1:
                    child, idx = _parse_yaml_block(lines, idx, lines[idx][0])
                    item_dict[key_name] = child
                else:
                    item_dict[key_name] = {}
                while idx < len(lines) and lines[idx][0] > base_indent:
                    sub_indent, sub_text = lines[idx]
                    if sub_text.startswith("- "):
                        break
                    if ":" in sub_text:
                        sk, sv = sub_text.split(":", 1)
                        sk_name = sk.strip().strip("'\"")
                        sv_str = sv.strip()
                        idx += 1
                        if sv_str:
                            item_dict[sk_name] = _parse_yaml_scalar(sv_str)
                        elif idx < len(lines) and lines[idx][0] > sub_indent:
                            child, idx = _parse_yaml_block(lines, idx, lines[idx][0])
                            item_dict[sk_name] = child
                        else:
                            item_dict[sk_name] = {}
                    else:
                        idx += 1
                arr.append(item_dict)
            else:
                arr.append(_parse_yaml_scalar(rest))
        return arr, idx

    mapping: Dict[str, Any] = {}
    while idx < len(lines):
        c_indent, c_text = lines[idx]
        if c_indent < base_indent:
            break
        if c_indent > base_indent:
            idx += 1
            continue
        if c_text.startswith("- "):
            break
        if ":" not in c_text:
            idx += 1
            continue
        k, v = c_text.split(":", 1)
        key_name = k.strip().strip("'\"")
        val_str = v.strip()
        idx += 1
        if val_str in ("|", ">", "|-", ">-"):
            block_lines: List[str] = []
            while idx < len(lines) and lines[idx][0] > base_indent:
                block_lines.append(lines[idx][1])
                idx += 1
            mapping[key_name] = "\n".join(block_lines)
        elif val_str:
            mapping[key_name] = _parse_yaml_scalar(val_str)
        elif idx < len(lines) and lines[idx][0] > base_indent:
            child, idx = _parse_yaml_block(lines, idx, lines[idx][0])
            mapping[key_name] = child
        else:
            mapping[key_name] = {}
    return mapping, idx


def parse_key_value_properties(text: str) -> Dict[str, Tuple[str, int]]:
    """
    Parse Java `.properties`, `spark-defaults.conf` (space or `=` delimited),
    or `.env` style key-value configurations, returning {key: (value, line_no)}.
    """
    props: Dict[str, Tuple[str, int]] = {}
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].strip()
        if "=" in line:
            k, v = line.split("=", 1)
        elif re.match(r"^[A-Za-z0-9_.\-]+\s+\S+", line):
            parts = line.split(None, 1)
            k, v = parts[0], parts[1]
        else:
            continue
        key = k.strip()
        val = v.strip().strip('"').strip("'")
        props[key] = (val, lineno)
    return props


def walk_dict_paths(
    obj: Any, prefix: str = ""
) -> Iterable[Tuple[str, Any]]:
    """Yield dotted key paths and values from nested dict/list structures."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            path = f"{prefix}.{k}" if prefix else str(k)
            yield path, v
            yield from walk_dict_paths(v, path)
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            path = f"{prefix}[{idx}]"
            yield path, item
            yield from walk_dict_paths(item, path)


# ---------------------------------------------------------------------------
# Pillar I Rule Catalog (AFW-001 .. AFW-015)
# ---------------------------------------------------------------------------

AIRFLOW_RULES: Dict[str, RuleSpec] = {
    "AFW-001": RuleSpec(
        rule_id="AFW-001",
        pillar="AIRFLOW_ORCHESTRATION",
        severity="CRITICAL",
        title="BashOperator Shell Injection / Unescaped Jinja Template Execution",
        description=(
            "BashOperator interpolates untrusted runtime parameters such as "
            "{{ dag_run.conf[...] }}, {{ params[...] }}, or Python f-strings directly "
            "into bash_command without shlex.quote sanitization or env-var indirection."
        ),
        remediation=(
            "Pass untrusted dag_run.conf or params values via the BashOperator `env={}` "
            "mapping and double-quote them inside shell scripts, or use parameterized "
            "PythonOperator/KubernetesPodOperator with explicit schema validation."
        ),
        cwe="CWE-78",
        compliance={
            "SOC2": "CC6.1 / CC7.1",
            "ISO27001": "A.8.28",
            "HIPAA": "§164.312(a)(1)",
            "GDPR": "Art. 32",
            "PCI-DSS": "Req 6.2.4",
            "NIST-800-53": "SI-10",
        },
        product="LS-127 / tool_277",
    ),
    "AFW-002": RuleSpec(
        rule_id="AFW-002",
        pillar="AIRFLOW_ORCHESTRATION",
        severity="CRITICAL",
        title="Unsafe Dynamic Code or Shell Execution in Airflow DAG",
        description=(
            "DAG source code invokes eval(), exec(), compile(), os.system(), os.popen(), "
            "or subprocess.*(..., shell=True), allowing arbitrary command execution on "
            "Scheduler parse workers or Celery/Kubernetes executors."
        ),
        remediation=(
            "Remove dynamic eval/exec calls; replace os.system and shell=True with "
            "subprocess.run([...], shell=False, check=True) using fixed argument vectors."
        ),
        cwe="CWE-94",
        compliance={
            "SOC2": "CC6.1 / CC8.1",
            "ISO27001": "A.8.28",
            "HIPAA": "§164.312(a)(1)",
            "GDPR": "Art. 32",
            "PCI-DSS": "Req 6.2.4",
            "NIST-800-53": "SI-10 / CM-7",
        },
        product="LS-127 / tool_277",
    ),
    "AFW-003": RuleSpec(
        rule_id="AFW-003",
        pillar="AIRFLOW_ORCHESTRATION",
        severity="CRITICAL",
        title="Hardcoded Secrets, API Keys, or Credentials in DAG or airflow.cfg",
        description=(
            "Plaintext passwords, cloud keys, Bearer tokens, inline Connection(password=...), "
            "or cleartext credentials in sql_alchemy_conn / broker_url are committed directly "
            "in DAG code or configuration files."
        ),
        remediation=(
            "Store all credentials in an external Secrets Backend (HashiCorp Vault, AWS "
            "Secrets Manager, or GCP Secret Manager) and reference them via Airflow "
            "Connections or environment variable injection."
        ),
        cwe="CWE-798",
        compliance={
            "SOC2": "CC6.1 / CC6.7",
            "ISO27001": "A.8.24",
            "HIPAA": "§164.312(d)",
            "GDPR": "Art. 32",
            "PCI-DSS": "Req 3.5 / Req 8.2",
            "NIST-800-53": "IA-5 / SC-12",
        },
        product="LS-127 / tool_277",
    ),
    "AFW-004": RuleSpec(
        rule_id="AFW-004",
        pillar="AIRFLOW_ORCHESTRATION",
        severity="CRITICAL",
        title="Missing, Default, or Weak Airflow Fernet Key",
        description=(
            "airflow.cfg omits fernet_key or uses an empty, placeholder, or low-entropy "
            "value, causing Airflow Connection passwords and Variables to be stored in "
            "plaintext inside the metadata database."
        ),
        remediation=(
            "Generate a cryptographically random 32-byte URL-safe base64 Fernet key via "
            "`cryptography.fernet.Fernet.generate_key()` and inject it via AIRFLOW__CORE__FERNET_KEY "
            "from a KMS-backed secret store."
        ),
        cwe="CWE-321",
        compliance={
            "SOC2": "CC6.1 / CC6.7",
            "ISO27001": "A.8.24",
            "HIPAA": "§164.312(a)(2)(iv)",
            "GDPR": "Art. 32",
            "PCI-DSS": "Req 3.5",
            "NIST-800-53": "SC-12 / SC-28",
        },
        product="LS-127 / tool_277",
    ),
    "AFW-005": RuleSpec(
        rule_id="AFW-005",
        pillar="AIRFLOW_ORCHESTRATION",
        severity="HIGH",
        title="Airflow Webserver Configuration, Hostname, or Stacktrace Exposure",
        description=(
            "expose_config = True, expose_hostname = True, or expose_stacktrace = True "
            "discloses sensitive configuration parameters, internal topology, and runtime "
            "secrets through the Airflow Webserver UI and REST API."
        ),
        remediation=(
            "Set `expose_config = False`, `expose_hostname = False`, and "
            "`expose_stacktrace = False` under [webserver] in airflow.cfg."
        ),
        cwe="CWE-200",
        compliance={
            "SOC2": "CC6.6",
            "ISO27001": "A.8.12",
            "HIPAA": "§164.312(a)(1)",
            "GDPR": "Art. 25",
            "PCI-DSS": "Req 2.2",
            "NIST-800-53": "CM-6 / SI-11",
        },
        product="LS-127 / tool_277",
    ),
    "AFW-006": RuleSpec(
        rule_id="AFW-006",
        pillar="AIRFLOW_ORCHESTRATION",
        severity="CRITICAL",
        title="Airflow RBAC Disabled or Unauthenticated REST API / Public Admin Role",
        description=(
            "Airflow API uses `airflow.api.auth.backend.default` (allow-all), disables "
            "authentication (`authenticate = False` / `rbac = False`), or assigns "
            "AUTH_ROLE_PUBLIC = Admin."
        ),
        remediation=(
            "Enable RBAC (`rbac = True`), set `auth_backends = airflow.api.auth.backend.session` "
            "or OIDC/Kerberos/JWT authentication, and remove AUTH_ROLE_PUBLIC."
        ),
        cwe="CWE-306",
        compliance={
            "SOC2": "CC6.1 / CC6.2",
            "ISO27001": "A.8.2 / A.8.3",
            "HIPAA": "§164.312(d)",
            "GDPR": "Art. 32",
            "PCI-DSS": "Req 7.2 / Req 8.2",
            "NIST-800-53": "AC-3 / IA-2",
        },
        product="LS-127 / tool_277",
    ),
    "AFW-007": RuleSpec(
        rule_id="AFW-007",
        pillar="AIRFLOW_ORCHESTRATION",
        severity="CRITICAL",
        title="Weak or Default Webserver Flask secret_key",
        description=(
            "[webserver] secret_key is set to a known default (`temporary_key`, `changeme`) "
            "or has insufficient length (< 32 chars), enabling attackers to forge signed "
            "Flask session cookies and impersonate Airflow Admins."
        ),
        remediation=(
            "Provision a 32+ byte cryptographically random secret_key via "
            "AIRFLOW__WEBSERVER__SECRET_KEY and rotate it across all Webserver replicas."
        ),
        cwe="CWE-798",
        compliance={
            "SOC2": "CC6.1",
            "ISO27001": "A.8.24",
            "HIPAA": "§164.312(d)",
            "GDPR": "Art. 32",
            "PCI-DSS": "Req 8.2",
            "NIST-800-53": "IA-5 / SC-23",
        },
        product="LS-127 / tool_277",
    ),
    "AFW-008": RuleSpec(
        rule_id="AFW-008",
        pillar="AIRFLOW_ORCHESTRATION",
        severity="HIGH",
        title="Unsafe Deserialization or XCom Pickling Enabled",
        description=(
            "DAG code calls pickle.loads/dill.loads/marshal.loads/unsafe yaml.load, or "
            "airflow.cfg enables `enable_xcom_pickling = True`, creating arbitrary code "
            "execution vectors via poisoned XCom or artifact payloads."
        ),
        remediation=(
            "Disable XCom pickling (`enable_xcom_pickling = False`), use JSON or Arrow "
            "object-store XCom backends, and replace yaml.load with yaml.safe_load."
        ),
        cwe="CWE-502",
        compliance={
            "SOC2": "CC6.1 / CC7.1",
            "ISO27001": "A.8.28",
            "HIPAA": "§164.312(c)(1)",
            "GDPR": "Art. 32",
            "PCI-DSS": "Req 6.2.4",
            "NIST-800-53": "SI-10",
        },
        product="LS-127 / tool_277",
    ),
    "AFW-009": RuleSpec(
        rule_id="AFW-009",
        pillar="AIRFLOW_ORCHESTRATION",
        severity="HIGH",
        title="Sensitive PII or Credential Leakage into Unencrypted XCom Metadata DB",
        description=(
            "Task code pushes secrets, tokens, passwords, SSNs, or raw PII payloads via "
            "xcom_push(), persisting unencrypted sensitive values in the Airflow metadata "
            "database visible to all UI users with DAG read access."
        ),
        remediation=(
            "Never pass raw credentials or PII through XCom; store sensitive intermediates "
            "in KMS-encrypted object storage and pass only signed object references via "
            "a custom encrypted XCom backend."
        ),
        cwe="CWE-312",
        compliance={
            "SOC2": "CC6.7",
            "ISO27001": "A.8.12 / A.8.24",
            "HIPAA": "§164.312(a)(2)(iv)",
            "GDPR": "Art. 25 / Art. 32",
            "PCI-DSS": "Req 3.5",
            "NIST-800-53": "SC-28",
        },
        product="LS-127 / tool_277",
    ),
    "AFW-010": RuleSpec(
        rule_id="AFW-010",
        pillar="AIRFLOW_ORCHESTRATION",
        severity="CRITICAL",
        title="Privileged KubernetesPodOperator Container or Host Volume Escape",
        description=(
            "KubernetesPodOperator or pod_override configures privileged=True, "
            "run_as_user=0, allow_privilege_escalation=True, host_network=True, or "
            "mounts sensitive hostPath volumes (/var/run/docker.sock, /etc, /)."
        ),
        remediation=(
            "Enforce non-root securityContext (`run_as_non_root=True`, `run_as_user>=1000`, "
            "`allow_privilege_escalation=False`, `privileged=False`), drop ALL capabilities, "
            "and forbid hostPath mounts."
        ),
        cwe="CWE-250",
        compliance={
            "SOC2": "CC6.1 / CC6.6",
            "ISO27001": "A.8.2",
            "HIPAA": "§164.312(a)(1)",
            "GDPR": "Art. 32",
            "PCI-DSS": "Req 2.2 / Req 7.2",
            "NIST-800-53": "AC-6 / CM-7",
        },
        product="LS-127 / tool_277",
    ),
    "AFW-011": RuleSpec(
        rule_id="AFW-011",
        pillar="AIRFLOW_ORCHESTRATION",
        severity="HIGH",
        title="Plaintext Metadata DB Connection or Missing External Secrets Backend",
        description=(
            "sql_alchemy_conn disables TLS (`sslmode=disable`) or omits TLS enforcement "
            "for production PostgreSQL/MySQL databases, or [secrets] backend is omitted "
            "for enterprise deployments."
        ),
        remediation=(
            "Require `sslmode=verify-full` (or `sslmode=require`) on sql_alchemy_conn and "
            "configure `[secrets] backend` to integrate with Vault, AWS Secrets Manager, "
            "or GCP Secret Manager."
        ),
        cwe="CWE-319",
        compliance={
            "SOC2": "CC6.7",
            "ISO27001": "A.8.20 / A.8.24",
            "HIPAA": "§164.312(e)(1)",
            "GDPR": "Art. 32",
            "PCI-DSS": "Req 4.2",
            "NIST-800-53": "SC-8",
        },
        product="LS-127 / tool_277",
    ),
    "AFW-012": RuleSpec(
        rule_id="AFW-012",
        pillar="AIRFLOW_ORCHESTRATION",
        severity="MEDIUM",
        title="Missing DAG Execution Timeout, Catchup Guard, or Active Run Cap (DoS)",
        description=(
            "DAG definition allows unbounded concurrent runs (max_active_runs unset or > 16), "
            "enables `catchup=True` without explicit backfill controls, or omits "
            "dagrun_timeout / execution_timeout."
        ),
        remediation=(
            "Set `catchup=False`, cap `max_active_runs <= 16`, and define explicit "
            "`dagrun_timeout` and `execution_timeout` timedeltas in default_args."
        ),
        cwe="CWE-400",
        compliance={
            "SOC2": "CC7.1 / A1.2",
            "ISO27001": "A.8.6",
            "HIPAA": "§164.308(a)(7)",
            "GDPR": "Art. 32(1)(b)",
            "PCI-DSS": "Req 6.2",
            "NIST-800-53": "SC-5",
        },
        product="LS-127 / tool_277",
    ),
    "AFW-013": RuleSpec(
        rule_id="AFW-013",
        pillar="AIRFLOW_ORCHESTRATION",
        severity="HIGH",
        title="Insecure SSHOperator / HttpOperator TLS or Host-Key Verification Bypass",
        description=(
            "DAG operator disables TLS certificate validation (`verify=False`), disables "
            "SSH host-key verification (`no_host_key_check=True` / `allow_host_key_change=True`), "
            "or transmits operational payloads over plaintext http:// URLs."
        ),
        remediation=(
            "Enforce TLS verification (`verify=True` with pinned CA bundle), enable strict "
            "SSH known_hosts verification, and migrate all external HTTP hooks to HTTPS."
        ),
        cwe="CWE-295",
        compliance={
            "SOC2": "CC6.7",
            "ISO27001": "A.8.20",
            "HIPAA": "§164.312(e)(1)",
            "GDPR": "Art. 32",
            "PCI-DSS": "Req 4.2",
            "NIST-800-53": "SC-8 / IA-3",
        },
        product="LS-127 / tool_277",
    ),
    "AFW-014": RuleSpec(
        rule_id="AFW-014",
        pillar="AIRFLOW_ORCHESTRATION",
        severity="MEDIUM",
        title="Over-Permissive DAG Access Control or Example DAGs Enabled in Production",
        description=(
            "DAG access_control grants write/edit privileges to Public/Viewer/All roles, "
            "or airflow.cfg sets `load_examples = True`, introducing unvetted example DAGs "
            "with BashOperator attack surface into production schedulers."
        ),
        remediation=(
            "Set `load_examples = False` in [core] and scope DAG `access_control` strictly "
            "to dedicated team RBAC roles following least privilege."
        ),
        cwe="CWE-732",
        compliance={
            "SOC2": "CC6.1 / CC6.3",
            "ISO27001": "A.8.2 / A.8.3",
            "HIPAA": "§164.312(a)(1)",
            "GDPR": "Art. 25",
            "PCI-DSS": "Req 7.2",
            "NIST-800-53": "AC-6 / CM-7",
        },
        product="LS-127 / tool_277",
    ),
    "AFW-015": RuleSpec(
        rule_id="AFW-015",
        pillar="AIRFLOW_ORCHESTRATION",
        severity="MEDIUM",
        title="Unpinned PythonVirtualenvOperator Dependencies or Insecure Package Index",
        description=(
            "PythonVirtualenvOperator installs unpinned pip packages (missing exact `==` "
            "version pins) or pulls packages from plaintext `http://` index_urls, enabling "
            "dependency confusion and runtime supply-chain tampering."
        ),
        remediation=(
            "Pin all requirements with exact `pkg==x.y.z` versions (ideally with hashes), "
            "restrict `index_urls` to private HTTPS mirrors, or build immutable container "
            "images for KubernetesPodOperator."
        ),
        cwe="CWE-829",
        compliance={
            "SOC2": "CC8.1",
            "ISO27001": "A.8.25",
            "HIPAA": "§164.312(c)(1)",
            "GDPR": "Art. 32",
            "PCI-DSS": "Req 6.3",
            "NIST-800-53": "SA-12 / CM-2",
        },
        product="LS-127 / tool_277",
    ),
}

# ---------------------------------------------------------------------------
# Pattern Constants
# ---------------------------------------------------------------------------

_SECRET_LITERAL_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    ("AWS Access Key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("Private Key PEM", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("GitHub/Slack/Stripe Token", re.compile(r"(?:ghp_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|sk_live_[A-Za-z0-9]{16,})")),
    ("Hardcoded Bearer/API Key", re.compile(r"(?i)(?:api[_-]?key|secret[_-]?key|access[_-]?token|password|passwd)\s*[:=]\s*['\"][^'\"${}<>\s]{8,}['\"]")),
]

_WEAK_SECRET_VALUES = {
    "",
    "temporary_key",
    "changeme",
    "secret",
    "airflow",
    "default",
    "test",
    "password",
    "dev-secret-key",
    "replace_me",
    "your_fernet_key_here",
}

_SENSITIVE_XCOM_KEYWORDS = (
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "private_key",
    "ssn",
    "credit_card",
    "card_number",
    "pii",
    "access_key",
)

_DANGEROUS_HOST_PATHS = (
    "/var/run/docker.sock",
    "/run/containerd",
    "/etc",
    "/root",
    "/proc",
    "/sys",
    "/host",
    "/",
)

_UNTRUSTED_JINJA_RE = re.compile(
    r"\{\{[^}]*(?:dag_run\.conf|params\[|params\.|ti\.xcom_pull|task_instance\.xcom_pull)[^}]*\}\}"
)


def _make_finding(
    rule_id: str,
    file_path: str,
    line: int,
    message: str,
    evidence: str = "",
) -> Finding:
    spec = AIRFLOW_RULES[rule_id]
    return Finding(
        rule_id=spec.rule_id,
        pillar=spec.pillar,
        severity=spec.severity,
        title=spec.title,
        message=message,
        file_path=file_path,
        line=line,
        evidence=evidence[:240],
        remediation=spec.remediation,
        cwe=spec.cwe,
        compliance=dict(spec.compliance),
        product=spec.product,
    )


def _const_str(node: Optional[ast.AST]) -> Optional[str]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _const_bool(node: Optional[ast.AST]) -> Optional[bool]:
    if isinstance(node, ast.Constant) and isinstance(node.value, bool):
        return node.value
    return None


def _const_int(node: Optional[ast.AST]) -> Optional[int]:
    if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
        return node.value
    return None


def _get_call_name(node: ast.Call) -> str:
    if isinstance(node.func, ast.Name):
        return node.func.id
    if isinstance(node.func, ast.Attribute):
        parts: List[str] = [node.func.attr]
        cur = node.func.value
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
        return ".".join(reversed(parts))
    return ""


def _kw_map(call: ast.Call) -> Dict[str, ast.AST]:
    return {kw.arg: kw.value for kw in call.keywords if kw.arg is not None}


def _looks_like_airflow_python(source: str, file_path: str) -> bool:
    """Determine if a .py file is an Airflow DAG/plugin/operator artifact."""
    low = file_path.lower()
    if any(tok in low for tok in ("airflow", "dag")):
        return True
    airflow_markers = (
        "from airflow",
        "import airflow",
        "BashOperator",
        "PythonOperator",
        "KubernetesPodOperator",
        "PythonVirtualenvOperator",
        "SSHOperator",
        "SimpleHttpOperator",
        "HttpOperator",
        "@dag",
        "with DAG(",
        "DAG(",
    )
    return any(m in source for m in airflow_markers)


def _looks_like_airflow_config(text: str, file_path: str) -> bool:
    low = file_path.lower()
    if "airflow" in low and low.endswith((".cfg", ".ini", ".yaml", ".yml", ".env")):
        return True
    cfg_markers = (
        "fernet_key",
        "sql_alchemy_conn",
        "expose_config",
        "enable_xcom_pickling",
        "auth_backends",
        "load_examples",
        "AIRFLOW__CORE__",
        "AIRFLOW__WEBSERVER__",
    )
    return any(m in text for m in cfg_markers)


# ---------------------------------------------------------------------------
# Python AST Analyzer for Airflow DAGs
# ---------------------------------------------------------------------------


def audit_airflow_python(source: str, file_path: str = "<memory>.py") -> List[Finding]:
    """Audit an Apache Airflow Python DAG file using Python's stdlib AST."""
    findings: List[Finding] = []
    if not _looks_like_airflow_python(source, file_path):
        return findings

    try:
        tree = ast.parse(source, filename=file_path)
    except SyntaxError as exc:
        findings.append(
            _make_finding(
                "AFW-002",
                file_path,
                exc.lineno or 1,
                f"Airflow DAG Python file failed AST parsing (syntax error): {exc.msg}",
                evidence=str(exc.text or "").strip(),
            )
        )
        return findings

    lines = source.splitlines()

    def _line_text(lineno: int) -> str:
        if 1 <= lineno <= len(lines):
            return lines[lineno - 1].strip()
        return ""

    # Track variable assignments holding literal strings / lists for light dataflow
    str_vars: Dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            val_s = _const_str(node.value)
            if val_s is not None:
                str_vars[node.targets[0].id] = val_s

    # Check raw secret patterns in Python source
    for lineno, raw_line in enumerate(lines, start=1):
        if raw_line.lstrip().startswith("#"):
            continue
        for label, pat in _SECRET_LITERAL_PATTERNS:
            if pat.search(raw_line):
                # Avoid false positives on safe env/Variable lookups
                if any(safe in raw_line for safe in ("os.environ", "os.getenv", "Variable.get", "BaseHook.get_connection")):
                    continue
                findings.append(
                    _make_finding(
                        "AFW-003",
                        file_path,
                        lineno,
                        f"Hardcoded {label} detected in Airflow DAG source code.",
                        evidence=raw_line.strip(),
                    )
                )
                break

    # Walk all AST nodes for operator, call, and DAG-level security invariants
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue

        call_name = _get_call_name(node)
        short_name = call_name.split(".")[-1]
        kws = _kw_map(node)
        lineno = getattr(node, "lineno", 1)

        # AFW-001: BashOperator shell injection / unescaped Jinja / f-string
        if short_name == "BashOperator":
            cmd_node = kws.get("bash_command")
            if cmd_node is None and len(node.args) >= 2:
                cmd_node = node.args[1]
            if isinstance(cmd_node, ast.JoinedStr):
                findings.append(
                    _make_finding(
                        "AFW-001",
                        file_path,
                        lineno,
                        "BashOperator uses Python f-string interpolation in bash_command, risking shell command injection.",
                        evidence=_line_text(lineno),
                    )
                )
            elif isinstance(cmd_node, ast.BinOp) and isinstance(cmd_node.op, (ast.Add, ast.Mod)):
                findings.append(
                    _make_finding(
                        "AFW-001",
                        file_path,
                        lineno,
                        "BashOperator builds bash_command via string concatenation/formatting without shell escaping.",
                        evidence=_line_text(lineno),
                    )
                )
            else:
                cmd_str = _const_str(cmd_node)
                if cmd_str is None and isinstance(cmd_node, ast.Name):
                    cmd_str = str_vars.get(cmd_node.id)
                if cmd_str and _UNTRUSTED_JINJA_RE.search(cmd_str):
                    if "shlex" not in cmd_str and "| quote" not in cmd_str:
                        findings.append(
                            _make_finding(
                                "AFW-001",
                                file_path,
                                lineno,
                                "BashOperator interpolates untrusted Jinja expression (dag_run.conf / params / xcom_pull) directly into bash_command.",
                                evidence=cmd_str,
                            )
                        )

        # AFW-002: eval, exec, compile, os.system, os.popen, subprocess shell=True
        if call_name in ("eval", "exec", "compile", "os.system", "os.popen"):
            findings.append(
                _make_finding(
                    "AFW-002",
                    file_path,
                    lineno,
                    f"Dangerous dynamic execution call `{call_name}()` detected in Airflow DAG.",
                    evidence=_line_text(lineno),
                )
            )
        elif call_name.startswith("subprocess.") and _const_bool(kws.get("shell")) is True:
            findings.append(
                _make_finding(
                    "AFW-002",
                    file_path,
                    lineno,
                    f"Subprocess invocation `{call_name}(..., shell=True)` enables shell injection on Airflow workers.",
                    evidence=_line_text(lineno),
                )
            )

        # AFW-003: Inline Connection(password=...) or uri with embedded credentials
        if short_name == "Connection":
            pw_str = _const_str(kws.get("password"))
            uri_str = _const_str(kws.get("uri"))
            if pw_str and len(pw_str) >= 3 and not pw_str.startswith(("$", "{{")):
                findings.append(
                    _make_finding(
                        "AFW-003",
                        file_path,
                        lineno,
                        "Airflow Connection instantiated with hardcoded plaintext `password` literal.",
                        evidence=_line_text(lineno),
                    )
                )
            if uri_str and re.search(r"://[^:/\s]+:[^@/\s]+@", uri_str):
                findings.append(
                    _make_finding(
                        "AFW-003",
                        file_path,
                        lineno,
                        "Airflow Connection URI embeds hardcoded username:password credentials.",
                        evidence=_line_text(lineno),
                    )
                )

        # AFW-008: Unsafe deserialization (pickle, dill, marshal, yaml.load without SafeLoader)
        if call_name in (
            "pickle.loads",
            "pickle.load",
            "dill.loads",
            "dill.load",
            "marshal.loads",
            "marshal.load",
            "cloudpickle.loads",
        ):
            findings.append(
                _make_finding(
                    "AFW-008",
                    file_path,
                    lineno,
                    f"Unsafe deserialization call `{call_name}()` detected in Airflow DAG.",
                    evidence=_line_text(lineno),
                )
            )
        elif call_name == "yaml.load":
            loader = kws.get("Loader")
            loader_src = ast.unparse(loader) if loader is not None else ""
            if "SafeLoader" not in loader_src and "CSafeLoader" not in loader_src:
                findings.append(
                    _make_finding(
                        "AFW-008",
                        file_path,
                        lineno,
                        "yaml.load() invoked without SafeLoader in Airflow DAG, allowing arbitrary object instantiation.",
                        evidence=_line_text(lineno),
                    )
                )

        # AFW-009: Sensitive PII / secret pushed into XCom
        if short_name == "xcom_push":
            key_s = (_const_str(kws.get("key")) or "").lower()
            val_node = kws.get("value")
            val_src = ast.unparse(val_node).lower() if val_node is not None else ""
            args_src = " ".join(ast.unparse(a).lower() for a in node.args)
            combined = f"{key_s} {val_src} {args_src}"
            if any(tok in combined for tok in _SENSITIVE_XCOM_KEYWORDS):
                findings.append(
                    _make_finding(
                        "AFW-009",
                        file_path,
                        lineno,
                        "Sensitive credential or PII key/value pushed to unencrypted Airflow XCom metadata database.",
                        evidence=_line_text(lineno),
                    )
                )

        # AFW-010: Privileged KubernetesPodOperator / SecurityContext / HostPath
        if short_name in (
            "KubernetesPodOperator",
            "V1SecurityContext",
            "V1PodSecurityContext",
            "V1HostPathVolumeSource",
            "V1PodSpec",
        ):
            priv = _const_bool(kws.get("privileged"))
            ape = _const_bool(kws.get("allow_privilege_escalation"))
            run_as_user = _const_int(kws.get("run_as_user"))
            host_net = _const_bool(kws.get("host_network"))
            host_pid = _const_bool(kws.get("host_pid"))
            if priv is True or ape is True or run_as_user == 0 or host_net is True or host_pid is True:
                findings.append(
                    _make_finding(
                        "AFW-010",
                        file_path,
                        lineno,
                        f"{short_name} configures privileged execution (privileged/run_as_user=0/allow_privilege_escalation/host_network).",
                        evidence=_line_text(lineno),
                    )
                )
            if short_name == "V1HostPathVolumeSource":
                hp = _const_str(kws.get("path")) or (
                    _const_str(node.args[0]) if node.args else ""
                )
                if hp and any(hp == bad or hp.startswith(bad.rstrip("/") + "/") for bad in _DANGEROUS_HOST_PATHS):
                    findings.append(
                        _make_finding(
                            "AFW-010",
                            file_path,
                            lineno,
                            f"KubernetesPodOperator mounts sensitive hostPath `{hp}` into task container.",
                            evidence=_line_text(lineno),
                        )
                    )
            if short_name == "KubernetesPodOperator":
                call_src = ast.unparse(node)
                if any(
                    bad_pat in call_src
                    for bad_pat in (
                        "'privileged': True",
                        '"privileged": True',
                        "'runAsUser': 0",
                        '"runAsUser": 0',
                        "'hostPath'",
                        '"hostPath"',
                        "host_network=True",
                    )
                ):
                    findings.append(
                        _make_finding(
                            "AFW-010",
                            file_path,
                            lineno,
                            "KubernetesPodOperator pod_override/container_security_context enables root, privileged mode, or hostPath mount.",
                            evidence=_line_text(lineno),
                        )
                    )

        # AFW-012: DAG DoS guardrails (catchup=True, max_active_runs > 16 or missing, missing timeout)
        if short_name in ("DAG", "dag"):
            catchup = _const_bool(kws.get("catchup"))
            max_runs = _const_int(kws.get("max_active_runs"))
            has_timeout = "dagrun_timeout" in kws or "execution_timeout" in ast.unparse(node)
            if catchup is True:
                findings.append(
                    _make_finding(
                        "AFW-012",
                        file_path,
                        lineno,
                        "Airflow DAG enables `catchup=True`, exposing scheduler and downstream lakehouse to historical backfill storms.",
                        evidence=_line_text(lineno),
                    )
                )
            if max_runs is not None and max_runs > 16:
                findings.append(
                    _make_finding(
                        "AFW-012",
                        file_path,
                        lineno,
                        f"Airflow DAG sets excessive `max_active_runs={max_runs}` (> 16), risking worker pool exhaustion.",
                        evidence=_line_text(lineno),
                    )
                )
            if not has_timeout and "default_args" not in kws:
                findings.append(
                    _make_finding(
                        "AFW-012",
                        file_path,
                        lineno,
                        "Airflow DAG omits `dagrun_timeout` and `default_args` execution_timeout guardrails.",
                        evidence=_line_text(lineno),
                    )
                )

            # AFW-014: Over-permissive access_control on DAG
            ac_node = kws.get("access_control")
            if ac_node is not None:
                ac_src = ast.unparse(ac_node)
                if any(role in ac_src for role in ("'Public'", '"Public"', "'All'", '"All"', "'Viewer'")) and (
                    "can_edit" in ac_src or "can_delete" in ac_src or "can_create" in ac_src
                ):
                    findings.append(
                        _make_finding(
                            "AFW-014",
                            file_path,
                            lineno,
                            "Airflow DAG `access_control` grants mutating permissions (can_edit/can_delete) to Public/All/Viewer role.",
                            evidence=ac_src[:180],
                        )
                    )

        # AFW-013: Insecure SSHOperator / HttpOperator / requests TLS bypass
        if short_name in ("SSHOperator", "SSHHook"):
            if _const_bool(kws.get("no_host_key_check")) is True or _const_bool(kws.get("allow_host_key_change")) is True:
                findings.append(
                    _make_finding(
                        "AFW-013",
                        file_path,
                        lineno,
                        f"{short_name} disables SSH host-key verification, permitting MitM interception.",
                        evidence=_line_text(lineno),
                    )
                )
        if short_name in ("SimpleHttpOperator", "HttpOperator", "HttpHook") or call_name.startswith("requests."):
            if _const_bool(kws.get("verify")) is False:
                findings.append(
                    _make_finding(
                        "AFW-013",
                        file_path,
                        lineno,
                        f"{call_name} disables TLS certificate verification (`verify=False`).",
                        evidence=_line_text(lineno),
                    )
                )
            extra_opts = kws.get("extra_options")
            if extra_opts is not None and "'verify': False" in ast.unparse(extra_opts):
                findings.append(
                    _make_finding(
                        "AFW-013",
                        file_path,
                        lineno,
                        f"{short_name} sets extra_options verify=False, bypassing HTTPS certificate checks.",
                        evidence=_line_text(lineno),
                    )
                )
            for arg_node in list(node.args) + list(kws.values()):
                s = _const_str(arg_node)
                if s and s.startswith("http://") and not any(
                    loc in s for loc in ("http://localhost", "http://127.0.0.1")
                ):
                    findings.append(
                        _make_finding(
                            "AFW-013",
                            file_path,
                            lineno,
                            f"Plaintext external HTTP endpoint `{s}` used inside Airflow task operator.",
                            evidence=_line_text(lineno),
                        )
                    )
                    break

        # AFW-015: PythonVirtualenvOperator unpinned requirements or plaintext index_urls
        if short_name in ("PythonVirtualenvOperator", "ExternalPythonOperator"):
            req_node = kws.get("requirements")
            if isinstance(req_node, (ast.List, ast.Tuple)):
                unpinned: List[str] = []
                for elt in req_node.elts:
                    pkg = _const_str(elt)
                    if pkg and "==" not in pkg:
                        unpinned.append(pkg)
                if unpinned:
                    findings.append(
                        _make_finding(
                            "AFW-015",
                            file_path,
                            lineno,
                            f"{short_name} installs unpinned pip packages without exact `==` version pins: {', '.join(unpinned[:5])}.",
                            evidence=_line_text(lineno),
                        )
                    )
            idx_node = kws.get("index_urls")
            if idx_node is not None and "http://" in ast.unparse(idx_node):
                findings.append(
                    _make_finding(
                        "AFW-015",
                        file_path,
                        lineno,
                        f"{short_name} configures plaintext `http://` pip index_urls, exposing builds to package tampering.",
                        evidence=_line_text(lineno),
                    )
                )

    return findings


# ---------------------------------------------------------------------------
# Configuration Analyzer for airflow.cfg / INI / Helm YAML
# ---------------------------------------------------------------------------


def _find_line(text: str, needle: str) -> int:
    low_needle = needle.lower()
    for idx, line in enumerate(text.splitlines(), start=1):
        if low_needle in line.lower():
            return idx
    return 1


def _extract_airflow_settings(text: str, file_path: str) -> Dict[str, str]:
    """Normalize airflow.cfg INI, Helm YAML, or .env into flat lower-case settings."""
    settings: Dict[str, str] = {}
    ext = Path(file_path).suffix.lower()

    if ext in (".yaml", ".yml", ".json"):
        for doc in parse_simple_yaml_documents(text):
            for path, val in walk_dict_paths(doc):
                if isinstance(val, (str, int, float, bool)):
                    leaf = path.split(".")[-1].lower()
                    full = path.lower()
                    settings[leaf] = str(val)
                    settings[full] = str(val)
        return settings

    # Try INI configparser (airflow.cfg)
    parser = configparser.ConfigParser(interpolation=None, strict=False)
    try:
        parser.read_string(text)
        for sec in parser.sections():
            for k, v in parser.items(sec):
                settings[f"{sec.lower()}.{k.lower()}"] = v.strip()
                settings[k.lower()] = v.strip()
    except configparser.Error:
        pass

    # Also support AIRFLOW__SECTION__KEY env-var style
    for k, (v, _) in parse_key_value_properties(text).items():
        if k.startswith("AIRFLOW__"):
            parts = k.split("__")
            if len(parts) >= 3:
                sec = parts[1].lower()
                opt = parts[2].lower()
                settings[f"{sec}.{opt}"] = v
                settings[opt] = v
        else:
            settings[k.lower()] = v

    return settings


def audit_airflow_config(text: str, file_path: str = "airflow.cfg") -> List[Finding]:
    """Audit airflow.cfg, Airflow Helm values.yaml, or Airflow .env configuration."""
    findings: List[Finding] = []
    if not _looks_like_airflow_config(text, file_path):
        return findings

    cfg = _extract_airflow_settings(text, file_path)

    # AFW-003: Hardcoded DB/broker credentials in config
    for key in ("database.sql_alchemy_conn", "core.sql_alchemy_conn", "sql_alchemy_conn", "celery.broker_url", "broker_url"):
        val = cfg.get(key, "")
        if val and re.search(r"://[^:/\s]+:[^@/\s${}]+@", val):
            if not any(safe in val.lower() for safe in ("sqlite://", "secret", "_cmd", "${")):
                findings.append(
                    _make_finding(
                        "AFW-003",
                        file_path,
                        _find_line(text, key.split(".")[-1]),
                        f"Plaintext credential embedded directly in `{key}` URI; use *_cmd or external secret injection.",
                        evidence=f"{key} = {val[:60]}...",
                    )
                )
                break

    # AFW-004: Missing or weak fernet_key
    fernet_present = "fernet_key" in cfg or "core.fernet_key" in cfg or "fernetkey" in cfg
    fernet_val = cfg.get("core.fernet_key", cfg.get("fernet_key", cfg.get("fernetkey", ""))).strip()
    if fernet_present:
        if fernet_val.lower() in _WEAK_SECRET_VALUES or (
            not fernet_val.startswith("${") and len(fernet_val) < 32
        ):
            findings.append(
                _make_finding(
                    "AFW-004",
                    file_path,
                    _find_line(text, "fernet"),
                    "Airflow `fernet_key` is empty, default, or shorter than 32 characters; Connections and Variables lack at-rest encryption.",
                    evidence=f"fernet_key={fernet_val[:24]!r}",
                )
            )
    elif "[core]" in text.lower():
        findings.append(
            _make_finding(
                "AFW-004",
                file_path,
                _find_line(text, "[core]"),
                "Airflow [core] section omits `fernet_key`; configure a KMS-backed Fernet key.",
                evidence="[core] missing fernet_key",
            )
        )

    # AFW-005: expose_config / expose_hostname / expose_stacktrace
    for opt in ("expose_config", "expose_hostname", "expose_stacktrace"):
        val = cfg.get(f"webserver.{opt}", cfg.get(opt, "")).lower()
        if val in ("true", "1", "yes", "non-sensitive-only"):
            if opt == "expose_config" and val == "non-sensitive-only":
                continue
            findings.append(
                _make_finding(
                    "AFW-005",
                    file_path,
                    _find_line(text, opt),
                    f"Airflow webserver setting `{opt} = {val}` leaks sensitive runtime configuration or topology.",
                    evidence=f"{opt} = {val}",
                )
            )

    # AFW-006: RBAC / Authentication disabled / Public Admin
    auth_backends = cfg.get("api.auth_backends", cfg.get("auth_backends", "")).lower()
    rbac = cfg.get("webserver.rbac", cfg.get("rbac", "")).lower()
    authenticate = cfg.get("webserver.authenticate", cfg.get("authenticate", "")).lower()
    pub_role = cfg.get("auth_role_public", "").lower()

    if "airflow.api.auth.backend.default" in auth_backends:
        findings.append(
            _make_finding(
                "AFW-006",
                file_path,
                _find_line(text, "auth_backends"),
                "Airflow REST API uses `airflow.api.auth.backend.default`, permitting unauthenticated API access.",
                evidence=f"auth_backends = {auth_backends}",
            )
        )
    if rbac in ("false", "0", "no") or authenticate in ("false", "0", "no"):
        findings.append(
            _make_finding(
                "AFW-006",
                file_path,
                _find_line(text, "rbac" if rbac else "authenticate"),
                "Airflow Webserver disables RBAC or user authentication.",
                evidence=f"rbac={rbac or 'unset'}, authenticate={authenticate or 'unset'}",
            )
        )
    if pub_role in ("admin", "op", "user"):
        findings.append(
            _make_finding(
                "AFW-006",
                file_path,
                _find_line(text, "auth_role_public"),
                f"Airflow grants unauthenticated public users elevated role `AUTH_ROLE_PUBLIC = {pub_role}`.",
                evidence=f"AUTH_ROLE_PUBLIC = {pub_role}",
            )
        )

    # AFW-007: Weak or default Flask secret_key
    sk = cfg.get("webserver.secret_key", cfg.get("secret_key", cfg.get("webserversecretkey", ""))).strip()
    if "secret_key" in cfg or "webserver.secret_key" in cfg or "webserversecretkey" in cfg:
        if sk.lower() in _WEAK_SECRET_VALUES or (not sk.startswith("${") and len(sk) < 32):
            findings.append(
                _make_finding(
                    "AFW-007",
                    file_path,
                    _find_line(text, "secret_key"),
                    "Airflow Webserver `secret_key` is weak or default (< 32 chars), enabling Flask session forgery.",
                    evidence=f"secret_key={sk[:24]!r}",
                )
            )

    # AFW-008: enable_xcom_pickling = True
    xcom_pickle = cfg.get("core.enable_xcom_pickling", cfg.get("enable_xcom_pickling", "")).lower()
    if xcom_pickle in ("true", "1", "yes"):
        findings.append(
            _make_finding(
                "AFW-008",
                file_path,
                _find_line(text, "enable_xcom_pickling"),
                "Airflow enables `enable_xcom_pickling = True`, exposing workers to pickle deserialization RCE.",
                evidence=f"enable_xcom_pickling = {xcom_pickle}",
            )
        )

    # AFW-011: Metadata DB TLS disabled or missing secrets backend
    conn = cfg.get("database.sql_alchemy_conn", cfg.get("core.sql_alchemy_conn", cfg.get("sql_alchemy_conn", "")))
    if conn:
        low_conn = conn.lower()
        if "sslmode=disable" in low_conn or (
            any(db in low_conn for db in ("postgresql", "postgres", "mysql"))
            and "sslmode=" not in low_conn
            and "ssl=" not in low_conn
            and "ssl_ca" not in low_conn
        ):
            findings.append(
                _make_finding(
                    "AFW-011",
                    file_path,
                    _find_line(text, "sql_alchemy_conn"),
                    "Airflow metadata database connection disables or omits TLS (`sslmode=require`/`verify-full`).",
                    evidence=conn[:80],
                )
            )
    if "[secrets]" in text.lower():
        backend = cfg.get("secrets.backend", "").strip()
        if not backend:
            findings.append(
                _make_finding(
                    "AFW-011",
                    file_path,
                    _find_line(text, "[secrets]"),
                    "Airflow [secrets] section leaves `backend` empty; configure Vault or Cloud Secrets Manager.",
                    evidence="[secrets] backend =",
                )
            )

    # AFW-014: load_examples = True in production config
    load_ex = cfg.get("core.load_examples", cfg.get("load_examples", "")).lower()
    if load_ex in ("true", "1", "yes"):
        findings.append(
            _make_finding(
                "AFW-014",
                file_path,
                _find_line(text, "load_examples"),
                "Airflow config enables `load_examples = True`, deploying unvetted example DAGs onto production workers.",
                evidence=f"load_examples = {load_ex}",
            )
        )

    return findings


def audit_airflow_file(file_path: Path) -> List[Finding]:
    """Dispatch a single file to the appropriate Airflow Python or config auditor."""
    try:
        text = file_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    ext = file_path.suffix.lower()
    if ext == ".py":
        return audit_airflow_python(text, str(file_path))
    if ext in (".cfg", ".ini", ".yaml", ".yml", ".json", ".env", ".conf"):
        return audit_airflow_config(text, str(file_path))
    return []


def audit_airflow_target(target: Path) -> List[Finding]:
    """Recursively audit a file or directory for Airflow DAG & config findings."""
    findings: List[Finding] = []
    if target.is_file():
        return audit_airflow_file(target)
    if not target.is_dir():
        return findings
    for root, dirs, files in os.walk(target):
        dirs[:] = sorted(d for d in dirs if d not in (".git", "__pycache__", ".venv", "node_modules"))
        for fname in sorted(files):
            fpath = Path(root) / fname
            if fpath.suffix.lower() in (".py", ".cfg", ".ini", ".yaml", ".yml", ".json", ".env", ".conf"):
                findings.extend(audit_airflow_file(fpath))
    return findings


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Pillar I: Apache Airflow DAG & Configuration Security Auditor (AFW-001..AFW-015 | LS-127 / tool_277)"
    )
    parser.add_argument("--target", required=True, help="Target file or directory to audit")
    parser.add_argument("--json", dest="json_out", help="Optional path to write JSON report")
    parser.add_argument(
        "--fail-on",
        default="HIGH",
        choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
        help="Minimum severity threshold causing fail-closed exit code 2 (default: HIGH)",
    )
    args = parser.parse_args(argv)

    target = Path(args.target)
    if not target.exists():
        sys.stderr.write(f"[ERROR] Target path does not exist: {target}\n")
        return 2

    findings = audit_airflow_target(target)
    threshold = SEVERITY_ORDER[args.fail_on]
    blocked = any(SEVERITY_ORDER.get(f.severity, 0) >= threshold for f in findings)

    report = {
        "auditor": "airflow_dag_security_auditor",
        "product_alignment": "LS-127 / tool_277 / LS-115 ($799)",
        "target": str(target),
        "total_findings": len(findings),
        "fail_on": args.fail_on,
        "gate_decision": "BLOCKED" if blocked else "PASSED",
        "findings": [f.to_dict() for f in findings],
    }

    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2), encoding="utf-8")
    else:
        print(json.dumps(report, indent=2))

    return 2 if blocked else 0


if __name__ == "__main__":
    raise SystemExit(main())
