#!/usr/bin/env python3
"""
helm_chart_auditor.py - Zero-Dependency Helm Chart & Template Security Auditor
Part of Book145: Helm, Envoy & Cloud-Native Edge Security Playbook
Aligned with Laabe Studio LS-73 (HelmChartSecGuard Pro)

Pure Python 3.11+ standard library implementation.
Audits Chart.yaml, values.yaml, and Helm Go-template / Kubernetes YAML manifests
against 20 deterministic governance rules (HELM-001 through HELM-020).
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
import re
import sys
from pathlib import Path
from typing import Any


RULE_CATALOG: dict[str, dict[str, str]] = {
    "HELM-001": {
        "title": "Privileged Container Execution Enabled",
        "severity": "CRITICAL",
        "domain": "Workload Isolation",
        "remediation": "Set securityContext.privileged to false on all containers and initContainers.",
    },
    "HELM-002": {
        "title": "Container Privilege Escalation Allowed",
        "severity": "HIGH",
        "domain": "Workload Isolation",
        "remediation": "Explicitly set securityContext.allowPrivilegeEscalation: false on every container.",
    },
    "HELM-003": {
        "title": "Container Permitted to Run as Root",
        "severity": "HIGH",
        "domain": "Workload Isolation",
        "remediation": "Set runAsNonRoot: true and a non-zero runAsUser (e.g., 10001) in pod or container securityContext.",
    },
    "HELM-004": {
        "title": "Writable Root Filesystem Configured",
        "severity": "MEDIUM",
        "domain": "Workload Isolation",
        "remediation": "Set securityContext.readOnlyRootFilesystem: true and mount emptyDir volumes for ephemeral writes.",
    },
    "HELM-005": {
        "title": "Missing Seccomp Profile Enforcement",
        "severity": "MEDIUM",
        "domain": "Kernel Attack Surface",
        "remediation": "Configure securityContext.seccompProfile.type: RuntimeDefault (or Localhost).",
    },
    "HELM-006": {
        "title": "Host Namespace Sharing Enabled",
        "severity": "CRITICAL",
        "domain": "Host Isolation",
        "remediation": "Remove or set hostNetwork, hostPID, and hostIPC to false in pod specifications.",
    },
    "HELM-007": {
        "title": "Dangerous Linux Capabilities Retained or Added",
        "severity": "HIGH",
        "domain": "Kernel Attack Surface",
        "remediation": "Drop ALL capabilities via capabilities.drop: ['ALL'] and never add privileged capabilities.",
    },
    "HELM-008": {
        "title": "Unpinned or Mutable Container Image Reference",
        "severity": "HIGH",
        "domain": "Supply Chain Integrity",
        "remediation": "Pin images with immutable @sha256 digests and avoid :latest or untagged references.",
    },
    "HELM-009": {
        "title": "Plaintext Secret or Weak Default Credential in Chart",
        "severity": "CRITICAL",
        "domain": "Secrets Management",
        "remediation": "Inject credentials via External Secrets or CSI drivers; remove plaintext secrets and weak template defaults.",
    },
    "HELM-010": {
        "title": "Automatic ServiceAccount Token Mounting Enabled",
        "severity": "MEDIUM",
        "domain": "Identity & Access",
        "remediation": "Explicitly set automountServiceAccountToken: false unless the workload calls the Kubernetes API.",
    },
    "HELM-011": {
        "title": "Missing NetworkPolicy Governance in Helm Chart",
        "severity": "MEDIUM",
        "domain": "Network Segmentation",
        "remediation": "Include a default-deny NetworkPolicy template and enable networkPolicy.enabled: true by default.",
    },
    "HELM-012": {
        "title": "Missing Container CPU or Memory Resource Limits",
        "severity": "MEDIUM",
        "domain": "Resource Resilience",
        "remediation": "Define explicit resources.requests and resources.limits for both cpu and memory.",
    },
    "HELM-013": {
        "title": "Dangerous hostPath Volume Mount Detected",
        "severity": "HIGH",
        "domain": "Host Isolation",
        "remediation": "Replace hostPath mounts with emptyDir, configMap, secret, or CSI persistent volumes.",
    },
    "HELM-014": {
        "title": "Unpinned Helm Chart Dependency Version",
        "severity": "HIGH",
        "domain": "Supply Chain Integrity",
        "remediation": "Pin every Chart.yaml dependency to an exact SemVer version (e.g., 1.2.3) and commit Chart.lock.",
    },
    "HELM-015": {
        "title": "Insecure Non-HTTPS Chart Dependency Repository",
        "severity": "HIGH",
        "domain": "Supply Chain Integrity",
        "remediation": "Use https:// or oci:// URLs for all Chart.yaml dependency repositories.",
    },
    "HELM-016": {
        "title": "Untrusted Helm tpl Template Injection Risk",
        "severity": "CRITICAL",
        "domain": "Template Security",
        "remediation": "Avoid passing user-controlled .Values directly into the Helm tpl function.",
    },
    "HELM-017": {
        "title": "Over-Privileged RBAC Binding or Wildcard Permissions",
        "severity": "CRITICAL",
        "domain": "Identity & Access",
        "remediation": "Remove cluster-admin bindings and replace wildcard '*' verbs/resources with least-privilege rules.",
    },
    "HELM-018": {
        "title": "Deprecated Kubernetes API Version in Chart Template",
        "severity": "MEDIUM",
        "domain": "Platform Governance",
        "remediation": "Upgrade deprecated beta/legacy apiVersion declarations to stable GA API groups.",
    },
    "HELM-019": {
        "title": "Missing Workload Health Probes or Disruption Budget",
        "severity": "MEDIUM",
        "domain": "Service Resilience",
        "remediation": "Define livenessProbe and readinessProbe on workload containers and ship a PodDisruptionBudget.",
    },
    "HELM-020": {
        "title": "Incomplete Chart Provenance Metadata in Chart.yaml",
        "severity": "LOW",
        "domain": "Supply Chain Integrity",
        "remediation": "Specify appVersion, kubeVersion constraint, and maintainers in Chart.yaml.",
    },
}

DANGEROUS_CAPABILITIES = {
    "ALL",
    "SYS_ADMIN",
    "NET_ADMIN",
    "NET_RAW",
    "SYS_PTRACE",
    "SYS_MODULE",
    "DAC_OVERRIDE",
    "SYS_CHROOT",
    "SYS_RAWIO",
    "SYS_BOOT",
    "BPF",
    "PERFMON",
}

DANGEROUS_HOST_PATHS = (
    "/",
    "/etc",
    "/var/run/docker.sock",
    "/run/containerd",
    "/var/lib/kubelet",
    "/proc",
    "/sys",
    "/root",
    "/var/log",
    "/dev",
)

DEPRECATED_APIS = {
    "extensions/v1beta1",
    "networking.k8s.io/v1beta1",
    "policy/v1beta1",
    "apps/v1beta1",
    "apps/v1beta2",
    "rbac.authorization.k8s.io/v1beta1",
    "admissionregistration.k8s.io/v1beta1",
}

WORKLOAD_KINDS = {
    "Deployment",
    "StatefulSet",
    "DaemonSet",
    "Job",
    "CronJob",
    "Pod",
    "ReplicaSet",
}

SECRET_KEY_PATTERN = re.compile(
    r"(?i)(password|passwd|secret|api[_-]?key|access[_-]?key|private[_-]?key|jwt[_-]?secret|client[_-]?secret|auth[_-]?token|bearer[_-]?token)"
)

WEAK_DEFAULT_PATTERN = re.compile(
    r"""(?i)\|\s*default\s+["']([^"']{1,64})["']"""
)

TPL_INJECTION_PATTERN = re.compile(
    r"""\{\{-?\s*[^}]*\btpl\b[^}]*\.(Values|Release|Chart)[^}]*-?\}\}"""
)

EXACT_SEMVER_PATTERN = re.compile(r"^v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")
SHA256_DIGEST_PATTERN = re.compile(r"@sha256:[a-fA-F0-9]{64}")


@dataclasses.dataclass(frozen=True)
class Finding:
    """Deterministic static audit finding."""

    rule_id: str
    severity: str
    title: str
    domain: str
    file_path: str
    line: int
    evidence: str
    remediation: str
    layer: str = "helm"

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


def _strip_yaml_comment(line: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx]
    return line


def _parse_scalar(raw: str) -> Any:
    text = raw.strip()
    if not text or text in ("null", "Null", "NULL", "~"):
        return None
    if text in ("true", "True", "TRUE"):
        return True
    if text in ("false", "False", "FALSE"):
        return False
    if (text.startswith('"') and text.endswith('"')) or (text.startswith("'") and text.endswith("'")):
        return text[1:-1]
    if text.startswith("[") and text.endswith("]"):
        inner = text[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(part) for part in _split_flow_items(inner)]
    if text.startswith("{") and text.endswith("}"):
        inner = text[1:-1].strip()
        if not inner:
            return {}
        result: dict[str, Any] = {}
        for part in _split_flow_items(inner):
            if ":" in part:
                k, v = part.split(":", 1)
                result[str(_parse_scalar(k)).strip()] = _parse_scalar(v)
        return result
    if re.fullmatch(r"-?\d+", text):
        try:
            return int(text)
        except ValueError:
            return text
    if re.fullmatch(r"-?\d+\.\d+", text):
        try:
            return float(text)
        except ValueError:
            return text
    return text


def _split_flow_items(text: str) -> list[str]:
    items: list[str] = []
    buf: list[str] = []
    depth = 0
    in_single = False
    in_double = False
    for ch in text:
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif not in_single and not in_double:
            if ch in "[{":
                depth += 1
            elif ch in "]}":
                depth = max(0, depth - 1)
            elif ch == "," and depth == 0:
                items.append("".join(buf).strip())
                buf = []
                continue
        buf.append(ch)
    if buf:
        items.append("".join(buf).strip())
    return items


def _sanitize_helm_templates(raw_text: str) -> str:
    """Replace standalone Helm control lines with comments and inline templates with quoted placeholders."""
    sanitized_lines: list[str] = []
    for line in raw_text.splitlines():
        stripped = line.strip()
        if stripped.startswith("{{") and stripped.endswith("}}") and ":" not in stripped:
            sanitized_lines.append("")
            continue
        # Preserve inline template expressions as safe string tokens
        cleaned = re.sub(r"\{\{.*?\}\}", lambda m: '"' + m.group(0).replace('"', "'") + '"', line)
        sanitized_lines.append(cleaned)
    return "\n".join(sanitized_lines)


def parse_yaml_documents(text: str, sanitize_templates: bool = True) -> list[tuple[int, Any]]:
    """Zero-dependency indentation-aware YAML parser returning (start_line, parsed_obj) pairs."""
    stripped_all = text.strip()
    if not stripped_all:
        return []
    if stripped_all.startswith("{") or stripped_all.startswith("["):
        try:
            return [(1, json.loads(stripped_all))]
        except json.JSONDecodeError:
            pass

    working = _sanitize_helm_templates(text) if sanitize_templates else text
    raw_lines = working.splitlines()

    doc_chunks: list[tuple[int, list[tuple[int, int, str]]]] = []
    current_lines: list[tuple[int, int, str]] = []
    doc_start = 1

    idx = 0
    while idx < len(raw_lines):
        raw_line = raw_lines[idx]
        line_no = idx + 1
        cleaned = _strip_yaml_comment(raw_line).rstrip()
        stripped = cleaned.strip()
        if stripped == "---":
            if current_lines:
                doc_chunks.append((doc_start, current_lines))
                current_lines = []
            doc_start = line_no + 1
            idx += 1
            continue
        if stripped == "...":
            if current_lines:
                doc_chunks.append((doc_start, current_lines))
                current_lines = []
            idx += 1
            continue
        if not stripped:
            idx += 1
            continue

        indent = len(cleaned) - len(cleaned.lstrip(" "))
        # Handle block scalar indicators (| or >)
        if stripped.endswith(": |") or stripped.endswith(": >") or stripped.endswith(": |-") or stripped.endswith(": >-"):
            key_part = stripped.rsplit(":", 1)[0]
            block_lines: list[str] = []
            idx += 1
            while idx < len(raw_lines):
                nxt = raw_lines[idx]
                if nxt.strip() == "":
                    block_lines.append("")
                    idx += 1
                    continue
                nxt_indent = len(nxt) - len(nxt.lstrip(" "))
                if nxt_indent > indent:
                    block_lines.append(nxt.strip())
                    idx += 1
                else:
                    break
            joined = " ".join(x for x in block_lines if x).replace('"', "'")
            current_lines.append((line_no, indent, f'{key_part}: "{joined}"'))
            continue

        current_lines.append((line_no, indent, stripped))
        idx += 1

    if current_lines:
        doc_chunks.append((doc_start, current_lines))

    parsed_docs: list[tuple[int, Any]] = []
    for start_line, lines in doc_chunks:
        obj, _ = _parse_yaml_block(lines, 0, lines[0][1])
        if obj is not None:
            parsed_docs.append((start_line, obj))
    return parsed_docs


def _split_key_value(content: str) -> tuple[str, str] | None:
    in_single = False
    in_double = False
    for i, ch in enumerate(content):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == ":" and not in_single and not in_double:
            if i + 1 == len(content) or content[i + 1].isspace():
                return content[:i].strip().strip("\"'"), content[i + 1 :].strip()
    return None


def _parse_yaml_block(
    lines: list[tuple[int, int, str]], pos: int, base_indent: int
) -> tuple[Any, int]:
    if pos >= len(lines):
        return None, pos
    _, first_indent, first_content = lines[pos]
    if first_content.startswith("- ") or first_content == "-":
        return _parse_yaml_list(lines, pos, first_indent)
    return _parse_yaml_dict(lines, pos, first_indent)


def _parse_yaml_list(
    lines: list[tuple[int, int, str]], pos: int, list_indent: int
) -> tuple[list[Any], int]:
    items: list[Any] = []
    while pos < len(lines):
        _, indent, content = lines[pos]
        if indent < list_indent:
            break
        if indent > list_indent:
            pos += 1
            continue
        if not (content.startswith("- ") or content == "-"):
            break
        rest = content[1:].strip()
        pos += 1
        if not rest:
            if pos < len(lines) and lines[pos][1] > list_indent:
                child, pos = _parse_yaml_block(lines, pos, lines[pos][1])
                items.append(child)
            else:
                items.append(None)
            continue

        kv = _split_key_value(rest)
        if kv is not None and not rest.startswith("{") and not rest.startswith("["):
            key, val_str = kv
            entry: dict[str, Any] = {}
            if val_str:
                entry[key] = _parse_scalar(val_str)
            else:
                if pos < len(lines) and lines[pos][1] > list_indent + 1:
                    child, pos = _parse_yaml_block(lines, pos, lines[pos][1])
                    entry[key] = child
                else:
                    entry[key] = None
            if pos < len(lines) and lines[pos][1] > list_indent:
                extra_indent = lines[pos][1]
                extra, pos = _parse_yaml_dict(lines, pos, extra_indent)
                if isinstance(extra, dict):
                    entry.update(extra)
            items.append(entry)
        else:
            items.append(_parse_scalar(rest))
    return items, pos


def _parse_yaml_dict(
    lines: list[tuple[int, int, str]], pos: int, dict_indent: int
) -> tuple[dict[str, Any], int]:
    mapping: dict[str, Any] = {}
    while pos < len(lines):
        _, indent, content = lines[pos]
        if indent < dict_indent:
            break
        if indent > dict_indent:
            pos += 1
            continue
        if content.startswith("- ") or content == "-":
            break
        kv = _split_key_value(content)
        pos += 1
        if kv is None:
            continue
        key, val_str = kv
        if val_str:
            mapping[key] = _parse_scalar(val_str)
        else:
            if pos < len(lines) and lines[pos][1] > dict_indent:
                child, pos = _parse_yaml_block(lines, pos, lines[pos][1])
                mapping[key] = child
            elif pos < len(lines) and lines[pos][1] == dict_indent and (
                lines[pos][2].startswith("- ") or lines[pos][2] == "-"
            ):
                child, pos = _parse_yaml_list(lines, pos, dict_indent)
                mapping[key] = child
            else:
                mapping[key] = None
    return mapping, pos


def _make_finding(rule_id: str, file_path: str, line: int, evidence: str) -> Finding:
    meta = RULE_CATALOG[rule_id]
    return Finding(
        rule_id=rule_id,
        severity=meta["severity"],
        title=meta["title"],
        domain=meta["domain"],
        file_path=file_path,
        line=line,
        evidence=evidence,
        remediation=meta["remediation"],
        layer="helm",
    )


def _find_line(raw_text: str, needle: str, default: int = 1) -> int:
    for idx, line in enumerate(raw_text.splitlines(), start=1):
        if needle in line:
            return idx
    return default


def _is_template_placeholder(val: Any) -> bool:
    return isinstance(val, str) and "{{" in val and "}}" in val


def _extract_pod_spec(doc: dict[str, Any]) -> dict[str, Any] | None:
    kind = str(doc.get("kind", ""))
    spec = doc.get("spec")
    if not isinstance(spec, dict):
        return None
    if kind == "Pod":
        return spec
    if kind == "CronJob":
        jt = spec.get("jobTemplate")
        if isinstance(jt, dict):
            jspec = jt.get("spec")
            if isinstance(jspec, dict):
                tpl = jspec.get("template")
                if isinstance(tpl, dict) and isinstance(tpl.get("spec"), dict):
                    return tpl["spec"]
        return None
    tpl = spec.get("template")
    if isinstance(tpl, dict) and isinstance(tpl.get("spec"), dict):
        return tpl["spec"]
    return None


def _is_weak_secret_value(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    cleaned = value.strip()
    if not cleaned:
        return False
    if cleaned.startswith("{{") and cleaned.endswith("}}"):
        return False
    lower = cleaned.lower()
    if lower in ("", "null", "none", "existingsecret", "changeme-via-vault"):
        return False
    if lower.startswith(("vault:", "ref+awssecrets", "sm://", "arn:aws:secretsmanager")):
        return False
    return True


def _audit_chart_yaml(file_path: str, raw_text: str) -> list[Finding]:
    findings: list[Finding] = []
    docs = parse_yaml_documents(raw_text, sanitize_templates=False)
    if not docs or not isinstance(docs[0][1], dict):
        return findings
    chart = docs[0][1]

    # HELM-014 & HELM-015: dependencies version pinning & HTTPS/OCI repo
    deps = chart.get("dependencies")
    if isinstance(deps, list):
        for dep in deps:
            if not isinstance(dep, dict):
                continue
            dep_name = str(dep.get("name", "unknown"))
            version = str(dep.get("version", "")).strip()
            repo = str(dep.get("repository", "")).strip()
            if not version or not EXACT_SEMVER_PATTERN.match(version):
                findings.append(
                    _make_finding(
                        "HELM-014",
                        file_path,
                        _find_line(raw_text, dep_name),
                        f"Dependency '{dep_name}' uses unpinned version '{version or '<empty>'}'",
                    )
                )
            if repo.startswith("http://"):
                findings.append(
                    _make_finding(
                        "HELM-015",
                        file_path,
                        _find_line(raw_text, repo),
                        f"Dependency '{dep_name}' uses plaintext repository '{repo}'",
                    )
                )

    # HELM-020: Provenance metadata hygiene
    missing_fields: list[str] = []
    if not chart.get("appVersion"):
        missing_fields.append("appVersion")
    if not chart.get("kubeVersion"):
        missing_fields.append("kubeVersion")
    maintainers = chart.get("maintainers")
    if not isinstance(maintainers, list) or len(maintainers) == 0:
        missing_fields.append("maintainers")
    if missing_fields:
        findings.append(
            _make_finding(
                "HELM-020",
                file_path,
                1,
                f"Chart.yaml missing governance metadata fields: {', '.join(missing_fields)}",
            )
        )
    return findings


def _walk_values_secrets(
    obj: Any, path_prefix: str, file_path: str, raw_text: str, findings: list[Finding]
) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            full_key = f"{path_prefix}.{k}" if path_prefix else str(k)
            if SECRET_KEY_PATTERN.search(str(k)) and _is_weak_secret_value(v):
                findings.append(
                    _make_finding(
                        "HELM-009",
                        file_path,
                        _find_line(raw_text, str(k)),
                        f"Plaintext secret value detected at values key '{full_key}'",
                    )
                )
            elif isinstance(v, (dict, list)):
                _walk_values_secrets(v, full_key, file_path, raw_text, findings)
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            _walk_values_secrets(item, f"{path_prefix}[{idx}]", file_path, raw_text, findings)


def _audit_values_yaml(file_path: str, raw_text: str) -> list[Finding]:
    findings: list[Finding] = []
    docs = parse_yaml_documents(raw_text, sanitize_templates=False)
    if not docs or not isinstance(docs[0][1], dict):
        return findings
    values = docs[0][1]

    # HELM-009: Hardcoded plaintext secrets in values.yaml
    _walk_values_secrets(values, "", file_path, raw_text, findings)

    # HELM-008: Unpinned image tags in values.yaml
    image_cfg = values.get("image")
    if isinstance(image_cfg, dict):
        repo = str(image_cfg.get("repository", "")).strip()
        tag = str(image_cfg.get("tag", "")).strip()
        digest = str(image_cfg.get("digest", "")).strip()
        if repo and not digest.startswith("sha256:"):
            if not tag or tag == "latest" or not SHA256_DIGEST_PATTERN.search(f"{repo}:{tag}"):
                findings.append(
                    _make_finding(
                        "HELM-008",
                        file_path,
                        _find_line(raw_text, "image"),
                        f"values.yaml image '{repo}:{tag or '<untagged>'}' is not pinned by @sha256 digest",
                    )
                )

    # HELM-011: networkPolicy explicitly disabled in values.yaml
    np_cfg = values.get("networkPolicy")
    if isinstance(np_cfg, dict) and np_cfg.get("enabled") is False:
        findings.append(
            _make_finding(
                "HELM-011",
                file_path,
                _find_line(raw_text, "networkPolicy"),
                "values.yaml disables NetworkPolicy enforcement (networkPolicy.enabled: false)",
            )
        )

    # HELM-001 / HELM-002 / HELM-003 / HELM-004 / HELM-005 if securityContext is set in values.yaml
    sc = values.get("securityContext")
    if isinstance(sc, dict):
        if sc.get("privileged") is True:
            findings.append(
                _make_finding("HELM-001", file_path, _find_line(raw_text, "privileged"), "values.yaml enables privileged: true")
            )
        if sc.get("allowPrivilegeEscalation") is True:
            findings.append(
                _make_finding(
                    "HELM-002",
                    file_path,
                    _find_line(raw_text, "allowPrivilegeEscalation"),
                    "values.yaml sets allowPrivilegeEscalation: true",
                )
            )
        if sc.get("runAsNonRoot") is False or sc.get("runAsUser") == 0:
            findings.append(
                _make_finding("HELM-003", file_path, _find_line(raw_text, "runAs"), "values.yaml allows root execution")
            )
        if sc.get("readOnlyRootFilesystem") is False:
            findings.append(
                _make_finding(
                    "HELM-004",
                    file_path,
                    _find_line(raw_text, "readOnlyRootFilesystem"),
                    "values.yaml sets readOnlyRootFilesystem: false",
                )
            )

    # HELM-010: serviceAccount.automountServiceAccountToken enabled in values.yaml
    sa_cfg = values.get("serviceAccount")
    if isinstance(sa_cfg, dict) and sa_cfg.get("automountServiceAccountToken") is True:
        findings.append(
            _make_finding(
                "HELM-010",
                file_path,
                _find_line(raw_text, "automountServiceAccountToken"),
                "values.yaml enables automountServiceAccountToken: true",
            )
        )

    return findings


def _audit_template_raw_lines(file_path: str, raw_text: str) -> list[Finding]:
    findings: list[Finding] = []
    for line_no, line in enumerate(raw_text.splitlines(), start=1):
        # HELM-016: tpl injection
        if TPL_INJECTION_PATTERN.search(line):
            findings.append(
                _make_finding(
                    "HELM-016",
                    file_path,
                    line_no,
                    f"Untrusted Helm tpl invocation on dynamic values: {line.strip()[:120]}",
                )
            )
        # HELM-009: weak default password/secret in template expression
        if SECRET_KEY_PATTERN.search(line) and WEAK_DEFAULT_PATTERN.search(line):
            match = WEAK_DEFAULT_PATTERN.search(line)
            default_val = match.group(1) if match else ""
            if default_val:
                findings.append(
                    _make_finding(
                        "HELM-009",
                        file_path,
                        line_no,
                        f"Helm template defines hardcoded default credential '{default_val}'",
                    )
                )
    return findings


def _audit_k8s_manifest_doc(
    doc: dict[str, Any], file_path: str, raw_text: str, start_line: int
) -> list[Finding]:
    findings: list[Finding] = []
    api_version = str(doc.get("apiVersion", "")).strip()
    kind = str(doc.get("kind", "")).strip()

    # HELM-018: Deprecated API versions
    if api_version in DEPRECATED_APIS:
        findings.append(
            _make_finding(
                "HELM-018",
                file_path,
                _find_line(raw_text, api_version, start_line),
                f"Manifest uses deprecated apiVersion '{api_version}' for kind '{kind}'",
            )
        )

    # HELM-009: Plaintext Kubernetes Secret data/stringData
    if kind == "Secret":
        for sec_field in ("stringData", "data"):
            sec_map = doc.get(sec_field)
            if isinstance(sec_map, dict):
                for k, v in sec_map.items():
                    if _is_weak_secret_value(v):
                        findings.append(
                            _make_finding(
                                "HELM-009",
                                file_path,
                                _find_line(raw_text, str(k), start_line),
                                f"Kubernetes Secret embeds literal value in {sec_field}.{k}",
                            )
                        )

    # HELM-017: RBAC over-privileging
    if kind in ("ClusterRoleBinding", "RoleBinding"):
        role_ref = doc.get("roleRef")
        if isinstance(role_ref, dict) and str(role_ref.get("name", "")).strip() == "cluster-admin":
            findings.append(
                _make_finding(
                    "HELM-017",
                    file_path,
                    _find_line(raw_text, "cluster-admin", start_line),
                    f"{kind} grants cluster-admin privileges",
                )
            )
    if kind in ("ClusterRole", "Role"):
        rules = doc.get("rules")
        if isinstance(rules, list):
            for rule in rules:
                if not isinstance(rule, dict):
                    continue
                verbs = rule.get("verbs") or []
                resources = rule.get("resources") or []
                if (isinstance(verbs, list) and "*" in verbs) or (
                    isinstance(resources, list) and "*" in resources
                ):
                    findings.append(
                        _make_finding(
                            "HELM-017",
                            file_path,
                            _find_line(raw_text, "rules", start_line),
                            f"{kind} uses wildcard '*' in verbs={verbs} or resources={resources}",
                        )
                    )
                    break

    if kind not in WORKLOAD_KINDS:
        return findings

    pod_spec = _extract_pod_spec(doc)
    if not pod_spec:
        return findings

    # HELM-006: Host namespace sharing
    for host_flag in ("hostNetwork", "hostPID", "hostIPC"):
        if pod_spec.get(host_flag) is True:
            findings.append(
                _make_finding(
                    "HELM-006",
                    file_path,
                    _find_line(raw_text, host_flag, start_line),
                    f"{kind} enables {host_flag}: true",
                )
            )

    # HELM-010: automountServiceAccountToken
    automount = pod_spec.get("automountServiceAccountToken")
    if automount is not False:
        findings.append(
            _make_finding(
                "HELM-010",
                file_path,
                _find_line(raw_text, "automountServiceAccountToken", start_line),
                f"{kind} does not explicitly disable automountServiceAccountToken (value={automount!r})",
            )
        )

    # HELM-013: Dangerous hostPath volumes
    volumes = pod_spec.get("volumes")
    if isinstance(volumes, list):
        for vol in volumes:
            if not isinstance(vol, dict):
                continue
            hp = vol.get("hostPath")
            if isinstance(hp, dict):
                hp_path = str(hp.get("path", "")).strip()
                if hp_path and any(
                    hp_path == dangerous or hp_path.startswith(dangerous + "/")
                    for dangerous in DANGEROUS_HOST_PATHS
                ):
                    findings.append(
                        _make_finding(
                            "HELM-013",
                            file_path,
                            _find_line(raw_text, hp_path, start_line),
                            f"{kind} mounts sensitive hostPath '{hp_path}'",
                        )
                    )

    pod_sc = pod_spec.get("securityContext")
    if not isinstance(pod_sc, dict):
        pod_sc = {}

    pod_seccomp = pod_sc.get("seccompProfile")
    pod_has_seccomp = isinstance(pod_seccomp, dict) and str(pod_seccomp.get("type", "")) in (
        "RuntimeDefault",
        "Localhost",
    )

    containers: list[tuple[str, dict[str, Any]]] = []
    for field_name in ("containers", "initContainers", "ephemeralContainers"):
        c_list = pod_spec.get(field_name)
        if isinstance(c_list, list):
            for c in c_list:
                if isinstance(c, dict):
                    containers.append((field_name, c))

    for group_name, container in containers:
        c_name = str(container.get("name", "unnamed"))
        c_sc = container.get("securityContext")
        if not isinstance(c_sc, dict):
            c_sc = {}

        # HELM-001: privileged
        if c_sc.get("privileged") is True:
            findings.append(
                _make_finding(
                    "HELM-001",
                    file_path,
                    _find_line(raw_text, "privileged", start_line),
                    f"Container '{c_name}' runs with privileged: true",
                )
            )

        # HELM-002: allowPrivilegeEscalation
        if c_sc.get("allowPrivilegeEscalation") is not False:
            findings.append(
                _make_finding(
                    "HELM-002",
                    file_path,
                    _find_line(raw_text, c_name, start_line),
                    f"Container '{c_name}' lacks allowPrivilegeEscalation: false",
                )
            )

        # HELM-003: runAsNonRoot / runAsUser: 0
        run_as_non_root = c_sc.get("runAsNonRoot", pod_sc.get("runAsNonRoot"))
        run_as_user = c_sc.get("runAsUser", pod_sc.get("runAsUser"))
        if run_as_non_root is not True or run_as_user == 0:
            findings.append(
                _make_finding(
                    "HELM-003",
                    file_path,
                    _find_line(raw_text, c_name, start_line),
                    f"Container '{c_name}' lacks runAsNonRoot: true or specifies root UID (runAsUser={run_as_user!r})",
                )
            )

        # HELM-004: readOnlyRootFilesystem
        if c_sc.get("readOnlyRootFilesystem") is not True:
            findings.append(
                _make_finding(
                    "HELM-004",
                    file_path,
                    _find_line(raw_text, c_name, start_line),
                    f"Container '{c_name}' does not enforce readOnlyRootFilesystem: true",
                )
            )

        # HELM-005: seccompProfile
        c_seccomp = c_sc.get("seccompProfile")
        c_has_seccomp = isinstance(c_seccomp, dict) and str(c_seccomp.get("type", "")) in (
            "RuntimeDefault",
            "Localhost",
        )
        if not (pod_has_seccomp or c_has_seccomp):
            findings.append(
                _make_finding(
                    "HELM-005",
                    file_path,
                    _find_line(raw_text, c_name, start_line),
                    f"Container '{c_name}' lacks seccompProfile (RuntimeDefault/Localhost)",
                )
            )

        # HELM-007: Capabilities
        caps = c_sc.get("capabilities")
        if not isinstance(caps, dict):
            findings.append(
                _make_finding(
                    "HELM-007",
                    file_path,
                    _find_line(raw_text, c_name, start_line),
                    f"Container '{c_name}' does not drop ALL Linux capabilities",
                )
            )
        else:
            drop_list = [str(x).upper() for x in (caps.get("drop") or [])]
            add_list = [str(x).upper() for x in (caps.get("add") or [])]
            bad_added = [cap for cap in add_list if cap in DANGEROUS_CAPABILITIES]
            if "ALL" not in drop_list or bad_added:
                findings.append(
                    _make_finding(
                        "HELM-007",
                        file_path,
                        _find_line(raw_text, "capabilities", start_line),
                        f"Container '{c_name}' insecure capabilities (drop={drop_list}, add={add_list})",
                    )
                )

        # HELM-008: Image tag / digest pinning
        image = str(container.get("image", "")).strip()
        if image and not _is_template_placeholder(image):
            has_digest = bool(SHA256_DIGEST_PATTERN.search(image))
            last_segment = image.rsplit("/", 1)[-1]
            is_latest = last_segment.endswith(":latest") or (":" not in last_segment and not has_digest)
            if is_latest or not has_digest:
                findings.append(
                    _make_finding(
                        "HELM-008",
                        file_path,
                        _find_line(raw_text, image, start_line),
                        f"Container '{c_name}' image '{image}' is not pinned with immutable @sha256 digest",
                    )
                )

        # HELM-009: Plaintext env secrets
        env_list = container.get("env")
        if isinstance(env_list, list):
            for env_item in env_list:
                if not isinstance(env_item, dict):
                    continue
                env_name = str(env_item.get("name", ""))
                env_val = env_item.get("value")
                if SECRET_KEY_PATTERN.search(env_name) and _is_weak_secret_value(env_val):
                    findings.append(
                        _make_finding(
                            "HELM-009",
                            file_path,
                            _find_line(raw_text, env_name, start_line),
                            f"Container '{c_name}' sets plaintext secret in env '{env_name}'",
                        )
                    )

        # HELM-012: Resource requests & limits
        resources = container.get("resources")
        limits = resources.get("limits") if isinstance(resources, dict) else None
        requests = resources.get("requests") if isinstance(resources, dict) else None
        if not (
            isinstance(limits, dict)
            and limits.get("cpu")
            and limits.get("memory")
            and isinstance(requests, dict)
            and requests.get("cpu")
            and requests.get("memory")
        ):
            findings.append(
                _make_finding(
                    "HELM-012",
                    file_path,
                    _find_line(raw_text, c_name, start_line),
                    f"Container '{c_name}' missing complete cpu/memory requests and limits",
                )
            )

        # HELM-019: Liveness/Readiness probes on primary containers
        if group_name == "containers" and kind in ("Deployment", "StatefulSet", "DaemonSet"):
            if not (isinstance(container.get("livenessProbe"), dict) and isinstance(container.get("readinessProbe"), dict)):
                findings.append(
                    _make_finding(
                        "HELM-019",
                        file_path,
                        _find_line(raw_text, c_name, start_line),
                        f"Container '{c_name}' in {kind} missing livenessProbe and/or readinessProbe",
                    )
                )

    return findings


def audit_helm_text(raw_text: str, file_path: str = "inline.yaml") -> list[Finding]:
    """Audit a single Helm file (Chart.yaml, values.yaml, or manifest/template) from text."""
    base = os.path.basename(file_path).lower()
    if base == "chart.yaml":
        return _audit_chart_yaml(file_path, raw_text)
    if base.startswith("values") and base.endswith((".yaml", ".yml")):
        return _audit_values_yaml(file_path, raw_text)

    findings = _audit_template_raw_lines(file_path, raw_text)
    for start_line, doc in parse_yaml_documents(raw_text, sanitize_templates=True):
        if isinstance(doc, dict) and doc.get("kind"):
            findings.extend(_audit_k8s_manifest_doc(doc, file_path, raw_text, start_line))
    return findings


def audit_helm_chart(target_path: str | Path) -> list[Finding]:
    """Audit a Helm chart directory or single YAML file."""
    path = Path(target_path)
    if path.is_file():
        return audit_helm_text(path.read_text(encoding="utf-8", errors="replace"), str(path))

    findings: list[Finding] = []
    has_network_policy = False
    has_pdb = False
    has_workload = False
    yaml_files = sorted(
        p for p in path.rglob("*") if p.is_file() and p.suffix.lower() in (".yaml", ".yml", ".tpl")
    )

    for yf in yaml_files:
        text = yf.read_text(encoding="utf-8", errors="replace")
        findings.extend(audit_helm_text(text, str(yf)))
        for _, doc in parse_yaml_documents(text, sanitize_templates=True):
            if isinstance(doc, dict):
                kind = str(doc.get("kind", ""))
                if kind == "NetworkPolicy":
                    has_network_policy = True
                elif kind == "PodDisruptionBudget":
                    has_pdb = True
                elif kind in ("Deployment", "StatefulSet"):
                    has_workload = True

    if has_workload and not has_network_policy:
        already_flagged = any(f.rule_id == "HELM-011" for f in findings)
        if not already_flagged:
            findings.append(
                _make_finding(
                    "HELM-011",
                    str(path),
                    1,
                    "Helm chart defines workloads without any NetworkPolicy manifest",
                )
            )
    if has_workload and not has_pdb:
        findings.append(
            _make_finding(
                "HELM-019",
                str(path),
                1,
                "Helm chart defines Deployment/StatefulSet without a PodDisruptionBudget manifest",
            )
        )
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Zero-dependency Helm Chart Security Auditor (HELM-001..HELM-020)"
    )
    parser.add_argument("target", help="Path to Helm chart directory or YAML file")
    parser.add_argument("--json", action="store_true", help="Emit findings as JSON")
    args = parser.parse_args(argv)

    findings = audit_helm_chart(args.target)
    if args.json:
        print(json.dumps([f.to_dict() for f in findings], indent=2))
    else:
        for f in findings:
            print(f"[{f.severity}] {f.rule_id} {f.file_path}:{f.line} - {f.title} ({f.evidence})")
        print(f"Total Helm findings: {len(findings)}")
    return 1 if any(f.severity in ("CRITICAL", "HIGH") for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
